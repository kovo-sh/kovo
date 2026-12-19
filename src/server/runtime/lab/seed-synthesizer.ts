/**
 * c57 M4 self-falsifying clean-room recipe synthesizer (`kovo seed synthesize`, edge `E1`).
 *
 * ONE warm-cache turn loop over an injected turn driver (the engine adapts its shared `createV9TurnDriver`; this
 * runtime-layer module cannot import the engine). Harness laws held structurally:
 *  - frozen Turn-0 KV prefix: `messages[0..1]` (system prompt + dossier) are rendered once and never re-rendered; the
 *    loop hashes them before every turn and reports `kvPrefix.mutations` (must stay 0);
 *  - verbatim history: messages are only ever appended (host facts, assistant turn, tool results), never compacted;
 *  - raw host facts: spend vs `budgetUsd`, elapsed vs `timeoutSec`, verified counts, and the last typed drift site;
 *  - operator limits only: the loop ends on the operator budget, timeout, abort signal, an accepted recipe, or a turn
 *    in which the model issues no tool call. There is no turn, phase, or retry cap. A tool-less settle that leaves a
 *    draft plus recorded steps no clean-room replay has judged since their last change is finalized by the host
 *    ({@link settleFinalize}: the same clean-room path as `propose_recipe`, outcome appended); otherwise the first
 *    settle with neither an accepted recipe nor a verified seeding need is answered once with {@link settleNudge}
 *    (appended, never rewriting history) so the run ends with a recipe or a structured `declare_need`.
 *
 * Every observation passes through `seed-symbolic-recorder.ts` (host-minted AND app-issued values registered as
 * needles before the text is returned). A proposed recipe is accepted ONLY after the clean-room gate: the injected
 * lifecycle discards the dirty stack and boots a fresh one, then the real `$0` `applySeedRecipe` + `verifySeededState`
 * run and `assertRecipeSecretFree` re-checks the bytes. A failed replay feeds its typed drift site back as a host fact.
 */
import { createHash } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { z } from 'zod'
import {
  assertRecipeSecretFree,
  parseSeedRecipe,
  type SeedRecipeStep,
} from '../../../domain/seed-recipe.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { applySeedRecipe, type SeedApplyInput } from './seed-apply.ts'
import {
  renderSeedSynthDossier,
  renderSeedSynthHostFacts,
  renderSeedSynthSystemPrompt,
  SEED_SYNTH_TOOL_NAMES,
  type SeedSynthDossier,
  type SeedSynthMessage,
  type SeedSynthToolName,
} from './seed-synthesizer-prompt.ts'
import {
  createSeedSymbolicRecorder,
  driftSiteOf,
  type SeedDriftSite,
  type SeedExploreObservation,
  type SeedRecipeDraft,
  type SeedSymbolicRecorder,
  seedingNeedCategories,
  renderSeedingNeeds,
  verifyNeedEvidence,
} from './seed-symbolic-recorder.ts'
import { type SeedVerifyReport, verifySeededState } from './seed-verify.ts'

const SEED_RECIPE_FILE = 'seed-recipe.json'
const SEEDING_NEEDS_FILE = 'SEEDING_NEEDS.md'

// ------------------------------------------------------------------------------------------------ ports

export interface SeedSynthTurnRequest {
  readonly branchId: string
  readonly turn: number
  readonly messages: readonly SeedSynthMessage[]
  readonly toolNames: readonly string[]
  readonly signal: AbortSignal
  /** Operator USD budget of the whole synthesis (raw host fact; the live driver sizes its run ledger from it). */
  readonly budgetUsd: number
  /** Wall-clock (`governance.nowMs`) deadline of the whole synthesis: start + `timeoutSec`. */
  readonly deadlineMs: number
}

export type SeedSynthToolCall =
  | {
      readonly kind: 'call'
      readonly callId: string
      readonly tool: string
      readonly arguments: Readonly<Record<string, unknown>>
    }
  | {
      readonly kind: 'malformed'
      readonly callId: string
      readonly tool: string
      readonly error: string
    }

export interface SeedSynthTurnResult {
  readonly text: string
  readonly calls: readonly SeedSynthToolCall[]
  /** Realized provider spend for this turn (USD). */
  readonly spendUsd: number
}

/** Turn-driver seam (the engine adapts `createV9TurnDriver`; cassette tests script it). */
export type SeedSynthTurnDriver = (request: SeedSynthTurnRequest) => Promise<SeedSynthTurnResult>

/** Dirty exploratory stack: resolves a symbolic step's `$ref` slots, runs it, returns raw host facts. */
export interface SeedExplorePort {
  runStep(req: {
    step: SeedRecipeStep
    draft: SeedRecipeDraft
    signal: AbortSignal
  }): Promise<SeedExploreObservation>
}

/** A freshly booted container stack the clean-room replay seeds; disposed after every gate attempt. */
export interface SeedCleanRoomStack {
  readonly applyInput: Omit<SeedApplyInput, 'recipeText' | 'signal'>
  dispose(): Promise<void>
}

/** Clean-room lifecycle: discard the dirty stack, boot a fresh stack for `recipeText` (boot env set at `t=0`). */
export interface SeedCleanRoomPort {
  bootFresh(req: { recipeText: string; signal: AbortSignal }): Promise<SeedCleanRoomStack>
}

/** Operator governance: USD budget, wall-clock timeout, abort signal, and the clock they are measured on. */
export interface SeedSynthGovernance {
  readonly budgetUsd: number
  readonly timeoutSec: number
  readonly signal: AbortSignal
  readonly nowMs: () => number
}

export interface SeedSynthesizeInput {
  readonly branchId: string
  readonly driver: SeedSynthTurnDriver
  readonly explore: SeedExplorePort
  readonly cleanRoom: SeedCleanRoomPort
  readonly dossier: SeedSynthDossier
  /** Target source tree `declare_need` evidence is verified against. */
  readonly sourceRoot: string
  /** Directory receiving `seed-recipe.json` (on acceptance) and `SEEDING_NEEDS.md` (when a need was declared). */
  readonly outDir: string
  readonly governance: SeedSynthGovernance
}

// ------------------------------------------------------------------------------------------------ result

export type SeedSynthCounter =
  | 'seed.synthesize.turns'
  | 'seed.synthesize.steps_recorded'
  | 'seed.synthesize.needles_registered'
  | 'seed.synthesize.needs_declared'
  | 'seed.synthesize.clean_replay_drift'
  | 'seed.synthesize.clean_replay_verified'
  | 'seed.synthesize.settle_nudges'
  | 'seed.synthesize.settle_finalizes'

export type SeedSynthesisOutcome =
  | {
      readonly kind: 'accepted'
      readonly recipePath: string
      readonly recipeSha256: string
      readonly verify: SeedVerifyReport['counters']
    }
  | { readonly kind: 'budget_exhausted' }
  | { readonly kind: 'timeout' }
  | { readonly kind: 'aborted' }
  /** The model settled with no accepted recipe after declaring >= 1 verified need (`SEEDING_NEEDS.md` written). */
  | { readonly kind: 'needs_declared' }
  | { readonly kind: 'ended_without_recipe' }

/** Why the synthesis loop ended: the operator limit that fired, the accepted replay, or the model's tool-less settle. */
export type SeedSynthStopReason =
  | 'clean_replay_verified'
  | 'operator_abort'
  | 'operator_timeout'
  | 'operator_budget_exhausted'
  | 'model_settled_without_tool_call'

/** The run's last unresolved clean-room replay drift (`message` redacted of every recorded secret). */
export interface SeedSynthLastDrift {
  readonly stage: SeedDriftSite['stage']
  readonly reason: string
  readonly path: string
  readonly message: string
}

function stopReasonOf(outcome: SeedSynthesisOutcome): SeedSynthStopReason {
  switch (outcome.kind) {
    case 'accepted':
      return 'clean_replay_verified'
    case 'aborted':
      return 'operator_abort'
    case 'timeout':
      return 'operator_timeout'
    case 'budget_exhausted':
      return 'operator_budget_exhausted'
    case 'needs_declared':
    case 'ended_without_recipe':
      return 'model_settled_without_tool_call'
    default:
      return assertNever(outcome, 'Unhandled seed synthesis outcome')
  }
}

export interface SeedSynthesisResult {
  readonly outcome: SeedSynthesisOutcome
  readonly stopReason: SeedSynthStopReason
  /** Last clean-room replay drift not superseded by a verified replay (`null`: none, or the recipe was accepted). */
  readonly lastDrift: SeedSynthLastDrift | null
  readonly seedingNeedsPath: string | null
  readonly spendUsd: number
  readonly counters: Readonly<Record<SeedSynthCounter, number>>
  /** Frozen `messages[0..1]` digest and the count of turns whose head drifted from it (must stay 0). */
  readonly kvPrefix: { readonly hash: string; readonly mutations: number }
}

// ------------------------------------------------------------------------------------------------ tools

const setDraftArgs = z
  .object({ boot: z.unknown(), personas: z.unknown(), objects: z.unknown() })
  .strict()
const runStepArgs = z.object({ step: z.unknown() }).strict()
const declareNeedArgs = z
  .object({
    reason: z.string().trim().min(1),
    fileLine: z.string().min(1),
    category: z.enum(seedingNeedCategories),
    unblockAction: z.string().trim().min(1),
  })
  .strict()
const proposeArgs = z.object({ stepIds: z.array(z.string().min(1)) }).strict()

/** Provider-neutral tool schema (structurally the provider `Tool` the engine's live turn driver offers). */
export interface SeedSynthToolSchema {
  readonly name: SeedSynthToolName
  readonly description: string
  readonly parameters: Readonly<Record<string, unknown>>
}

const objectSchema = (
  properties: Readonly<Record<string, unknown>>,
): Readonly<Record<string, unknown>> => ({
  type: 'object',
  properties,
  required: Object.keys(properties),
  additionalProperties: false,
})
const nonEmptyString = { type: 'string', minLength: 1 } as const

/** One schema per tool name (a missing / extra key is a type error); mirrors the strict zod argument parsers above. */
const SEED_SYNTH_TOOL_SPECS: {
  readonly [N in SeedSynthToolName]: Omit<SeedSynthToolSchema, 'name'>
} = {
  set_draft: {
    description:
      'Replace the recipe draft: boot ({ env }), personas, and objects per the seed-recipe schema (symbolic $ref slots only). ' +
      'A persona whoami / readback sends ONLY that persona session: its cookie jar, the headers its completed steps sent ' +
      'with $ref(capture|ext:…) values, and its extraHeaders (e.g. authorization: "Bearer $ref(capture:<token>)").',
    parameters: objectSchema({
      boot: { type: 'object' },
      personas: { type: 'array', items: { type: 'object' } },
      objects: { type: 'array', items: { type: 'object' } },
    }),
  },
  run_step: {
    description:
      'Execute ONE seed-recipe step (fresh unique id) on the exploratory stack; completed steps are recorded by id. ' +
      'Run sign-in steps as: <handle> (Set-Cookie lands in that persona jar); an as: null step carrying exactly one ' +
      'persona $ref(mint:secret|email:<handle>) moves the anonymous session into that persona jar. ' +
      'Double-submit CSRF: $ref(cookie:<name>) in a body field or header is the live cookie from this step session jar ' +
      '(as: null = anonymous); $ref(cookie:<handle>:<name>) reads that persona jar. An absent cookie drifts naming the jar.',
    parameters: objectSchema({ step: { type: 'object' } }),
  },
  declare_need: {
    description:
      'Declare a prerequisite that cannot be automated, with <path>:<line> evidence under the source root.',
    parameters: objectSchema({
      reason: nonEmptyString,
      fileLine: nonEmptyString,
      category: { type: 'string', enum: [...seedingNeedCategories] },
      unblockAction: nonEmptyString,
    }),
  },
  propose_recipe: {
    description:
      'Compile the draft plus the recorded steps (in this order) and submit it to the clean-room replay.',
    parameters: objectSchema({ stepIds: { type: 'array', items: nonEmptyString } }),
  },
}

/** Provider tool schemas for {@link SEED_SYNTH_TOOL_NAMES}, in the same order (the synthesis turn's tool surface). */
export const SEED_SYNTH_TOOL_SCHEMAS: readonly SeedSynthToolSchema[] = SEED_SYNTH_TOOL_NAMES.map(
  name => ({ name, ...SEED_SYNTH_TOOL_SPECS[name] }),
)

interface VerifiedGate {
  readonly kind: 'verified'
  readonly recipeText: string
  readonly report: SeedVerifyReport
}
type GateOutcome = VerifiedGate | { readonly kind: 'drift'; readonly site: SeedDriftSite }

interface LoopState {
  draft: SeedRecipeDraft | null
  lastDriftSite: SeedDriftSite | null
  verifiedPersonas: number
  verifiedPrivateObjects: number
  accepted: VerifiedGate | null
  counters: Record<SeedSynthCounter, number>
  /** Bumped by every accepted `set_draft` and every recorded step: the model's recipe work as of now. */
  revision: number
  /** `revision` the last clean-room gate ran at (`-1`: never); `< revision` = work the replay has not judged yet. */
  gatedRevision: number
}

function argsIssue(tool: string, error: z.ZodError): string {
  const issue = error.issues[0]
  return `TOOL_ARGS_INVALID: ${tool} ${issue ? `${issue.path.join('.') || '$'}: ${issue.message}` : 'invalid'}`
}

/** Digest of the frozen Turn-0 head: `messages[0]` (system prompt) and `messages[1]` (dossier). */
function hashHead(messages: readonly SeedSynthMessage[]): string {
  const [system, dossier] = messages
  const head = [system, dossier].map(m => (m ? [m.role, m.name ?? '', m.content] : null))
  return createHash('sha256').update(JSON.stringify(head), 'utf8').digest('hex')
}

/** Clean-room `$0` gate: fresh stack -> applySeedRecipe -> verifySeededState -> assertRecipeSecretFree. */
async function cleanRoomGate(
  port: SeedCleanRoomPort,
  recipeText: string,
  signal: AbortSignal,
): Promise<GateOutcome> {
  const stack = await port.bootFresh({ recipeText, signal })
  try {
    const state = await applySeedRecipe({ ...stack.applyInput, recipeText, signal })
    // Synthesis never probes cross-tenant reads: the gate only proves the seeded state itself.
    const report = await verifySeededState(state, {
      kind: 'skip',
      reason: 'synthesis clean-room gate',
    })
    assertRecipeSecretFree(JSON.parse(recipeText) as unknown)
    return { kind: 'verified', recipeText, report }
  } catch (err) {
    const site = driftSiteOf(err)
    if (site === null) throw err
    return { kind: 'drift', site }
  } finally {
    await stack.dispose()
  }
}

/** Compile (secret-free + needle scan) then clean-room gate; a compile drift is a proposal drift like a replay one. */
async function proposeRecipe(
  input: SeedSynthesizeInput,
  recorder: SeedSymbolicRecorder,
  draft: SeedRecipeDraft,
  stepIds: readonly string[],
  signal: AbortSignal,
): Promise<GateOutcome> {
  let recipeText: string
  try {
    recipeText = recorder.compile(input.dossier.pin, draft, stepIds).recipeText
  } catch (err) {
    const site = driftSiteOf(err)
    if (site === null) throw err
    return { kind: 'drift', site }
  }
  return cleanRoomGate(input.cleanRoom, recipeText, signal)
}

/** Validates `{ boot, personas, objects }` (+ optional steps) through the one recipe schema + secret-free gate. */
function parseDraft(
  input: SeedSynthesizeInput,
  draft: { boot: unknown; personas: unknown; objects: unknown },
  steps: readonly unknown[],
) {
  return parseSeedRecipe({ version: 1, pin: input.dossier.pin, ...draft, steps })
}

/**
 * The ONE clean-room submission path (`propose_recipe` and the host settle-finalize): compile + fresh-stack replay,
 * gate bookkeeping, and the tool-result JSON. A drift is returned as `{ ok: false, drift }`; any other error surfaces.
 */
async function submitToCleanRoom(
  input: SeedSynthesizeInput,
  recorder: SeedSymbolicRecorder,
  loop: LoopState,
  draft: SeedRecipeDraft,
  stepIds: readonly string[],
  signal: AbortSignal,
): Promise<string> {
  const revision = loop.revision
  let gate: GateOutcome
  try {
    gate = await proposeRecipe(input, recorder, draft, stepIds, signal)
  } catch (err) {
    const site = driftSiteOf(err)
    if (site === null) throw err
    gate = { kind: 'drift', site }
  }
  loop.gatedRevision = revision
  if (gate.kind === 'drift') {
    loop.counters['seed.synthesize.clean_replay_drift'] += 1
    loop.lastDriftSite = gate.site
    return recorder.redact(JSON.stringify({ ok: false, drift: gate.site }))
  }
  loop.counters['seed.synthesize.clean_replay_verified'] += 1
  loop.lastDriftSite = null
  loop.verifiedPersonas = gate.report.counters['seed.verify.whoami_distinct_ok']
  loop.verifiedPrivateObjects = gate.report.counters['seed.verify.owner_readback_ok']
  loop.accepted = gate
  return JSON.stringify({ ok: true, accepted: true, verify: gate.report.counters })
}

async function dispatchTool(
  input: SeedSynthesizeInput,
  recorder: SeedSymbolicRecorder,
  loop: LoopState,
  call: SeedSynthToolCall,
  signal: AbortSignal,
): Promise<string> {
  if (call.kind === 'malformed')
    return recorder.redact(`TOOL_ARGS_MALFORMED: ${call.tool}: ${call.error}`)
  const tool = SEED_SYNTH_TOOL_NAMES.find(name => name === call.tool)
  if (tool === undefined) return `TOOL_UNKNOWN: ${call.tool}`
  const drift = (site: SeedDriftSite): string =>
    recorder.redact(JSON.stringify({ ok: false, drift: site }))
  const guarded = async (body: () => Promise<string>): Promise<string> => {
    try {
      return await body()
    } catch (err) {
      const site = driftSiteOf(err)
      if (site === null) throw err
      return drift(site)
    }
  }
  switch (tool) {
    case 'set_draft': {
      const args = setDraftArgs.safeParse(call.arguments)
      if (!args.success) return argsIssue(tool, args.error)
      return guarded(async () => {
        const recipe = parseDraft(input, args.data, [])
        loop.draft = { boot: recipe.boot, personas: recipe.personas, objects: recipe.objects }
        loop.revision += 1
        return JSON.stringify({
          ok: true,
          personas: recipe.personas.length,
          objects: recipe.objects.length,
        })
      })
    }
    case 'run_step': {
      const args = runStepArgs.safeParse(call.arguments)
      if (!args.success) return argsIssue(tool, args.error)
      const draft = loop.draft
      if (draft === null) return 'DRAFT_REQUIRED: call set_draft with at least one persona first'
      return guarded(async () => {
        const [step] = parseDraft(input, { ...draft, objects: [] }, [args.data.step]).steps
        if (step === undefined) throw new Error('parsed run_step probe lost its step')
        if (recorder.hasStep(step.id))
          return `STEP_ID_REUSED: ${step.id} is already recorded; use a fresh id`
        const raw = await input.explore.runStep({ step, draft, signal })
        const view = recorder.observe(step, raw)
        if (raw.kind === 'completed') {
          loop.counters['seed.synthesize.steps_recorded'] += 1
          loop.revision += 1
        }
        return view
      })
    }
    case 'declare_need': {
      const args = declareNeedArgs.safeParse(call.arguments)
      if (!args.success) return argsIssue(tool, args.error)
      const evidence = await verifyNeedEvidence(input.sourceRoot, args.data.fileLine)
      if (evidence.kind === 'unverified')
        return recorder.redact(
          `NEED_EVIDENCE_UNVERIFIED: ${args.data.fileLine}: ${evidence.detail}`,
        )
      const { excerpt, truncation } = evidence
      recorder.recordNeed({ ...args.data, excerpt, excerptTruncation: truncation })
      loop.counters['seed.synthesize.needs_declared'] += 1
      return recorder.redact(
        JSON.stringify({
          ok: true,
          declared: args.data.fileLine,
          excerpt,
          excerptTruncation: truncation,
        }),
      )
    }
    case 'propose_recipe': {
      const args = proposeArgs.safeParse(call.arguments)
      if (!args.success) return argsIssue(tool, args.error)
      const draft = loop.draft
      if (draft === null) return 'DRAFT_REQUIRED: call set_draft before propose_recipe'
      return submitToCleanRoom(input, recorder, loop, draft, args.data.stepIds, signal)
    }
    default:
      return assertNever(tool, 'Unhandled seed synthesizer tool')
  }
}

// ------------------------------------------------------------------------------------------------ loop

const SETTLE_NUDGE_TAIL =
  'Or call declare_need with <path>:<line> evidence for the prerequisite that blocks seeding. A further turn ' +
  'without a tool call ends the run.'

/**
 * Appended once after a tool-less settle that left nothing unjudged (see {@link settleFinalizeDue}) and produced
 * neither a recipe nor a verified seeding need. With recorded steps it names the exact `propose_recipe` call (every
 * recorded step id, in recording order) and the drift site the last clean-room replay stopped at.
 */
function settleNudge(recorder: SeedSymbolicRecorder, loop: LoopState): string {
  const stepIds = recorder.stepIds()
  const head = 'SETTLED_WITHOUT_TOOL_CALL: no recipe was accepted and no seeding need was declared.'
  const drift = loop.lastDriftSite
  if (stepIds.length === 0 || loop.draft === null) {
    const next = 'Before stopping, call propose_recipe (set_draft / run_step first as needed).'
    return JSON.stringify({ hostNudge: `${head} ${next} ${SETTLE_NUDGE_TAIL}` })
  }
  const replayState =
    drift === null
      ? 'No clean-room replay has verified the recorded steps.'
      : `The last clean-room replay drifted (${drift.reason} at ${drift.path}); repair it with set_draft / run_step.`
  const next =
    `Then call propose_recipe ${JSON.stringify({ stepIds })} — drop exploratory ids the recipe does not need; it ` +
    'compiles the draft plus those steps and replays them on a fresh stack.'
  return recorder.redact(
    JSON.stringify({ hostNudge: `${head} ${replayState} ${next} ${SETTLE_NUDGE_TAIL}` }),
  )
}

/**
 * A tool-less settle is the model's "done": when it leaves recipe work (a draft plus recorded steps) that no
 * clean-room replay has judged since its last change, that work is submitted as-is instead of being discarded.
 */
function settleFinalizeDue(recorder: SeedSymbolicRecorder, loop: LoopState): boolean {
  return loop.draft !== null && recorder.stepIds().length > 0 && loop.gatedRevision < loop.revision
}

/**
 * Host settle-finalize: submits the draft plus every recorded step (recording order) through the same clean-room path
 * as `propose_recipe`, and renders the outcome as an appended host message (a drift site the model can repair).
 */
async function settleFinalize(
  input: SeedSynthesizeInput,
  recorder: SeedSymbolicRecorder,
  loop: LoopState,
  draft: SeedRecipeDraft,
  signal: AbortSignal,
): Promise<string> {
  const stepIds = recorder.stepIds()
  loop.counters['seed.synthesize.settle_finalizes'] += 1
  const result = await submitToCleanRoom(input, recorder, loop, draft, stepIds, signal)
  const note =
    'SETTLED_WITHOUT_TOOL_CALL with unreplayed recipe work: the host submitted the draft plus every recorded step ' +
    '(recording order) to the clean-room replay, exactly as propose_recipe would. On drift, repair it (set_draft / ' +
    'run_step), then call propose_recipe with the step ids the recipe needs, or declare_need.'
  return recorder.redact(
    JSON.stringify({
      hostFinalize: { note, call: { tool: 'propose_recipe', stepIds }, result: JSON.parse(result) },
    }),
  )
}

function acceptedOutcome(input: SeedSynthesizeInput, accepted: VerifiedGate): SeedSynthesisOutcome {
  return {
    kind: 'accepted',
    recipePath: join(input.outDir, SEED_RECIPE_FILE),
    recipeSha256: createHash('sha256').update(accepted.recipeText).digest('hex'),
    verify: accepted.report.counters,
  }
}

/** Writes the accepted recipe and, only when a verified need exists, `SEEDING_NEEDS.md`; returns the needs path. */
async function writeArtifacts(
  input: SeedSynthesizeInput,
  recorder: SeedSymbolicRecorder,
  accepted: VerifiedGate | null,
): Promise<string | null> {
  const needsText = renderSeedingNeeds(recorder.needs(), recorder.redact)
  if (accepted === null && needsText === null) return null
  await mkdir(input.outDir, { recursive: true })
  if (accepted !== null) await writeFile(join(input.outDir, SEED_RECIPE_FILE), accepted.recipeText)
  if (needsText === null) return null
  const needsPath = join(input.outDir, SEEDING_NEEDS_FILE)
  await writeFile(needsPath, needsText)
  return needsPath
}

/** Runs the synthesis loop until acceptance or an operator limit; see the module header for the contract. */
export async function synthesizeSeedRecipe(
  input: SeedSynthesizeInput,
): Promise<SeedSynthesisResult> {
  const { governance } = input
  const recorder = createSeedSymbolicRecorder()
  const startedMs = governance.nowMs()
  const messages: SeedSynthMessage[] = [
    { role: 'system', content: renderSeedSynthSystemPrompt() },
    { role: 'user', content: renderSeedSynthDossier(input.dossier) },
  ]
  const frozenHash = hashHead(messages)
  let kvMutations = 0
  let spendUsd = 0
  const loop: LoopState = {
    draft: null,
    lastDriftSite: null,
    verifiedPersonas: 0,
    verifiedPrivateObjects: 0,
    accepted: null,
    counters: {
      'seed.synthesize.turns': 0,
      'seed.synthesize.steps_recorded': 0,
      'seed.synthesize.needles_registered': 0,
      'seed.synthesize.needs_declared': 0,
      'seed.synthesize.clean_replay_drift': 0,
      'seed.synthesize.clean_replay_verified': 0,
      'seed.synthesize.settle_nudges': 0,
      'seed.synthesize.settle_finalizes': 0,
    },
    revision: 0,
    gatedRevision: -1,
  }
  const elapsedSec = (): number => (governance.nowMs() - startedMs) / 1000
  const limitOutcome = (): SeedSynthesisOutcome | null => {
    if (governance.signal.aborted) return { kind: 'aborted' }
    if (elapsedSec() >= governance.timeoutSec) return { kind: 'timeout' }
    if (spendUsd >= governance.budgetUsd) return { kind: 'budget_exhausted' }
    return null
  }

  let outcome: SeedSynthesisOutcome | null = null
  let turn = 0
  while (outcome === null) {
    outcome = limitOutcome()
    if (outcome !== null) break
    turn += 1
    loop.counters['seed.synthesize.turns'] = turn
    messages.push({
      role: 'user',
      content: renderSeedSynthHostFacts({
        turn,
        spendUsd,
        budgetUsd: governance.budgetUsd,
        elapsedSec: elapsedSec(),
        timeoutSec: governance.timeoutSec,
        recordedStepIds: recorder.stepIds(),
        verifiedPersonas: loop.verifiedPersonas,
        verifiedPrivateObjects: loop.verifiedPrivateObjects,
        lastDriftSite: loop.lastDriftSite,
      }),
    })
    if (hashHead(messages) !== frozenHash) kvMutations += 1
    const remainingMs = Math.max(0, governance.timeoutSec * 1000 - (governance.nowMs() - startedMs))
    const signal = AbortSignal.any([governance.signal, AbortSignal.timeout(remainingMs)])
    let result: SeedSynthTurnResult
    try {
      result = await input.driver({
        branchId: input.branchId,
        turn,
        messages: Object.freeze([...messages]),
        toolNames: SEED_SYNTH_TOOL_NAMES,
        signal,
        budgetUsd: governance.budgetUsd,
        deadlineMs: startedMs + governance.timeoutSec * 1000,
      })
    } catch (err) {
      // Only an operator limit firing mid-turn ends the loop quietly; every other driver failure surfaces.
      outcome = limitOutcome()
      if (outcome === null) throw err
      break
    }
    spendUsd += result.spendUsd
    messages.push({
      role: 'assistant',
      content: recorder.redactExact(
        JSON.stringify({
          text: result.text,
          toolCalls: result.calls.map(c =>
            c.kind === 'call'
              ? { id: c.callId, tool: c.tool, arguments: c.arguments }
              : { id: c.callId, tool: c.tool, argumentsError: c.error },
          ),
        }),
      ),
    })
    if (result.calls.length === 0) {
      const draft = loop.draft
      if (draft !== null && settleFinalizeDue(recorder, loop)) {
        const content = await settleFinalize(input, recorder, loop, draft, signal)
        messages.push({ role: 'user', content })
        if (loop.accepted !== null) outcome = acceptedOutcome(input, loop.accepted)
        continue
      }
      if (loop.counters['seed.synthesize.settle_nudges'] === 0 && recorder.needs().length === 0) {
        loop.counters['seed.synthesize.settle_nudges'] = 1
        messages.push({ role: 'user', content: settleNudge(recorder, loop) })
        continue
      }
      // A settle after a verified declare_need is the structured "cannot automate" exit, not a silent stop.
      outcome =
        recorder.needs().length > 0 ? { kind: 'needs_declared' } : { kind: 'ended_without_recipe' }
      break
    }
    for (const call of result.calls) {
      const content = await dispatchTool(input, recorder, loop, call, signal)
      messages.push({ role: 'tool', name: call.callId, content })
      if (loop.accepted !== null) break
    }
    if (loop.accepted !== null) outcome = acceptedOutcome(input, loop.accepted)
  }

  loop.counters['seed.synthesize.needles_registered'] = recorder.needleCount()
  const needsPath = await writeArtifacts(input, recorder, loop.accepted)
  const driftSite = loop.lastDriftSite
  return {
    outcome,
    stopReason: stopReasonOf(outcome),
    lastDrift:
      driftSite === null
        ? null
        : {
            stage: driftSite.stage,
            reason: driftSite.reason,
            path: driftSite.path,
            message: recorder.redact(driftSite.detail),
          },
    seedingNeedsPath: needsPath,
    spendUsd,
    counters: loop.counters,
    kvPrefix: { hash: frozenHash, mutations: kvMutations },
  }
}
