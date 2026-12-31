/**
 * SMART-TRIAGE (a + b) for scripts/merge-batch.mjs: when a batch gate fails and the failure is not main-red, a
 * triage model reads the failing tests + every member's diff BEFORE blame / solo fan-out and only decides who is
 * ejected. The model never lands anything:
 *  - each `culprit` (with cited evidence) leaves the batch; every other member re-gates together; only that passing
 *    gate lands them. A red re-gate that fails a test file no earlier gate failed on (`newFailureIn`: a second culprit)
 *    is triaged the same way, each round without the members named so far; any other red one falls back to today's
 *    path (blame -> solo fan-out -> bisect) on the re-gate's own result;
 *  - the model's claim is never a verdict: the culprits gate together on their own, beside the rest's re-gate when the
 *    pool has room, and settle after it like any gate (land on pass, today's path on that red gate's own log), so a
 *    ticket fails only on a red gate it rode in;
 *  - a LONE culprit first gates on just the test files that failed the batch (`shortRun`), at once and beside the rest.
 *    Red on its own account there, it fails right away and needs no whole gate; any other end proves nothing, and its
 *    whole gate decides as above. A short run lands nothing: its result is an outcome word, not a gate `land` takes;
 *  - no culprit, every member a culprit (nothing left to prove), a malformed reply, a timeout or a spawn error:
 *    today's path unchanged on the original red batch.
 * A gate whose every failed phase is typecheck / a static check never asks the model: that log names its culprits
 * by line, or re-running the check does, so merge-batch-static-attribution stays the one ejection path for that class.
 * The model call is the post-merge reviewer's own Claude invocation (opus-diff-review.mjs `runReviewer`: pinned
 * model, its runaway ceiling, its per-file diff cap); this module adds no numeric cap of its own.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { writeGeneratedBrief } from './log-redact.mts'
import { join, resolve, dirname } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { GitRunner } from './merge-batch-blame.mts'
import type {
  ShortRunOutcome,
  TriageConfidence,
  TriageDecision,
} from './merge-batch-decision-ledger.mts'
import { gateFailFile } from './merge-train-red-lock.mts'
import { failingTestFilesFromGateLog, openFlakyTests } from './merge-batch-main-red.mts'
import { gateFindings } from './merge-batch-static-findings.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { underTestRunner } from './pool-leases.mjs'
import { assertNever } from './merge-infra-verdict.mts'

interface DiffShard {
  readonly diff: string
}
interface OpusReviewLib {
  REVIEW_MODEL: string
  MAX_PROMPT_DIFF_BYTES: number
  collectDiffStat(cwd: string, base: string, head: string): string
  collectFileDiffs(
    cwd: string,
    base: string,
    head: string,
    files: readonly string[],
  ): Array<{ file: string; diff: string; bytes: number }>
  planDiffShards(
    fileDiffs: ReadonlyArray<{ file: string; diff: string }>,
    maxBytes: number,
  ): DiffShard[]
  runReviewer(o: {
    cwd: string
    prompt: string
    promptFile: string
    base: string
    head: string
    env: NodeJS.ProcessEnv
    shard: string
  }): Promise<{ ok: true; stdout: string } | { ok: false; reason: string }>
}
const SCRIPTS_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const opus = (await import(
  pathToFileURL(join(SCRIPTS_DIR, 'opus-diff-review.mjs')).href
)) as OpusReviewLib

export const SMART_TRIAGE_TAG = 'SMART_TRIAGE'

/** One batch member as merge-batch.mjs carries it; `carry` (origin's own landings riding first) is never ejectable. */
export interface TriageMember {
  readonly name: string
  readonly sha: string
  readonly carry?: boolean
}

interface VerdictFields {
  readonly branch: string
  readonly confidence: TriageConfidence
  readonly evidence: string
}
/** The model's verdict on one member. A `culprit` always carries non-empty evidence (parse rejects it otherwise). */
export type MemberVerdict =
  | (VerdictFields & { readonly verdict: 'culprit' })
  | (VerdictFields & { readonly verdict: 'safe' })
  | (VerdictFields & { readonly verdict: 'unsure' })
export type CulpritVerdict = Extract<MemberVerdict, { verdict: 'culprit' }>

/** The triage call's outcome: parsed verdicts, or why there are none (every failure takes today's path). */
export type TriageReply =
  | { readonly kind: 'verdicts'; readonly members: readonly MemberVerdict[] }
  | { readonly kind: 'malformed'; readonly reason: string }
  | { readonly kind: 'model_failed'; readonly reason: string }
  | { readonly kind: 'hermetic'; readonly reason: string }
  | { readonly kind: 'static_only'; readonly reason: string }

/** The model's raw text, or why the call produced none (timeout / spawn error / auth / non-zero exit). */
export type TriageModelResult =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false; readonly reason: string }
export type TriageModel = (req: {
  readonly repo: string
  readonly baseSha: string
  readonly tip: string
  readonly prompt: string
}) => Promise<TriageModelResult>

const VERDICTS: ReadonlySet<string> = new Set(['culprit', 'safe', 'unsure'])
const CONFIDENCES: ReadonlySet<string> = new Set(['high', 'med', 'low'])

const stripFence = (text: string) =>
  text
    .trim()
    .replace(/^```(?:json)?\s*\n?/i, '')
    .replace(/\n?```\s*$/, '')
    .trim()

/**
 * Strict parse of `{members:[{branch, verdict, confidence, evidence}]}` (one optional code fence allowed). Any
 * unknown branch, duplicate branch, unknown verdict / confidence, non-string evidence or evidence-free culprit makes
 * the whole reply malformed. Members the reply omits stay unnamed (never culprits). Pure.
 */
export function parseTriageReply(text: string, branches: readonly string[]): TriageReply {
  let obj: unknown
  try {
    obj = JSON.parse(stripFence(text))
  } catch (err) {
    return { kind: 'malformed', reason: `not JSON: ${(err as Error).message}` }
  }
  const list = (obj as { members?: unknown } | null)?.members
  if (!Array.isArray(list)) return { kind: 'malformed', reason: 'no members array' }
  const known = new Set(branches)
  const seen = new Set<string>()
  const members: MemberVerdict[] = []
  for (const m of list as unknown[]) {
    const r = (m ?? {}) as Record<string, unknown>
    const { branch, verdict, confidence, evidence } = r
    if (typeof branch !== 'string' || !known.has(branch))
      return { kind: 'malformed', reason: `unknown branch ${JSON.stringify(branch)}` }
    if (seen.has(branch)) return { kind: 'malformed', reason: `duplicate branch ${branch}` }
    seen.add(branch)
    if (typeof verdict !== 'string' || !VERDICTS.has(verdict))
      return { kind: 'malformed', reason: `bad verdict for ${branch}` }
    if (typeof confidence !== 'string' || !CONFIDENCES.has(confidence))
      return { kind: 'malformed', reason: `bad confidence for ${branch}` }
    if (typeof evidence !== 'string')
      return { kind: 'malformed', reason: `bad evidence for ${branch}` }
    if (verdict === 'culprit' && !evidence.trim())
      return { kind: 'malformed', reason: `culprit ${branch} cites no evidence` }
    members.push({
      branch,
      verdict: verdict as MemberVerdict['verdict'],
      confidence: confidence as TriageConfidence,
      evidence,
    } as MemberVerdict)
  }
  return { kind: 'verdicts', members }
}

/** Everything the model reads: failing tests + gate excerpt, base-red / open-flaky lists, each member's diff. */
export interface TriageInput {
  readonly failingTests: readonly string[]
  readonly gateExcerpt: string
  readonly baseRed: readonly string[]
  readonly openFlaky: readonly string[]
  readonly members: ReadonlyArray<{
    readonly branch: string
    readonly sha: string
    readonly stat: string
    readonly patch: string
  }>
}

/** The reviewer's per-file excerpt handling (cut at a line, explicit marker) over every file of a diff, all shards. */
const sized = (items: ReadonlyArray<{ file: string; diff: string }>) =>
  opus
    .planDiffShards(items, opus.MAX_PROMPT_DIFF_BYTES)
    .map(s => s.diff)
    .join('')

/** Gather the triage input from git and the gate log (member diffs against their merge-base with `baseSha`). */
export function collectTriageInput(
  git: GitRunner,
  repo: string,
  o: {
    readonly baseSha: string
    readonly group: readonly TriageMember[]
    readonly gateLog: string
    readonly baseRed: readonly string[]
    readonly openFlaky: readonly string[]
  },
): TriageInput {
  const lines = o.gateLog.split('\n')
  const first = lines.findIndex(l => gateFailFile(l) !== null)
  const gateExcerpt = sized([
    { file: 'gate log', diff: lines.slice(Math.max(first, 0)).join('\n') },
  ])
  const members = o.group.map(m => {
    const mb = git(repo, ['merge-base', o.baseSha, m.sha], { allowFail: true })
    const from = mb.ok && mb.out ? mb.out : o.baseSha
    const names = git(repo, ['diff', '--no-renames', '--name-only', from, m.sha]).out
    const files = names.split('\n').filter(Boolean)
    const patch = sized(opus.collectFileDiffs(repo, from, m.sha, files))
    return { branch: m.name, sha: m.sha, stat: opus.collectDiffStat(repo, from, m.sha), patch }
  })
  return {
    failingTests: failingTestFilesFromGateLog(o.gateLog),
    gateExcerpt,
    baseRed: o.baseRed,
    openFlaky: o.openFlaky,
    members,
  }
}

/** The triage prompt: the evidence, the decision rule and the strict reply shape. Pure. */
export function buildTriagePrompt(input: TriageInput): string {
  const list = (xs: readonly string[]) =>
    xs.length ? xs.map(x => `- ${x}`).join('\n') : '- (none)'
  const members = input.members
    .map(
      m =>
        `### branch ${m.branch} @ ${m.sha}\n\n\`\`\`\n${m.stat}\`\`\`\n\n\`\`\`diff\n${m.patch}\`\`\`\n`,
    )
    .join('\n')
  return `You are triaging a FAILED merge-batch gate. Several branches were merged together onto main and the
test gate went red. Main itself is not red. Decide which branch(es) caused the failure.

Rules:
- Name a branch "culprit" ONLY when you can cite the failing test (with its assertion) AND the line of that
  branch's diff that causes it. Put both in "evidence".
- Name a branch "safe" when its diff cannot affect the failing tests; otherwise "unsure".
- A culprit leaves the batch; every other branch is re-gated together and lands only if that gate passes; the
  culprits are then gated on their own.
- Tests also red on main (base-red) or with an open flaky record are not caused by any branch.

## Failing test files
${list(input.failingTests)}

## Base-red tests (fail on main too)
${list(input.baseRed)}

## Open flaky-ledger tests
${list(input.openFlaky)}

## Gate log (from the first failure)
\`\`\`
${input.gateExcerpt}\`\`\`

## Batch members
${members}
Reply with ONLY this JSON object, one entry per branch:
{"members":[{"branch":"<branch>","verdict":"culprit"|"safe"|"unsure","confidence":"high"|"med"|"low","evidence":"<failing test + causing diff line>"}]}
`
}

/**
 * A node:test run without a reviewer stub never calls a real model. The test marker is NODE_TEST_CONTEXT or this
 * process's own `--test` execArgv (`--test-isolation=none` batches set no NODE_TEST_CONTEXT); a KOVO_STATE_DIR is
 * no opt-out, since the gate hands every suite child its own fresh one.
 */
const isHermetic = (env: NodeJS.ProcessEnv) =>
  (underTestRunner(env) || underTestRunner()) && !env.KOVO_OPUS_REVIEW_CMD

/** The post-merge reviewer's Claude invocation (`runReviewer`): pinned model, its own timeout + routes. */
export function reviewerTriageModel(env: NodeJS.ProcessEnv = process.env): TriageModel | null {
  if (isHermetic(env)) return null
  return async ({ repo, baseSha, tip, prompt }) => {
    const dir = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-smart-triage-'))
    try {
      const promptFile = join(dir, 'prompt.md')
      writeGeneratedBrief(promptFile, prompt)
      const rr = await opus.runReviewer({
        cwd: repo,
        prompt,
        promptFile,
        base: baseSha,
        head: tip,
        env,
        shard: 'triage',
      })
      return rr.ok ? { ok: true, text: rr.stdout } : { ok: false, reason: rr.reason }
    } catch (err) {
      return { ok: false, reason: `triage model error: ${(err as Error)?.message ?? err}` }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

/** Ask the model; a null model (hermetic) or a failed call is a no-verdict reply. */
export async function askTriage(
  model: TriageModel | null,
  req: Parameters<TriageModel>[0],
  branches: readonly string[],
): Promise<TriageReply> {
  if (!model) return { kind: 'hermetic', reason: 'hermetic test run: no triage model' }
  let r: TriageModelResult
  try {
    r = await model(req)
  } catch (err) {
    r = { ok: false, reason: `triage model error: ${(err as Error)?.message ?? err}` }
  }
  return r.ok ? parseTriageReply(r.text, branches) : { kind: 'model_failed', reason: r.reason }
}

/** The decision a reply implies for `group`: eject the culprits and re-gate the rest, or today's path. Pure. */
export type TriagePlan<M extends TriageMember> =
  | {
      readonly kind: 'eject'
      readonly culprits: ReadonlyArray<{ readonly member: M; readonly verdict: CulpritVerdict }>
      readonly rest: readonly M[]
    }
  | { readonly kind: 'fallback'; readonly reason: string }

/**
 * The carried base members (`origin/<base>`) the reply names culprit: like blame and split, triage never ejects the
 * base, so `planTriage` drops them and `runSmartTriage` ledgers each as `refused_base_member`. Pure.
 */
function refusedBaseMembers<M extends TriageMember>(
  group: readonly M[],
  reply: TriageReply,
): ReadonlyArray<{ readonly member: M; readonly verdict: CulpritVerdict }> {
  if (reply.kind !== 'verdicts') return []
  return group.flatMap(m => {
    const v = m.carry ? reply.members.find(x => x.branch === m.name) : undefined
    return v?.verdict === 'culprit' ? [{ member: m, verdict: v }] : []
  })
}

export function planTriage<M extends TriageMember>(
  group: readonly M[],
  reply: TriageReply,
): TriagePlan<M> {
  switch (reply.kind) {
    case 'malformed':
    case 'model_failed':
    case 'hermetic':
    case 'static_only':
      return { kind: 'fallback', reason: `${reply.kind}: ${reply.reason}` }
    case 'verdicts': {
      const named = new Map<string, CulpritVerdict>()
      for (const v of reply.members) if (v.verdict === 'culprit') named.set(v.branch, v)
      for (const r of refusedBaseMembers(group, reply)) named.delete(r.member.name)
      const culprits = group.flatMap(m => {
        const verdict = named.get(m.name)
        return verdict ? [{ member: m, verdict }] : []
      })
      if (!culprits.length) return { kind: 'fallback', reason: 'no culprit named' }
      const rest = group.filter(m => !named.has(m.name))
      if (!rest.length) return { kind: 'fallback', reason: 'every member named culprit' }
      return { kind: 'eject', culprits, rest }
    }
    default:
      return assertNever(reply)
  }
}

/** The structured SMART_TRIAGE telemetry line (one per triaged red batch). */
export function formatSmartTriageLine(s: {
  batch: string
  culprits: readonly string[]
  regate: readonly string[]
  fallback?: string
}): string {
  const csv = (xs: readonly string[]) => (xs.length ? xs.join(',') : '-')
  const tail = s.fallback === undefined ? '' : ` fallback=${JSON.stringify(s.fallback)}`
  return `${SMART_TRIAGE_TAG} batch=${s.batch} culprits=${csv(s.culprits)} regate=${csv(s.regate)}${tail}`
}

export interface SmartTriageIo<M extends TriageMember, R> {
  /** The batch id (the red batch's gated tip) for the ledger + telemetry. */
  readonly batch: string
  readonly triage: (group: readonly M[]) => Promise<TriageReply>
  /** Waiting tickets that join the rest's one re-gate (merge-batch-top-up.mts); never the culprits' own gate. */
  readonly topUp: (rest: readonly M[]) => Promise<readonly M[]>
  /** Gate `members` together, once, on the current base (the rest, then the model-named culprits). */
  readonly regate: (members: readonly M[]) => Promise<R>
  /** Did the re-gate pass with >= 1 gated member? */
  readonly isPass: (result: R) => boolean
  /** Land a passing re-gate. */
  readonly land: (result: R) => Promise<void>
  /** The test files that failed the red batch and are not red on main too. */
  readonly failing: readonly string[]
  /**
   * Gate the lone culprit on `files` only. `failed_alone`: it is settled GATE_FAILED already. Never rejects, and never
   * lands or re-gates anything.
   */
  readonly shortRun: (
    culprit: M,
    files: readonly string[],
  ) => Promise<{ readonly outcome: ShortRunOutcome; readonly runMs: number }>
  /** Settle those of `members` whose commits the rest landed as NOOP; returns the others. */
  readonly settleLanded: (members: readonly M[]) => readonly M[]
  /** Has the pool room for the culprits' gate beside the rest's? */
  readonly roomBeside: () => Promise<boolean>
  /** The rest's red re-gate: triaged again on a new failing test (`newFailureIn`), else blame -> split. */
  readonly restFailed: (result: R) => Promise<void>
  /** The culprits' own red gate: blame -> solo fan-out -> bisect, or a solo GATE_FAILED. */
  readonly culpritsFailed: (result: R) => Promise<void>
  /** Today's path on the original red batch. */
  readonly fallback: () => Promise<void>
  /** Decision-ledger sink (merge-batch-decision-ledger `triage_*` rows; a dry run records nothing). */
  readonly record: (row: TriageDecision) => void
  readonly say: (line: string) => void
}

/**
 * Red batch triage: ledger every verdict, then take the culprits out and re-gate the rest once (land on PASS, today's
 * path on the re-gate's result when red; waiting tickets may join it), or take today's path on the original batch. Never lands without a pass and
 * never fails a ticket on the model's word: the culprits always gate on their own and settle on that gate, a lone one
 * on its short run when that is red.
 */
export async function runSmartTriage<M extends TriageMember, R>(
  group: readonly M[],
  io: SmartTriageIo<M, R>,
): Promise<void> {
  const reply = await io.triage(group)
  if (reply.kind === 'verdicts')
    for (const v of reply.members) io.record({ kind: 'triage_verdict', batch: io.batch, ...v })
  for (const r of refusedBaseMembers(group, reply))
    io.record({
      kind: 'refused_base_member',
      batch: io.batch,
      branch: r.member.name,
      evidence: r.verdict.evidence,
    })
  const plan = planTriage(group, reply)
  switch (plan.kind) {
    case 'fallback':
      io.record({ kind: 'triage_fallback', batch: io.batch, reason: plan.reason })
      io.say(
        formatSmartTriageLine({ batch: io.batch, culprits: [], regate: [], fallback: plan.reason }),
      )
      return io.fallback()
    case 'eject': {
      const regate = plan.rest.map(m => m.name)
      io.say(
        formatSmartTriageLine({
          batch: io.batch,
          culprits: plan.culprits.map(c => c.member.name),
          regate,
        }),
      )
      for (const c of plan.culprits) {
        io.record({
          kind: 'triage_eject',
          batch: io.batch,
          branch: c.member.name,
          evidence: c.verdict.evidence,
        })
      }
      const culprits = plan.culprits.map(c => c.member)
      const short = startShortRun(culprits, io)
      const rest = [...plan.rest, ...(await io.topUp(plan.rest))]
      const beside = short === null && (await io.roomBeside())
      const restGate = io.regate(rest)
      let restGates = true
      const restGated = () => void (restGates = false)
      restGate.then(restGated, restGated)
      // A red rest re-gate proves nothing against the culprits and a green one only that the set holds the cause (or
      // the first red was a flake): each culprit's verdict comes from a gate it actually rode in. That gate runs beside
      // the rest's when the pool has room, but always settles after it, so a passing culprit never moves the base
      // under the rest.
      const gateBeside = () => {
        const gate = io.regate(culprits)
        gate.catch(() => {}) // a fault of the rest's settle comes first; this one is rethrown below
        return { gate }
      }
      const early = beside ? gateBeside() : null
      const afterShort = async (outcome: ShortRunOutcome) => {
        if (outcome === 'failed_alone') return outcome
        const room = restGates && (await io.roomBeside())
        return room && restGates ? gateBeside() : null
      }
      const own = short === null ? Promise.resolve(early) : short.then(afterShort)
      own.catch(() => {}) // as above
      await settleGate(rest, restGate, io.restFailed, io)
      const culpritGate = await own
      // Failed already, before the rest landed: only its commits landing with the rest change that.
      if (culpritGate === 'failed_alone') return void io.settleLanded(culprits)
      return settleGate(culprits, culpritGate?.gate ?? io.regate(culprits), io.culpritsFailed, io)
    }
    default:
      return assertNever(plan)
  }
}

/** Start and ledger the short run of a lone culprit; null when there is not exactly one, or no test file to run. */
function startShortRun<M extends TriageMember, R>(
  culprits: readonly M[],
  io: SmartTriageIo<M, R>,
): Promise<ShortRunOutcome> | null {
  const [culprit, ...others] = culprits
  if (!culprit || others.length || !io.failing.length) return null
  const files = io.failing
  const run = io.shortRun(culprit, files).then(({ outcome, runMs }) => {
    const at = { batch: io.batch, branch: culprit.name, files }
    io.record({ kind: 'triage_short_run', ...at, outcome, runMs })
    return outcome
  })
  run.catch(() => {}) // a fault of the top-up or the rest comes first
  return run
}

/**
 * The lines of `batchLog` about those of `files` that `shortLog` does not name as failing: the short run's log is the
 * failed ticket's gate log, and its repair has to hear of every file the batch gate failed on. Pure.
 */
export function batchFailuresNotIn(
  shortLog: string,
  batchLog: string,
  files: readonly string[],
): string[] {
  const named = new Set(failingTestFilesFromGateLog(shortLog))
  const missing = new Set(files.filter(f => !named.has(f)))
  let inBlock = false
  return batchLog.split('\n').filter(line => {
    const file = gateFailFile(line)
    // A failing file's cases follow it, indented.
    inBlock = file === null ? inBlock && /^\s+\S/.test(line) : missing.has(file)
    return inBlock
  })
}

/** Settle `members` on their gate: land on PASS, else `failed` with the red result. */
async function settleGate<M extends TriageMember, R>(
  members: readonly M[],
  gate: Promise<R>,
  failed: (result: R) => Promise<void>,
  io: SmartTriageIo<M, R>,
): Promise<void> {
  const again = await gate
  const pass = io.isPass(again)
  io.record({
    kind: 'triage_regate',
    batch: io.batch,
    branches: members.map(m => m.name),
    outcome: pass ? 'pass' : 'fail',
  })
  return pass ? io.land(again) : failed(again)
}

/**
 * Does a red retest fail a test file no earlier red gate of this group failed on? Then a second culprit hides in it and
 * the model is asked again; on known files alone it already gave its answer, so the group splits. `seen` grows by both.
 */
export function newFailureIn(
  gateLog: string,
  seen: readonly string[],
): { readonly isNew: boolean; readonly seen: readonly string[] } {
  const failing = failingTestFilesFromGateLog(gateLog)
  return {
    isNew: failing.some(f => !seen.includes(f)),
    seen: [...new Set([...seen, ...failing])],
  }
}

/** merge-batch.mjs wiring: the red result's members, gate log and the batch's re-gate / land / fallback hooks. */
export interface RedBatch<M extends TriageMember> {
  readonly baseSha: string
  readonly tip: string
  readonly group: readonly M[]
}

/**
 * One triage runner per merge-batch run: binds the git runner, state dir (open FLAKY records) and model
 * (`model` injected by tests, else the reviewer's Claude invocation; null in hermetic test runs). The caller's
 * `record` hook is the run's decision ledger (dry runs write no rows). A re-gate passes only with >= 1 gated member
 * (conflict / NOOP drops excluded).
 */
export function createSmartTriage(o: {
  readonly git: GitRunner
  readonly repo: string
  readonly opts: { readonly stateDir: string }
  readonly model: TriageModel | null | undefined
  readonly say: (line: string) => void
}) {
  const model = o.model === undefined ? reviewerTriageModel() : o.model
  return <
    M extends TriageMember,
    R extends { readonly group: readonly M[]; readonly pass: boolean },
  >(
    res: RedBatch<M>,
    hooks: Omit<SmartTriageIo<M, R>, 'batch' | 'triage' | 'say' | 'isPass' | 'failing'> & {
      readonly gateLog: string
      readonly baseRed: readonly string[]
    },
  ) =>
    runSmartTriage(res.group, {
      ...hooks,
      batch: res.tip.slice(0, 12),
      say: o.say,
      isPass: r => r.group.length > 0 && r.pass,
      failing: failingTestFilesFromGateLog(hooks.gateLog).filter(f => !hooks.baseRed.includes(f)),
      triage: async group => {
        // Static-only red (typecheck / `static:` phases): the line-blame path owns it, the model is never asked.
        const found = gateFindings(hooks.gateLog)
        if (found.kind !== 'other')
          return {
            kind: 'static_only',
            reason: `line blame owns a static-only red gate (${found.kind})`,
          }
        let input: TriageInput
        try {
          const openFlaky = [...openFlakyTests(o.opts.stateDir)].sort()
          const base = {
            baseSha: res.baseSha,
            group,
            gateLog: hooks.gateLog,
            baseRed: hooks.baseRed,
          }
          input = collectTriageInput(o.git, o.repo, { ...base, openFlaky })
        } catch (err) {
          return { kind: 'model_failed', reason: `triage input: ${(err as Error)?.message ?? err}` }
        }
        const req = {
          repo: o.repo,
          baseSha: res.baseSha,
          tip: res.tip,
          prompt: buildTriagePrompt(input),
        }
        return askTriage(
          model,
          req,
          group.map(m => m.name),
        )
      },
    })
}
