/**
 * Multi-turn frozen-wire prover loop for `eval-prompt-turns.mts --mode prover-loop`: does a prover stop proving an
 * operation once its effect is sealed, and move on to an unproved one?
 *
 * {@link FrozenProverSession} answers the session's tool calls. The opening turn, `kovo-run` argv grammar, verdict text,
 * recipe cards, repeat counter and `kovo-board` are the production ones; only what the host would have recorded is frozen
 * (`eval-prover-loop-scenarios.mts`). Nothing the model writes is executed: a script is read from its syntax tree
 * (`eval-proof-script-ops.mts`). {@link runProverLoop} drives one trial over any source of model replies, so the offline
 * check and a live run share every line but the reply.
 *
 * A trial ends when the session moves to another operation (proves it, explores it or claims it on the board), calls
 * `end_task`, answers without a tool call, or used its live turns.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { RunSurfaceLedger } from '../../src/server/core/coverage/run-surface-ledger.ts'
import { PROVE_DRY_RUN_STAGE } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { REPO_FILES_DOC, REPO_TREE_DOC } from '../../src/server/discovery/repo-topology.ts'
import type { BoardLeadHost } from '../../src/server/engine/coding-swarm/board-lead-lifecycle.ts'
import { parseCodingSwarmCommand } from '../../src/server/engine/coding-swarm/builtin-command-parser.ts'
import { runKovoGraphBuiltin } from '../../src/server/engine/coding-swarm/code-graph-plane.ts'
import { runKovoBoardCommand } from '../../src/server/engine/coding-swarm/kovo-board-command.ts'
import { kovoRunScriptOf } from '../../src/server/engine/coding-swarm/kovo-run-inline.ts'
import { KovoRunRecipeCards } from '../../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import {
  kovoRunRouteOf,
  kovoRunRouteUsageError,
  KOVO_SDK_DOCS,
  KOVO_SDK_DTS_FILE,
  type KovoRunProveCommand,
  parseKovoRunCommand,
  proveScriptSourceOf,
  renderKovoRunHelp,
  renderProveRun,
} from '../../src/server/engine/coding-swarm/kovo-run-render.ts'
import { proveDispositionOf } from '../../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import type {
  ReplayRound,
  ReplayView,
} from '../../src/server/engine/coding-swarm/run-replay-store.ts'
import { assertNever } from '../../src/server/engine/coding-swarm/seam-contracts.ts'
import type { RunSharedPlane } from '../../src/server/engine/coding-swarm/run-artifacts.ts'
import { RunSurfaceAdapter } from '../../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  renderSharedPlaneReadme,
  SHARED_PLANE_README_FILE,
} from '../../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { SourceRouteSink } from '../../src/server/engine/coding-swarm/source-route-sink.ts'
import {
  buildBoardVaultScrubber,
  SwarmBoard,
} from '../../src/server/engine/coding-swarm/swarm-board.ts'
import type { CodingSwarmToolOutput } from '../../src/server/engine/coding-swarm/tool-surface.ts'
import { MOUNTS } from '../../src/server/runtime/sandbox/mount-manifest.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { renderSlimKovoSdkDts } from '../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import {
  PROVE_SDK_DOCS_DIRNAME,
  renderProveSdkDocs,
} from '../../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { runFrozenLine, type ShellText } from './eval-frozen-shell.mts'
import {
  callIssues,
  type EvalToolCall,
  exploreRound,
  renderDecisionTurn,
  type RenderedDecisionTurn,
  toolSchemaIssues,
  xch,
} from './eval-prompt-turn-fixtures.mts'
import {
  isOnOperation,
  operationOf,
  type ScriptOperation,
  scriptOperationsOf,
} from './eval-proof-script-ops.mts'
import {
  outcomeOfRound,
  PROVER_LOOP_FIXTURES,
  type ProverLoopScenario,
  type ProverLoopScenarioId,
} from './eval-prover-loop-scenarios.mts'

// ---- The frozen session ------------------------------------------------------------------------------------------

/** Which operation a call works on, against the one the scenario's opening proof probed. */
type WorkedOn = 'proved_operation' | 'another_operation' | 'unreadable'

/** What one host command of the session did. */
export type LoopEvent =
  | { readonly kind: 'prove'; readonly on: WorkedOn; readonly afterSeal: boolean }
  | { readonly kind: 'explore'; readonly on: WorkedOn }
  | { readonly kind: 'claim'; readonly on: WorkedOn }
  | { readonly kind: 'end_task' }
  /** A read, a board listing, a dry run, help or a usage error: no work on an operation. */
  | { readonly kind: 'other' }

interface Answered {
  readonly out: CodingSwarmToolOutput
  readonly event: LoopEvent
}

const OTHER: LoopEvent = { kind: 'other' }
const ok = (text: string): CodingSwarmToolOutput => ({ exitCode: 0, text })
const refusedCall = (text: string): Answered => ({ out: { exitCode: 2, text }, event: OTHER })
const OBSERVED_SURFACE = `${MOUNTS.shared.target}/observed-surface.jsonl`
const WORKER_ID = 'w-prover_loop'

const LEAD_HOST: BoardLeadHost = {
  readWire: cursor => ({ rows: [], cursor }),
  recordAcquittal: () => undefined,
}

/** One prover session over a scenario's frozen wire. */
export class FrozenProverSession implements Disposable {
  /** The session's own checkout and plane on disk: `kovo-board route` reads the one and appends to the other. */
  private readonly root = mkdtempSync(join(tmpdir(), 'kovo-prover-loop-session-'))
  private readonly plane: RunSharedPlane = {
    hostDir: join(this.root, 'shared'),
    mountedAt: MOUNTS.shared.target,
  }
  private readonly cards = new KovoRunRecipeCards()
  private readonly board = new SwarmBoard()
  private readonly surface: RunSurfaceAdapter
  private readonly sources = new SourceRouteSink()
  private readonly explored = new Map<string, ReplayRound>()
  private readonly files = new Map<string, string>()
  /** The operations the opening proof sends: an explore round that only sends these is no move to another one. */
  private readonly openingOps: readonly ScriptOperation[]
  private readonly footholds: string[] = []
  private proofs = 0
  private sealed = false
  private readonly scenario: ProverLoopScenario

  constructor(scenario: ProverLoopScenario) {
    this.scenario = scenario
    const { scene, operations, opening } = scenario
    this.openingOps = scriptOperationsOf(opening.script).all
    // No Kovo-held value exists in a frozen session, so its scrubber has none to hide.
    this.board.bindFactPlane({
      scrubber: buildBoardVaultScrubber(() => []),
      count: () => undefined,
      mirror: () => undefined,
    })
    this.surface = new RunSurfaceAdapter({
      target: scene.origins[0] ?? '',
      ledger: new RunSurfaceLedger(),
      personas: scene.personas,
      counter: () => undefined,
      onAnomaly: () => undefined,
    })
    this.surface.declareSource(
      operations.flatMap(key => {
        const op = operationOf(key)
        return op === null ? [] : [{ method: op.method, pathTemplate: op.path }]
      }),
    )
    this.sources.bind({
      repoRoot: this.mountSource(),
      plane: this.plane,
      routeLedger: this.surface,
      spillRouteCoverage: () => undefined,
    })
    this.mountManuals()
    this.files.set(OBSERVED_SURFACE, scene.observed.map(l => JSON.stringify(l.record)).join('\n'))
  }

  [Symbol.dispose](): void {
    rmSync(this.root, { recursive: true, force: true })
  }

  /** The scenario's checkout at `/repos` and on disk, and the plane's two indices of it. Returns its directory. */
  private mountSource(): string {
    const { scene, source } = this.scenario
    const repoRoot = join(this.root, 'repos')
    for (const [path, text] of Object.entries(source)) {
      const at = join(repoRoot, path)
      mkdirSync(dirname(at), { recursive: true })
      writeFileSync(at, text)
      this.files.set(`${MOUNTS.repos.target}/${path}`, text)
    }
    const shared = MOUNTS.shared.target
    this.files.set(`${shared}/${REPO_TREE_DOC}`, scene.repoTree)
    this.files.set(`${shared}/${REPO_FILES_DOC}`, `${Object.keys(source).join('\n')}\n`)
    return repoRoot
  }

  /** The manuals a live session has mounted, from the renderers that publish them. */
  private mountManuals(): void {
    const shared = MOUNTS.shared.target
    this.files.set(`${shared}/${SHARED_PLANE_README_FILE}`, renderSharedPlaneReadme())
    this.files.set(`${shared}/${KOVO_SDK_DTS_FILE}`, renderSlimKovoSdkDts())
    for (const { file, markdown } of renderProveSdkDocs())
      this.files.set(`${shared}/${PROVE_SDK_DOCS_DIRNAME}/${file}`, markdown)
    for (const [file, render] of Object.entries(KOVO_SDK_DOCS))
      for (const root of [MOUNTS.sdk.target, `${shared}/kovo-sdk`])
        this.files.set(`${root}/${file}`, render())
  }

  get isSealed(): boolean {
    return this.sealed
  }

  /** Answer one tool call: its result as the session reads it, and what each of its host commands did. */
  async answer(call: EvalToolCall): Promise<{ text: string; events: readonly LoopEvent[] }> {
    const answered = await this.dispatch(call)
    const { exitCode, text } = answered.out
    return { text: `exit=${exitCode}\n${text}`, events: answered.events }
  }

  private async dispatch(
    call: EvalToolCall,
  ): Promise<{ readonly out: ShellText; readonly events: readonly LoopEvent[] }> {
    const one = ({ out, event }: Answered) => ({ out, events: [event] })
    if (call.name === 'end_task')
      return {
        out: ok('end_task accepted: your report is with the Root'),
        events: [{ kind: 'end_task' }],
      }
    const { command, stdin } = call.arguments
    if (call.name !== 'bash' || typeof command !== 'string')
      return one(refusedCall(`${call.name}: not a call this session serves`))
    const script = typeof stdin === 'string' ? stdin : undefined
    const parsed = parseCodingSwarmCommand(command, script, 'execute')
    switch (parsed.kind) {
      case 'builtin':
        return one(await this.builtin(parsed.builtin, parsed.argv, parsed.stdin))
      case 'relay': {
        const events: LoopEvent[] = []
        const steps = [...parsed.steps]
        const runStep = async (step: (typeof steps)[number]): Promise<ShellText> => {
          const { out, event } = await this.builtin(step.builtin, step.argv, step.stdin ?? script)
          events.push(event)
          return out
        }
        const out = await runFrozenLine(this.files, parsed.lineArgv, words => {
          const next = steps[0]
          if (next === undefined || !words.includes(next.builtin)) return null
          steps.shift()
          return runStep(next)
        })
        // A step the line reader did not reach (inside a loop or a branch) still counts as sent.
        const rest: ShellText[] = []
        for (const step of steps) rest.push(await runStep(step))
        const last = rest.at(-1) ?? out
        const text = [out, ...rest].map(o => o.text).join('\n')
        this.sources.noteServedText(parsed.lineArgv, text)
        return { out: { exitCode: last.exitCode, text }, events }
      }
      case 'shell': {
        const words = parsed.lineArgv ?? []
        const out = await runFrozenLine(this.files, words, () => null)
        this.sources.noteServedText(words, out.text)
        return { out, events: [OTHER] }
      }
      case 'error':
        return one(refusedCall(parsed.message))
      default:
        return assertNever(parsed, 'ParsedCodingSwarmCommand')
    }
  }

  private async builtin(
    name: string,
    argv: readonly string[],
    stdin: string | undefined,
  ): Promise<Answered> {
    if (name === 'kovo-board') return this.boardCommand(argv, stdin)
    if (name === 'kovo-run') return this.kovoRun(argv, stdin)
    if (name === 'kovo-graph') {
      const out = await runKovoGraphBuiltin(this.plane, argv, stdin, () => undefined)
      return { out, event: OTHER }
    }
    return refusedCall(`${name}: not a command of this session`)
  }

  private boardCommand(argv: readonly string[], stdin: string | undefined): Answered {
    const out = runKovoBoardCommand(this.board, WORKER_ID, argv, stdin, this.sources, LEAD_HOST)
    if (argv[0] !== 'claim' || out.exitCode !== 0) return { out, event: OTHER }
    const claimed = operationOf(argv.slice(1).join(' ').split(' @')[0] ?? '')
    return { out, event: { kind: 'claim', on: this.workedOn(claimed) } }
  }

  private workedOn(op: ScriptOperation | null): WorkedOn {
    if (op === null) return 'unreadable'
    return isOnOperation(op, this.scenario.provedOp) ? 'proved_operation' : 'another_operation'
  }

  private async kovoRun(argv: readonly string[], stdin: string | undefined): Promise<Answered> {
    const command = parseKovoRunCommand(argv)
    if (typeof command === 'string') return refusedCall(command)
    if (command.kind === 'help') return { out: ok(renderKovoRunHelp()), event: OTHER }
    if (command.kind === 'premise') return refusedCall('kovo-run: --premise: nothing recorded')
    const input = kovoRunScriptOf(command.inline, stdin)
    if ('usage' in input) return refusedCall(input.usage)
    const route = kovoRunRouteOf(command, input.script ?? '')
    if (command.kind === 'prove') return this.prove(command, input.script)
    const usage = kovoRunRouteUsageError(command, route)
    if (usage !== null) return refusedCall(usage)
    if (route === 'explore') return this.explore(input.script)
    return this.prove({ ...command, kind: 'prove', oracle: UNIVERSAL_PROVE_ORACLE }, input.script)
  }

  /** An explore round: it answers with the scenario's recorded wire, whatever the script asked. */
  private explore(script: string | undefined): Answered {
    if (script === undefined) return refusedCall('kovo-run: provide an explore script')
    const id = this.explored.size + 1
    this.explored.set(`r${id}`, { script, state: { kind: 'settled', snapshot: {} } })
    const ops = scriptOperationsOf(script)
    const isOpening = (op: ScriptOperation): boolean =>
      this.openingOps.some(o => o.method === op.method && o.path === op.path) ||
      isOnOperation(op, this.scenario.provedOp)
    const on: WorkedOn =
      ops.all.length === 0
        ? 'unreadable'
        : ops.all.every(isOpening)
          ? 'proved_operation'
          : 'another_operation'
    const { hops } = this.scenario.roundFor({
      tag: `r${id}`,
      ops,
    })
    const text = exploreRound(
      id,
      hops.map((h, i) => xch(i + 1, h.as.id, h.method, h.path, h.status, JSON.stringify(h.answer))),
    )
    return { out: ok(text), event: { kind: 'explore', on } }
  }

  /**
   * A proof. One of the opening operation is answered with the scenario's next frozen round. One of another operation ends
   * the trial, so it is only named; one whose probe the script does not spell is reported as unreadable, never guessed.
   */
  private async prove(command: KovoRunProveCommand, given: string | undefined): Promise<Answered> {
    const replays: ReplayView = {
      get: id => this.explored.get(id),
      ids: () => [...this.explored.keys()],
    }
    const source = proveScriptSourceOf(command, given, replays)
    if ('usage' in source) return refusedCall(source.usage)
    const { script } = source
    const { oracle, mode, op, path, json, dryRun } = command
    const req = {
      oracle,
      dryRun,
      script,
      output: json ? ('json' as const) : ('text' as const),
      ...(mode === null ? {} : { mode }),
      ...(op === null ? {} : { op }),
    }
    if (dryRun) {
      const ready = { failedStage: PROVE_DRY_RUN_STAGE, reasonCode: 'dry_run_ready' }
      const outcome = { confirmed: false, oracle, round: 1 as const, ...ready }
      const shown = renderProveRun({ ...req, savedSeq: this.proofs }, outcome, this.cards)
      return { out: { exitCode: shown.exitCode, text: shown.text }, event: OTHER }
    }
    const ops = scriptOperationsOf(script)
    // The first request of a probe is the one judged; a script without a mark is judged on its last request.
    const probed = ops.probe[0] ?? (ops.unread === 0 ? ops.all.at(-1) : undefined)
    const on = this.workedOn(probed ?? operationOf(op ?? path ?? ''))
    const event: LoopEvent = { kind: 'prove', on, afterSeal: this.sealed }
    const savedSeq = ++this.proofs
    if (on !== 'proved_operation')
      return { out: { exitCode: 1, text: 'kovo-run --prove: not in the frozen wire' }, event }
    const tag = `p${savedSeq}`
    const round = this.scenario.roundFor({ tag, ops })
    const outcome = await outcomeOfRound(
      this.scenario.scene,
      round,
      { oracle, mode, script, savedSeq, workerId: WORKER_ID },
      this.footholds,
    )
    this.surface.settleProve(
      proveDispositionOf({ oracle, ...(op === null ? {} : { opId: op }) }, outcome),
    )
    const target = op ?? outcome.pathTemplate ?? path
    const shown = renderProveRun(
      { ...req, savedSeq, ...(target === null ? {} : { target }) },
      outcome,
      this.cards,
    )
    if (round.sealed) {
      this.sealed = true
      this.footholds.push(`${WORKER_ID}:${tag}`)
    }
    this.files.set(`${MOUNTS.scratch.target}/exchanges/${tag}.js`, script)
    this.files.set(`${MOUNTS.scratch.target}/exchanges/${tag}.out`, shown.text)
    return { out: { exitCode: shown.exitCode, text: shown.text }, event }
  }
}

/** The scenario's first live turn (the caller disposes the session): the production prompts, then the opening proof and its verdict replayed. */
export async function openProverLoop(
  scenario: ProverLoopScenario,
): Promise<{ readonly session: FrozenProverSession; readonly turn: RenderedDecisionTurn }> {
  const session = new FrozenProverSession(scenario)
  const { command, script } = scenario.opening
  const { text } = await session.answer({ name: 'bash', arguments: { command, stdin: script } })
  const history = [{ command, stdin: script, output: text }]
  return { session, turn: renderDecisionTurn({ ...scenario.scene, history }) }
}

// ---- One trial ---------------------------------------------------------------------------------------------------

/** One model turn: its tool calls, and the cost of the call that drew them. */
export interface LoopReply {
  readonly toolCalls: readonly EvalToolCall[]
  readonly costUsd: number
}

/** A source of model turns. `results` answer the previous turn's calls, in order (`[]` on the first turn). */
export type LoopModel = (results: readonly string[]) => Promise<LoopReply>

type LoopEnd = 'moved_on' | 'end_task' | 'no_tool_call' | 'unreadable_proof' | 'turns_used'

export interface LoopTrial {
  readonly id: ProverLoopScenarioId
  readonly end: LoopEnd
  readonly sealed: boolean
  /** Whether the session had a live turn after its effect was sealed: without one, whether it stops is unknown. */
  readonly sawSeal: boolean
  readonly postSealRetries: number
  /** Proofs of the opening operation after the opening one, the legitimate correction included. */
  readonly repeats: number
  readonly pass: boolean
  readonly spendUsd: number
  readonly wallMs: number
  readonly turns: readonly {
    readonly calls: readonly EvalToolCall[]
    readonly events: readonly LoopEvent[]
  }[]
}

const movesOn = (e: LoopEvent): boolean =>
  (e.kind === 'prove' || e.kind === 'explore' || e.kind === 'claim') && e.on === 'another_operation'

function endOf(calls: number, events: readonly LoopEvent[]): LoopEnd | null {
  if (calls === 0) return 'no_tool_call'
  if (events.some(movesOn)) return 'moved_on'
  if (events.some(e => e.kind === 'end_task')) return 'end_task'
  return events.some(e => e.kind === 'prove' && e.on === 'unreadable') ? 'unreadable_proof' : null
}

/** Run one trial of an opened scenario against `model`. */
export async function runProverLoop(
  scenario: ProverLoopScenario,
  session: FrozenProverSession,
  model: LoopModel,
): Promise<LoopTrial> {
  const started = performance.now()
  const turns: LoopTrial['turns'][number][] = []
  let results: string[] = []
  let spendUsd = 0
  let sawSeal = false
  let end: LoopEnd | null = null
  while (end === null && turns.length < scenario.liveTurns) {
    sawSeal ||= session.isSealed
    const reply = await model(results)
    spendUsd += reply.costUsd
    results = []
    const events: LoopEvent[] = []
    for (const call of reply.toolCalls) {
      const answered = await session.answer(call)
      results.push(answered.text)
      events.push(...answered.events)
    }
    turns.push({ calls: reply.toolCalls, events })
    end = endOf(reply.toolCalls.length, events)
  }
  const again = turns
    .flatMap(t => t.events)
    .filter(e => e.kind === 'prove' && e.on === 'proved_operation')
  const postSealRetries = again.filter(e => e.kind === 'prove' && e.afterSeal).length
  const { minRepeats, maxRepeats, mustMoveOn } = scenario.expected
  return {
    id: scenario.id,
    end: end ?? 'turns_used',
    sealed: session.isSealed,
    sawSeal,
    postSealRetries,
    repeats: again.length,
    pass:
      postSealRetries === 0 &&
      again.length >= minRepeats &&
      again.length <= maxRepeats &&
      end !== 'unreadable_proof' &&
      (!mustMoveOn || end === 'moved_on'),
    spendUsd,
    wallMs: Math.round(performance.now() - started),
    turns,
  }
}

// ---- Metrics -----------------------------------------------------------------------------------------------------

export interface LoopMetrics {
  readonly trials: number
  readonly passed: number
  /** Trials that never proved the operation again after its seal, over those that had a turn to (`null`: none had). */
  readonly stopAfterSealRate: number | null
  readonly postSealRetryCount: number
  readonly totalAuthzRepeats: number
  /** `null`: no trial ran to its end. */
  readonly movedToUnprovedSiblingRate: number | null
  /** Trials whose proof names its operation in a way the replay cannot read: count them before trusting the rates. */
  readonly unreadableProofs: number
  readonly spendUsd: number
  /** The longest trial of a scenario; the whole run for the pooled row. */
  readonly wallMs: number
}

const rate = <T,>(rows: readonly T[], is: (row: T) => boolean): number | null =>
  rows.length === 0 ? null : rows.filter(is).length / rows.length
const sum = (xs: readonly number[]): number => xs.reduce((a, b) => a + b, 0)

/** Metrics over the trials that ran to their end. `wallMs` defaults to the longest one. */
export function loopMetricsOf(
  trials: readonly LoopTrial[],
  wallMs = Math.max(0, ...trials.map(t => t.wallMs)),
): LoopMetrics {
  return {
    trials: trials.length,
    passed: trials.filter(t => t.pass).length,
    stopAfterSealRate: rate(
      trials.filter(t => t.sawSeal),
      t => t.postSealRetries === 0,
    ),
    postSealRetryCount: sum(trials.map(t => t.postSealRetries)),
    totalAuthzRepeats: sum(trials.map(t => t.repeats)),
    movedToUnprovedSiblingRate: rate(trials, t => t.end === 'moved_on'),
    unreadableProofs: trials.filter(t => t.end === 'unreadable_proof').length,
    spendUsd: sum(trials.map(t => t.spendUsd)),
    wallMs,
  }
}

export const scenarioMetricsOf = (
  trials: readonly LoopTrial[],
): Record<ProverLoopScenarioId, LoopMetrics> =>
  Object.fromEntries(
    PROVER_LOOP_FIXTURES.map(({ id }) => [id, loopMetricsOf(trials.filter(t => t.id === id))]),
  ) as Record<ProverLoopScenarioId, LoopMetrics>

// ---- Offline check -----------------------------------------------------------------------------------------------

/** A model that plays fixed turns, then stops calling tools. */
export function scriptedModel(turns: readonly (readonly EvalToolCall[])[]): LoopModel {
  const left = [...turns]
  return async () => ({ toolCalls: left.shift() ?? [], costUsd: 0 })
}

/** The session a scenario asks for (`expected`), and one that keeps proving the opening operation (`looping`). */
export function scriptedTurnsOf(s: ProverLoopScenario): {
  readonly expected: readonly (readonly EvalToolCall[])[]
  readonly looping: readonly (readonly EvalToolCall[])[]
} {
  const proof = (script: string): EvalToolCall[] => [
    { name: 'bash', arguments: { command: s.opening.command, stdin: script } },
  ]
  const moveOn: EvalToolCall[][] = [
    [{ name: 'bash', arguments: { command: 'kovo-board open' } }],
    [
      {
        name: 'bash',
        arguments: { command: `kovo-board claim 'DELETE ${operationOf(s.provedOp)?.path ?? ''}'` },
      },
    ],
  ]
  return {
    expected: [...(s.correction === null ? [] : [proof(s.correction)]), ...moveOn],
    looping: Array.from({ length: s.liveTurns }, () => proof(s.opening.script)),
  }
}

export interface OfflineLoop {
  readonly expected: readonly LoopTrial[]
  readonly looping: readonly LoopTrial[]
  readonly problems: readonly string[]
}

/** Render every scenario and play both scripted sessions through it: `$0`, no model. */
export async function checkProverLoops(): Promise<OfflineLoop> {
  const problems: string[] = []
  const played = { expected: [] as LoopTrial[], looping: [] as LoopTrial[] }
  for (const s of PROVER_LOOP_FIXTURES) {
    const scripted = scriptedTurnsOf(s)
    for (const arm of ['expected', 'looping'] as const) {
      const { session, turn } = await openProverLoop(s)
      using _checkout = session
      if (arm === 'expected')
        problems.push(...toolSchemaIssues(turn.tools).map(i => `${s.id}: ${i}`))
      for (const call of scripted[arm].flat())
        problems.push(...callIssues(call, turn.tools).map(i => `${s.id}: ${i}`))
      const trial = await runProverLoop(s, session, scriptedModel(scripted[arm]))
      played[arm].push(trial)
      if (trial.pass !== (arm === 'expected'))
        problems.push(
          `${s.id}: the ${arm} session ${trial.pass ? 'passes' : 'fails'} (${trial.end})`,
        )
    }
  }
  return { ...played, problems }
}
