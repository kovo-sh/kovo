/**
 * `coding-swarm-coord-v2` coordinator: ONE append-only LLM conversation (`conversation.id = 'coordinator'`; the system
 * prompt + opening facts are its frozen head, every later turn is appended, nothing is ever compacted, truncated or
 * rewritten) driving a dynamic swarm of the shared production coding workers (`runMinimalCodingWorker`).
 *
 * Five universal tools: `bash` (read-only discovery in the coordinator's own workspace container), `spawn_worker`
 * (one worker per coordinator-chosen area, admitted by the shared adaptive concurrency controller; a full pool is a
 * factual refusal, never a throw), `wait_workers` (wakes on the next swarm event — a worker settles, a slot unlocks, or
 * a worker posts to the board — and returns reports, live per-worker facts and new board entries), `message_worker`
 * (appends a steering note to a running worker's warm session) and `finish` (awaits in-flight workers first). Each
 * turn after the first appends one raw `[host progress]` line (spend / budget, elapsed / deadline, slot occupancy,
 * `idle_slots=<N>` and, while no worker runs, `zero_worker_elapsed=<S>s`). A tool-less narration turn never finishes:
 * the next progress message opens with one raw `[host notice]` line; only `finish` ends the conversation. Worker facts split `sourceReads` /
 * `liveProbes` / `proveCalls` (one shared `WorkerActivity` per worker), and a settled worker's `summary` is its actual
 * final text or an explicit `empty_exit (...)` line, never an earlier turn's prose.
 * The only physical guard is the context window: at the registered checkpoint ratio the coordinator stops issuing
 * turns (no compaction) and in-flight workers drain.
 *
 * Every worker (and its workspace) is awaited before `runCoordinator` returns, on every exit path.
 */
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { SWARM_SESSION_BUDGET_BOUNDS } from '../../core/budgets/run-safety-budgets-llm.ts'
import { SWARM_BOARD_ENTRY_TEXT_MAX_BYTES } from '../../core/budgets/run-safety-budgets-swarm.ts'
import { createTurnProgress, isRunRefusal } from '../../core/budgets/turn-gate.ts'
import type { TurnProgress } from '../../core/budgets/turn-gate.ts'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeTranscriptTurn,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { AdaptiveWorkerConcurrency } from '../../run-safety-budgets.ts'
import { renderBoardEntry } from '../../engine/coding-swarm/board.ts'
import {
  coordinatorWindowSec,
  renderNarrationOnlyNotice,
} from '../coding-swarm-coordinator/coordinator-host-notice.ts'
import type { MinimalSwarmBoard } from '../../engine/coding-swarm/board.ts'
import { renderSandboxResult } from '../../engine/coding-swarm/tool-surface.ts'
import { errorSummary, WorkerScratch } from '../../engine/coding-swarm/run-artifacts.ts'
import type { SwarmWorkspace } from '../../engine/coding-swarm/run-artifacts.ts'
import { toolCallTranscriptMetadata } from '../../engine/coding-swarm/transcript-tool-calls.ts'
import { WorkerActivity } from '../../engine/coding-swarm/worker-activity.ts'
import { runMinimalCodingWorker } from '../../engine/coding-swarm/worker-loop.ts'
import {
  describeOracles,
  resolveOracleRoute,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import type {
  MinimalSwarmRuntime,
  MinimalWorkerStopReason,
  SwarmLlmMessage,
  SwarmLlmPort,
  SwarmLlmResponse,
  SwarmLlmToolCall,
  SwarmRunLedger,
} from '../../engine/coding-swarm/worker-loop.ts'
import {
  COORDINATOR_SYSTEM_PROMPT,
  COORDINATOR_TOOLS,
  parseWorkerBrief,
  renderCoordinatorOpening,
  renderWorkerBoardNote,
  renderWorkerBrief,
  summarizeObservedSurface,
} from './prompts.ts'
import type { CoordinatorOpeningFacts, ObservedSurfaceRow, WorkerBrief } from './prompts.ts'

/** Board identity + provider conversation id of the coordinator. */
export const COORDINATOR_ID = 'coordinator'
const NARRATION_TOOLS = {
  spawn: 'spawn_worker',
  wait: 'wait_workers',
  message: 'message_worker',
  finish: 'finish',
} as const
/** Rough bytes-per-token for estimating tokens appended since the last provider-reported usage. */
const BYTES_PER_TOKEN_ESTIMATE = 4

/** Why the coordinator conversation ended (`refused`: the run's turn gate / serving port refused the next turn). */
export type CoordinatorStop = 'finished' | 'refused' | 'aborted' | 'context_full'

export interface WorkerReport {
  readonly workerId: string
  readonly area: string
  readonly status: MinimalWorkerStopReason | 'failed'
  readonly turnsUsed: number
  readonly spendUsd: number
  readonly confirmedCount: number
  /** Executed non-`kovo-run` bash commands (source / scratch reads). */
  readonly sourceReads: number
  /** Live HTTP exchanges of its `kovo-run` explore scripts. */
  readonly liveProbes: number
  readonly proveAttempts: number
  /** Every kernel rejection `failedStage/reasonCode` of this worker with its count, most frequent first. */
  readonly topRejectCodes: readonly { readonly code: string; readonly count: number }[]
  readonly summary: string
}

/** The run deadline the coordinator and workers render (`none`: the host bound no wall-clock deadline). */
export type CoordinatorDeadline = { kind: 'at'; deadlineMs: number } | { kind: 'none' }

export interface CoordinatorOptions {
  readonly rt: MinimalSwarmRuntime
  readonly llm: SwarmLlmPort
  readonly board: MinimalSwarmBoard
  readonly ledger: SwarmRunLedger
  readonly target: string
  /** Durable transcript session id prefix (`<runId>`): coordinator + workers record under `<prefix>:<id>`. */
  readonly sessionPrefix: string
  readonly signal: AbortSignal
  /** Shared run turn admission (abort + USD budget + deadline + optional turn budget). */
  readonly admitTurn: () => boolean
  readonly pool: AdaptiveWorkerConcurrency
  readonly budgetUsd: number
  readonly deadline: CoordinatorDeadline
  readonly contextWindow: number
  readonly toolOutputMaxBytes: number
  /** Host scratch root: the coordinator's and workspace-less workers' private dirs live under it. */
  readonly scratchRoot: string
  readonly facts: Omit<
    CoordinatorOpeningFacts,
    'workspace' | 'scratchRoot' | 'observedSurface' | 'initialSlots' | 'maxSlots'
  >
  readonly counter: (name: string, delta?: number) => void
  /** A worker or the coordinator itself threw: the engine records it and aborts the run (fails closed). */
  readonly failRun: (err: unknown, reason: 'worker_failed' | 'coordinator_failed') => void
  readonly now: () => number
}

export interface CoordinatorResult {
  readonly stop: CoordinatorStop
  readonly turns: number
  readonly spawned: number
  readonly reports: readonly WorkerReport[]
  readonly finishSummary: string | null
}

/** Per-worker telemetry: its own LLM turns + kernel rejections (observed) and its shared raw activity tally. */
class WorkerTally {
  spendUsd = 0
  turns = 0
  /** `sourceReads` / `liveProbes` / `proveCalls` + final text, written by the worker session itself. */
  readonly activity = new WorkerActivity()
  private readonly rejects = new Map<string, number>()

  noteTurn(res: SwarmLlmResponse): void {
    this.turns += 1
    this.spendUsd += res.usage.costUsd
  }

  /** The raw activity fields of a report (`proveAttempts` = the worker's `kovo-run --prove` calls). */
  activityFacts(): Pick<WorkerReport, 'sourceReads' | 'liveProbes' | 'proveAttempts'> {
    const { sourceReads, liveProbes, proveCalls } = this.activity
    return { sourceReads, liveProbes, proveAttempts: proveCalls }
  }

  noteProve(o: ProofScriptOutcome): void {
    if (o.confirmed) return
    const code = `${o.failedStage ?? 'unstaged'}/${o.reasonCode ?? 'unreported'}`
    this.rejects.set(code, (this.rejects.get(code) ?? 0) + 1)
  }

  topRejectCodes(): WorkerReport['topRejectCodes'] {
    return [...this.rejects]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([code, count]) => ({ code, count }))
  }
}

function meteredLlm(llm: SwarmLlmPort, tally: WorkerTally): SwarmLlmPort {
  return {
    model: llm.model,
    ...(llm.contextWindow !== undefined ? { contextWindow: llm.contextWindow } : {}),
    async complete(req) {
      const res = await llm.complete(req)
      tally.noteTurn(res)
      return res
    },
    calls: () => llm.calls(),
    spendUsd: () => llm.spendUsd(),
  }
}

/**
 * Raw per-oracle prove-call key: the canonical manifest route, split by mode for tenancy settlements (one route
 * settles read / write / delete / secondary_fk_write); a name the manifest cannot route counts as `unroutable`.
 */
function proveCallKey(input: ProofScriptInput): string {
  const route = resolveOracleRoute(input.oracle)
  if (route === null) return 'unroutable'
  if (route.settlement !== 'tenancy') return route.canonical
  return `tenancy:${input.mode?.trim() || route.defaultMode}`
}

/** The worker's runtime view: identical ports, with kernel proof scripts observed for per-oracle / rejection facts. */
function observedRuntime(
  rt: MinimalSwarmRuntime,
  tally: WorkerTally,
  onProve: (input: ProofScriptInput) => void,
): MinimalSwarmRuntime {
  const { runProofScript: prove } = rt.kernel
  const kernel = { ...rt.kernel }
  if (prove !== undefined)
    kernel.runProofScript = async (input: ProofScriptInput): Promise<ProofScriptOutcome> => {
      onProve(input)
      const outcome = await prove.call(rt.kernel, input)
      tally.noteProve(outcome)
      return outcome
    }
  return { ...rt, kernel }
}

/** Raw observed runtime surface rows: broker wire templates, projected `/surface/` templates, role denials. */
function observedSurfaceRows(rt: MinimalSwarmRuntime): ObservedSurfaceRow[] {
  const snapshot = rt.surface.read()
  return [
    ...rt.vault.listTemplates().map(t => ({ source: 'wire', ...t })),
    ...(snapshot?.templates ?? []).map(t => ({ source: 'surface', ...t })),
    ...(snapshot?.roleDenials ?? []).map(d => ({ source: 'role_denial', ...d })),
  ]
}

type ToolArgs = Readonly<Record<string, unknown>>

/** Providers send an empty argument string for a zero-parameter call (`wait_workers`): no arguments, not a fallback. */
const NO_ARGS: ToolArgs = Object.freeze({})

function parseToolArgs(name: string, raw: string): ToolArgs | string {
  if (raw.trim() === '') return NO_ARGS
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (err) {
    return `${name}: arguments are not valid JSON (${errorSummary(err)})`
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed))
    return `${name}: arguments must be a JSON object`
  return parsed as ToolArgs
}

interface RunningWorker {
  readonly area: string
  readonly startedMs: number
  readonly tally: WorkerTally
  /** Steering notes queued by `message_worker`, drained by the worker at its next turn boundary. */
  readonly inbox: string[]
  done: Promise<void>
}

/** What woke `wait_workers` (a set: one entry per kind since the last return, bounded by the kind count). */
type WakeReason = 'worker_settled' | 'slot_unlocked' | 'board_update'

class Coordinator {
  private readonly o: CoordinatorOptions
  private readonly outputsDir: string
  private readonly hostDir: string
  private readonly progress: TurnProgress
  private messages: SwarmLlmMessage[] = []
  private readonly running = new Map<string, RunningWorker>()
  private readonly reports: WorkerReport[] = []
  /** Raw kernel prove calls per {@link proveCallKey} across every worker (rendered in `[host progress]`). */
  private readonly proveCalls = new Map<string, number>(
    describeOracles().flatMap(r =>
      r.settlement === 'tenancy'
        ? r.dialects.map(d => [`tenancy:${d.mode}`, 0] as const)
        : [[r.canonical, 0] as const],
    ),
  )
  private unreported: WorkerReport[] = []
  private workspace: SwarmWorkspace | null = null
  private scratch: WorkerScratch | null = null
  private turns = 0
  private spawned = 0
  private outputSeq = 0
  private transcriptIndex = 0
  private boardSeq = 0
  private pendingBytes = 0
  private lastUsageTokens = 0
  private finishSummary: string | null = null
  /** `[host notice]` of the last tool-less turn, opening the next `[host progress]` message. */
  private narrationNotice: string | null = null
  /** Epoch ms since which no worker has been running (`null` while any runs). */
  private zeroSinceMs: number | null
  private readonly wakeReasons = new Set<WakeReason>()
  private wake: () => void = () => {}
  private woken: Promise<void> = new Promise<void>(r => (this.wake = r))

  constructor(o: CoordinatorOptions) {
    this.o = o
    this.hostDir = join(o.scratchRoot, COORDINATOR_ID)
    this.outputsDir = join(this.hostDir, 'outputs')
    this.zeroSinceMs = o.now()
    const deadlineMs = o.deadline.kind === 'at' ? { deadlineMs: o.deadline.deadlineMs } : {}
    this.progress = createTurnProgress({
      spendUsd: () => o.rt.telemetry.spendUsd(),
      elapsedSec: () => o.rt.telemetry.elapsedSec(),
      budgetUsd: o.budgetUsd,
      ...deadlineMs,
      now: o.now,
      counter: (name, delta) => o.counter(`coordinator.${name}`, delta),
    })
  }

  async run(): Promise<CoordinatorResult> {
    let stop: CoordinatorStop = 'aborted'
    try {
      const { rt, signal } = this.o
      this.workspace = rt.openWorkspace ? await rt.openWorkspace(COORDINATOR_ID, signal) : null
      const scratch = new WorkerScratch(
        this.workspace?.scratchDir ?? this.hostDir,
        this.workspace ?? undefined,
      )
      this.scratch = scratch
      await mkdir(this.outputsDir, { recursive: true })
      await this.append({ role: 'system', content: COORDINATOR_SYSTEM_PROMPT })
      const workspace = this.workspace ? 'container' : rt.sandbox ? 'run_sandbox' : 'none'
      const opening = renderCoordinatorOpening({
        ...this.o.facts,
        workspace,
        scratchRoot: scratch.shownRoot,
        observedSurface: await this.writeObservedSurface(scratch),
        initialSlots: this.o.pool.target,
        maxSlots: this.o.pool.maxConcurrency,
      })
      await this.append({ role: 'user', content: opening })
      stop = await this.loop()
    } catch (err) {
      // Never thrown past the drain: the engine aborts every worker, then fails the run closed with this error.
      this.o.failRun(err, 'coordinator_failed')
    } finally {
      // Zero leaked workers / workspaces on every exit path (aborted workers return at their next turn boundary).
      await this.drainWorkers()
      await this.workspace?.release()
    }
    this.o.counter(`coordinator.stop.${stop}`)
    const { turns, spawned, reports, finishSummary } = this
    return { stop, turns, spawned, reports: [...reports], finishSummary }
  }

  private async loop(): Promise<CoordinatorStop> {
    const { llm, signal, ledger, counter } = this.o
    for (;;) {
      if (signal.aborted) return 'aborted'
      if (this.contextFull()) return 'context_full'
      if (!this.o.admitTurn()) return 'refused'
      if (this.turns > 0) {
        const content = [this.narrationNotice, this.progressLine()]
          .filter(l => l !== null)
          .join('\n')
        const metadata = { hostProgress: true, narrationNotice: this.narrationNotice !== null }
        this.narrationNotice = null
        await this.append({ role: 'user', content }, { metadata })
      }
      let res: SwarmLlmResponse
      try {
        res = await llm.complete({
          messages: [...this.messages],
          tools: COORDINATOR_TOOLS,
          toolChoice: 'auto',
          conversation: { id: COORDINATOR_ID, turn: this.turns },
        })
      } catch (err) {
        if (signal.aborted) return 'aborted'
        if (isRunRefusal(err)) return 'refused'
        throw err
      }
      this.turns += 1
      ledger.turns += 1
      counter('coordinator.turn')
      counter('coordinator.llm.cached_input_tokens', res.usage.cachedInputTokens)
      this.lastUsageTokens = res.usage.inputTokens + res.usage.outputTokens
      this.pendingBytes = 0
      const toolCalls = res.toolCalls.length > 0 ? { tool_calls: res.toolCalls } : {}
      const thinking = res.thinking?.trim() ? { thinking: res.thinking } : {}
      await this.append(
        { role: 'assistant', content: res.text, ...toolCalls },
        {
          metadata: {
            model: res.model,
            cachedInputTokens: res.usage.cachedInputTokens,
            ...thinking,
          },
        },
      )
      if (res.toolCalls.length === 0) {
        // Narration only is NEVER a finish (only `finish`, the turn gate, abort or a provider failure end the loop):
        // the next `[host progress]` message opens with one raw `[host notice]` fact line.
        counter('coordinator.narration_only')
        this.narrationNotice = this.renderNarrationNotice()
        continue
      }
      let finished = false
      for (const call of res.toolCalls) {
        const out = finished
          ? 'skipped: finish was already called in this turn'
          : await this.dispatch(call)
        if (call.function.name === 'finish' && this.finishSummary !== null) finished = true
        await this.append(
          { role: 'tool', tool_call_id: call.id, content: await this.shapeOutput(out) },
          { toolName: call.function.name },
        )
      }
      if (finished) return 'finished'
    }
  }

  private async dispatch(call: SwarmLlmToolCall): Promise<string> {
    const { name } = call.function
    this.o.counter(`coordinator.tool.${name}`)
    const args = parseToolArgs(name, call.function.arguments)
    if (typeof args === 'string') return args
    switch (name) {
      case 'bash':
        return this.bash(args)
      case 'spawn_worker':
        return this.spawn(args)
      case 'wait_workers':
        return this.waitWorkers()
      case 'message_worker':
        return this.messageWorker(args)
      case 'finish':
        return this.finish(args)
      default:
        return `unknown tool '${name}' (tools: bash, spawn_worker, wait_workers, message_worker, finish)`
    }
  }

  private async bash(args: ToolArgs): Promise<string> {
    const command = typeof args.command === 'string' ? args.command.trim() : ''
    if (command === '') return 'exit=2\nbash: command must be a non-empty string'
    const sandbox = this.workspace?.sandbox ?? this.o.rt.sandbox
    if (sandbox === undefined) return 'exit=127\nbash: no workspace sandbox is bound on this host'
    this.progress.noteExplore()
    try {
      const r = await sandbox.execBash({ command, env: { KOVO_SCRATCH: this.scratch!.shownRoot } })
      return `exit=${r.exitCode}\n${renderSandboxResult(r)}`
    } catch (err) {
      this.o.counter('coordinator.sandbox_error')
      return `exit=1\nbash: sandbox error: ${errorSummary(err)}`
    }
  }

  private spawn(args: ToolArgs): string {
    const { board, pool, signal, counter } = this.o
    const brief = parseWorkerBrief(args)
    if (typeof brief === 'string') return brief
    if (signal.aborted)
      return 'spawn_worker refused: the run is stopping (budget, deadline or cancellation)'
    const busy = this.running.size
    if (busy >= pool.target && !pool.tryRamp(busy)) {
      counter('spawn.refused_slots_full')
      return (
        `spawn_worker refused: all ${pool.target} worker slots are busy (${this.runningList()}). ` +
        'Call wait_workers() and spawn again once a slot frees.'
      )
    }
    const workerId = `w${this.spawned + 1}`
    if (!board.claimArea(workerId, brief.area)) {
      counter('spawn.refused_area_leased')
      return (
        `spawn_worker refused: area '${brief.area}' is still being explored by a running worker; ` +
        'choose a distinct area or wait_workers()'
      )
    }
    this.spawned += 1
    // Siblings see a short assignment note on the board; the worker reads its full brief verbatim as the first
    // turn appended to its own session (the byte-bounded board never carries the prove instructions).
    const note = renderWorkerBoardNote(workerId, brief)
    const posted = board.postLead(COORDINATOR_ID, COORDINATOR_ID, brief.area, note)
    const cut =
      Buffer.byteLength(note.trim(), 'utf8') > SWARM_BOARD_ENTRY_TEXT_MAX_BYTES
        ? ` (board note over the ${SWARM_BOARD_ENTRY_TEXT_MAX_BYTES}-byte entry ceiling: cut on the board only; ` +
          'the worker received the full brief)'
        : ''
    const w: RunningWorker = {
      area: brief.area,
      startedMs: this.o.now(),
      tally: new WorkerTally(),
      inbox: [`[coordinator brief] ${renderWorkerBrief(workerId, brief)}`],
      done: Promise.resolve(),
    }
    this.running.set(workerId, w)
    this.zeroSinceMs = null
    // Every slot is now busy: an unlock signalled before this spawn is consumed, never a stale wake.
    if (this.running.size >= pool.target) this.wakeReasons.delete('slot_unlocked')
    w.done = this.runWorker(workerId, brief, w)
    pool.noteActive(this.running.size)
    counter('spawn.started')
    const slots = `${this.running.size}/${pool.target}`
    const delivered = `full brief delivered, note posted as board #${posted.seq}${cut}`
    return `spawned ${workerId} on area '${brief.area}': ${delivered}; slots ${slots} busy`
  }

  private async runWorker(workerId: string, brief: WorkerBrief, w: RunningWorker): Promise<void> {
    const o = this.o
    const { tally } = w
    let workspace: SwarmWorkspace | undefined
    let report: WorkerReport
    try {
      workspace = o.rt.openWorkspace ? await o.rt.openWorkspace(workerId, o.signal) : undefined
      const result = await runMinimalCodingWorker({
        rt: observedRuntime(o.rt, tally, input => {
          const key = proveCallKey(input)
          this.proveCalls.set(key, (this.proveCalls.get(key) ?? 0) + 1)
        }),
        llm: meteredLlm(o.llm, tally),
        board: o.board,
        ledger: o.ledger,
        workerId,
        area: brief.area,
        target: o.target,
        // The coordinator-chosen area is the worker's starting focus label (never an unassigned focus line).
        suggestedFocusFamily: brief.area,
        steeringInbox: w.inbox,
        activity: tally.activity,
        sessionId: `${o.sessionPrefix}:${workerId}`,
        scratchDir: workspace?.scratchDir ?? join(o.scratchRoot, workerId),
        ...(workspace ? { workspace } : {}),
        signal: o.signal,
        admitTurn: () => {
          const ok = o.admitTurn()
          if (ok) this.noteWorkerBoundary()
          return ok
        },
        budgetUsd: o.budgetUsd,
        ...(o.deadline.kind === 'at' ? { deadlineMs: o.deadline.deadlineMs } : {}),
        contextWindow: o.contextWindow,
        toolOutputMaxBytes: o.toolOutputMaxBytes,
        nowMs: o.now,
      })
      report = {
        workerId,
        area: brief.area,
        status: result.stopReason,
        turnsUsed: result.turns,
        spendUsd: tally.spendUsd,
        confirmedCount: result.confirmed.length,
        ...tally.activityFacts(),
        topRejectCodes: tally.topRejectCodes(),
        summary: tally.activity.exitSummary(),
      }
    } catch (err) {
      o.counter('worker.failed')
      o.failRun(err, 'worker_failed')
      report = {
        workerId,
        area: brief.area,
        status: 'failed',
        turnsUsed: 0,
        spendUsd: tally.spendUsd,
        confirmedCount: 0,
        ...tally.activityFacts(),
        topRejectCodes: tally.topRejectCodes(),
        summary: errorSummary(err),
      }
    } finally {
      await workspace?.release()
      o.board.releaseArea(workerId, brief.area)
      if (w.inbox.length > 0) o.counter('worker.steering_undelivered', w.inbox.splice(0).length)
      this.running.delete(workerId)
      if (this.running.size === 0) this.zeroSinceMs = o.now()
    }
    o.counter(`worker.stop.${report.status}`)
    this.reports.push(report)
    this.unreported.push(report)
    this.notify('worker_settled')
  }

  private notify(reason: WakeReason): void {
    this.wakeReasons.add(reason)
    const wake = this.wake
    this.woken = new Promise<void>(r => (this.wake = r))
    wake()
  }

  /** A worker turn boundary: ramp the shared slot controller, and wake `wait_workers` on an unlock or board update. */
  private noteWorkerBoundary(): void {
    const { pool, board } = this.o
    const before = pool.target
    pool.tryRamp(this.running.size)
    if (pool.target > before && this.running.size < pool.target) this.notify('slot_unlocked')
    const fresh = board.snapshotDelta(this.boardSeq).entries
    if (fresh.some(e => e.workerId !== COORDINATOR_ID)) this.notify('board_update')
  }

  private async waitWorkers(): Promise<string> {
    const { signal } = this.o
    if (this.wakeReasons.size === 0 && this.running.size > 0 && !signal.aborted) {
      let onAbort = (): void => {}
      const aborted = new Promise<void>(r => {
        onAbort = () => r()
        signal.addEventListener('abort', onAbort, { once: true })
      })
      try {
        await Promise.race([this.woken, aborted])
      } finally {
        signal.removeEventListener('abort', onAbort)
      }
    }
    const wokeOn = [...this.wakeReasons]
    this.wakeReasons.clear()
    const reports = this.unreported
    this.unreported = []
    const delta = this.o.board.snapshotDelta(this.boardSeq)
    this.boardSeq = delta.seq
    const board = delta.entries.filter(e => e.workerId !== COORDINATOR_ID).map(renderBoardEntry)
    const nowMs = this.o.now()
    const running = [...this.running].map(([workerId, w]) => ({
      workerId,
      area: w.area,
      status: 'running',
      turns: w.tally.turns,
      sourceReads: w.tally.activity.sourceReads,
      liveProbes: w.tally.activity.liveProbes,
      proveCalls: w.tally.activity.proveCalls,
      elapsedSec: Math.round((nowMs - w.startedMs) / 1000),
    }))
    const note =
      reports.length === 0 && running.length === 0
        ? 'no worker is running and none finished since your last check'
        : signal.aborted
          ? 'the run is stopping: running workers end at their next turn boundary'
          : undefined
    const slots = {
      busy: running.length,
      target: this.o.pool.target,
      max: this.o.pool.maxConcurrency,
    }
    const out = { wokeOn, reports, running, slots, board, ...(note ? { note } : {}) }
    return JSON.stringify(out, null, 1)
  }

  /** Queue a steering note into a running worker's warm session (appended at its next turn boundary). */
  private messageWorker(args: ToolArgs): string {
    const workerId = typeof args.workerId === 'string' ? args.workerId.trim() : ''
    const message = typeof args.message === 'string' ? args.message.trim() : ''
    if (workerId === '' || message === '')
      return 'message_worker: workerId and message must be non-empty strings'
    const w = this.running.get(workerId)
    if (w === undefined)
      return `message_worker refused: ${workerId} is not running (running: ${this.runningList() || 'none'})`
    w.inbox.push(`[coordinator message] ${message}`)
    return `queued for ${workerId}: it reads the note before its next turn in the same session`
  }

  /** Write the raw observed runtime surface once into the coordinator scratch; `null` when the host observed none. */
  private async writeObservedSurface(
    scratch: WorkerScratch,
  ): Promise<CoordinatorOpeningFacts['observedSurface']> {
    const rows = observedSurfaceRows(this.o.rt)
    if (rows.length === 0) return null
    const lines = rows.map(row => JSON.stringify(row))
    const dir = join(scratch.root, 'shared')
    const path = join(dir, 'observed-surface.jsonl')
    await mkdir(dir, { recursive: true })
    await writeFile(path, `${lines.join('\n')}\n`)
    scratch.shareWithWorker(dir, path)
    this.o.counter('coordinator.observed_surface_lines', lines.length)
    // The inline sample shares the registered terse-bulletin byte ceiling of one board entry; the rest stays in the file.
    const summary = summarizeObservedSurface(rows, SWARM_BOARD_ENTRY_TEXT_MAX_BYTES)
    this.o.counter('coordinator.observed_surface_sampled', summary.sampledRows)
    const unsampled = rows.length - summary.sampledRows
    if (unsampled > 0) this.o.counter('coordinator.observed_surface_sample_truncated', unsampled)
    return { path: scratch.shown(path), lines: lines.length, summary: summary.text }
  }

  private async finish(args: ToolArgs): Promise<string> {
    const summary = typeof args.summary === 'string' ? args.summary.trim() : ''
    if (summary === '') return 'finish: summary must be a non-empty string'
    this.finishSummary = summary
    const inFlight = this.running.size
    await this.drainWorkers()
    const reports = this.unreported
    this.unreported = []
    return JSON.stringify({ finished: true, awaitedInFlight: inFlight, reports }, null, 1)
  }

  private async drainWorkers(): Promise<void> {
    while (this.running.size > 0) await Promise.all([...this.running.values()].map(w => w.done))
  }

  private runningList(): string {
    return [...this.running].map(([id, w]) => `${id}@${w.area}`).join(', ')
  }

  private renderNarrationNotice(): string {
    const { rt, pool, deadline } = this.o
    const elapsedSec = rt.telemetry.elapsedSec()
    const deadlineMs = deadline.kind === 'at' ? deadline.deadlineMs : null
    const facts = {
      activeWorkers: this.running.size,
      idleSlots: Math.max(0, pool.target - this.running.size),
      spendUsd: rt.telemetry.spendUsd(),
      budgetUsd: this.o.budgetUsd,
      elapsedSec,
      windowSec: coordinatorWindowSec(elapsedSec, deadlineMs, this.o.now()),
    }
    return renderNarrationOnlyNotice(facts, NARRATION_TOOLS)
  }

  private progressLine(): string {
    const { pool } = this.o
    const zero = this.zeroSinceMs
    return [
      this.progress.line(this.turns),
      `workers ${this.running.size}/${pool.target} slots busy (max ${pool.maxConcurrency})`,
      `idle_slots=${Math.max(0, pool.target - this.running.size)}`,
      ...(zero !== null
        ? [`zero_worker_elapsed=${Math.max(0, Math.round((this.o.now() - zero) / 1000))}s`]
        : []),
      `finished_unreported ${this.unreported.length}`,
      `spawned ${this.spawned}`,
      `prove_calls ${[...this.proveCalls].map(([k, n]) => `${k}=${n}`).join(' ')}`,
    ].join(' · ')
  }

  /** Physical guard only: the next turn would cross the registered checkpoint ratio of the model window. */
  private contextFull(): boolean {
    const estimate = this.lastUsageTokens + Math.ceil(this.pendingBytes / BYTES_PER_TOKEN_ESTIMATE)
    return estimate >= this.o.contextWindow * SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio
  }

  /** Spill-before-append: an output above the registered in-context bound goes to scratch; head + tail stay inline. */
  private async shapeOutput(text: string): Promise<string> {
    const buf = Buffer.from(text, 'utf8')
    const inlineMax = this.o.toolOutputMaxBytes
    if (buf.byteLength <= inlineMax) return text
    this.outputSeq += 1
    const path = join(this.outputsDir, `coord-${this.outputSeq}.txt`)
    await writeFile(path, buf)
    const scratch = this.scratch!
    scratch.shareWithWorker(this.outputsDir, path)
    this.o.counter('coordinator.spill')
    const headBytes = Math.floor(inlineMax / 2)
    const tailBytes = inlineMax - headBytes
    const omitted = buf.byteLength - headBytes - tailBytes
    return [
      `(output ${buf.byteLength} bytes spilled to ${scratch.shown(path)})`,
      buf.subarray(0, headBytes).toString('utf8'),
      `… [${omitted} bytes omitted — full output: ${scratch.shown(path)}; read ranges with sed -n] …`,
      buf.subarray(buf.byteLength - tailBytes).toString('utf8'),
    ].join('\n')
  }

  private async append(
    msg: SwarmLlmMessage,
    extra?: { readonly toolName?: string; readonly metadata?: Record<string, unknown> },
  ): Promise<void> {
    this.messages.push(Object.freeze({ ...msg }))
    const content = msg.content ?? ''
    this.pendingBytes += Buffer.byteLength(content, 'utf8')
    if (msg.tool_calls)
      this.pendingBytes += Buffer.byteLength(JSON.stringify(msg.tool_calls), 'utf8')
    const sink = this.o.rt.transcript
    if (!sink) return
    const turn: RuntimeTranscriptTurn = {
      sessionId: `${this.o.sessionPrefix}:${COORDINATOR_ID}`,
      turnIndex: this.transcriptIndex++,
      role: msg.role,
      content,
      timestampMs: this.o.now(),
      ...(extra?.toolName ? { toolName: extra.toolName } : {}),
      metadata: {
        workerId: COORDINATOR_ID,
        ...extra?.metadata,
        ...toolCallTranscriptMetadata(msg),
      },
    }
    await sink.recordTurn(turn)
  }
}

/** Run the coordinator conversation and its worker swarm to completion (every worker awaited before return). */
export async function runCoordinator(o: CoordinatorOptions): Promise<CoordinatorResult> {
  return new Coordinator(o).run()
}
