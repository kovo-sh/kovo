/**
 * One event-driven Coordinator session of the Bitter-Lesson Coordinator engine (C43 W1, `coding-swarm-coordinator`).
 *
 * The session is ONE append-only conversation (`conversation.id` = `coordinator`, or `coordinator.h<N>` after a
 * handoff): the run-constant system prompt + opening facts are its frozen head; every later message is appended and
 * nothing is ever compacted, truncated or rewritten (`NO-AUTONOMOUS-COMPACTION`). Tools: `bash` (read-only discovery
 * in the Coordinator's own workspace; `kovo-board` notes) plus `COORDINATOR_SWARM_TOOLS` (`spawn_worker`,
 * `wait_for_workers`, `message_worker`, `finish_scan`) over the host-owned `SwarmWorkerPool`.
 *
 *   - H3 footer: every tool result ends with ONE compact `[host progress]` line (raw slots, `idle_slots=<N>`, while
 *     no worker runs `zero_worker_elapsed=<S>s`, the integrated `idle_slot_seconds=<N>s` and the pool's `ramp=<fact>`)
 *     plus one raw `reads_since_live_probe` fact per active worker and one `worker_live_facts` JSON line (`live401`,
 *     `live5xx`, `probesSinceProve`, `lastReject`, `unprovedDiffs`; Law 3: raw facts, never a gate), the `SwarmBoard`
 *     delta since the run-wide cursor and kernel `proveCalls` per oracle. `wait_for_workers` returns `wokeOn`
 *     (including the physical `heartbeat` wake) verbatim.
 *   - H2 `finish_scan`: at most ONE raw-fact reflection per run while workers are still active, or more observed
 *     surface lines than distinct 2xx operations remain with budget and time left; any later call is accepted and
 *     in-flight workers are awaited. `finish_scan` is the ONLY finish: a tool-less narration turn appends one
 *     `[host notice]` fact line (`renderNarrationOnlyNotice`) and the loop continues.
 *   - H3 handoff: once the provider-reported prompt tokens of a turn reach `COORDINATOR_HANDOFF_CONTEXT_RATIO` of the
 *     model's physical context window, the session asks for a handoff note (saved to `/kovo-scratch/handoff.md`) and
 *     ends with `handoff`; a provider `context_overflow` rejection (HTTP 400) ends it with a reactive `handoff`. The
 *     engine boots the next session; workers keep running in the pool either way.
 */
import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import type { Tool } from '@earendil-works/pi-ai'
import { isRunRefusal, type TurnProgress } from '../../core/budgets/turn-gate.ts'
import type { RuntimeSandboxPort } from '../../core/ports/kovo-scan-runtime.ts'
import { isContextLengthRejection } from './swarm-llm-types.ts'
import type { SwarmWorkerFacts, SwarmWorkerPool } from './swarm-worker-loop.ts'
import { COORDINATOR_BOARD_ID } from './swarm-worker-loop.ts'
import {
  parseWorkerBrief,
  renderHandoffRequest,
  renderWorkerBrief,
  type CoordinatorHandoffCause,
} from './coordinator-prompts.ts'
import { COORDINATOR_SWARM_TOOLS } from './coordinator-tool-surface.ts'
import { coordinatorWindowSec, renderNarrationOnlyNotice } from './coordinator-host-notice.ts'
import { errorSummary, type WorkerScratch } from './run-artifacts.ts'
import { assertNever } from './seam-contracts.ts'
import { spillOversizedOutput } from './spill-output.ts'
import { renderSwarmBoardEvent, type SwarmBoard } from './swarm-board.ts'
import {
  CODING_SWARM_TOOLS,
  codingSwarmCallScheduling,
  dispatchCodingSwarmToolCall,
  renderSandboxResult,
  runToolCallBatch,
  usageError,
  type CodingSwarmToolHandlers,
  type CodingSwarmToolOutput,
  type ToolCallBatch,
} from './tool-surface.ts'
import { toolCallTranscriptMetadata } from './transcript-tool-calls.ts'
import { runKovoBoardCommand } from './worker-activity.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmMessage,
  SwarmLlmPort,
  SwarmLlmResponse,
  SwarmLlmToolCall,
  SwarmLlmToolDef,
  SwarmRunLedger,
} from './worker-loop.ts'

/**
 * Proactive handoff trigger (`DECISION: H3`, operator sign-off `COUNCIL-43-PERMANENT-ARCH: a`): share of the model's
 * PHYSICAL context window the provider-reported prompt tokens may reach before the Coordinator hands off. A physical
 * guard of the serving model, never a turn or byte cap.
 */
export const COORDINATOR_HANDOFF_CONTEXT_RATIO = 0.85

const NARRATION_TOOLS = {
  spawn: 'spawn_worker',
  wait: 'wait_for_workers',
  message: 'message_worker',
  finish: 'finish_scan',
} as const

const toToolDef = (t: Tool): SwarmLlmToolDef => ({
  type: 'function',
  function: {
    name: t.name,
    description: t.description,
    parameters: Object.fromEntries(Object.entries(t.parameters)),
  },
})

/** Run-constant Coordinator tool list (`bash` + every Coordinator schema, all registered in `OPTION7_PI_TOOLS`). */
export const COORDINATOR_SESSION_TOOLS: readonly SwarmLlmToolDef[] = Object.freeze([
  ...CODING_SWARM_TOOLS,
  ...COORDINATOR_SWARM_TOOLS.map(toToolDef),
])

/** Run-wide Coordinator state shared by every session of the run (handoffs keep it). */
export interface CoordinatorRunState {
  /** `SwarmBoard` cursor of the last footer delta. */
  boardCursor: number
  /** `finish_scan` reflections given so far (at most one per run). */
  reflections: number
  /** Coordinator turns across sessions. */
  turns: number
}

/** How a Coordinator session ended. */
export type CoordinatorSessionEnd =
  | { readonly kind: 'finished' }
  | { readonly kind: 'refused' }
  | { readonly kind: 'aborted' }
  | {
      readonly kind: 'handoff'
      readonly cause: CoordinatorHandoffCause
      readonly note: string | null
    }

export interface CoordinatorSessionOptions {
  readonly rt: MinimalSwarmRuntime
  readonly llm: SwarmLlmPort
  readonly pool: SwarmWorkerPool
  /** The run's one board (Coordinator notes, footer deltas). */
  readonly board: SwarmBoard
  readonly ledger: SwarmRunLedger
  readonly state: CoordinatorRunState
  /** Provider conversation id of this session (`coordinator`, then `coordinator.h<N>`). */
  readonly conversationId: string
  /** Durable transcript session id. */
  readonly sessionId: string
  readonly signal: AbortSignal
  readonly admitTurn: () => boolean
  readonly budgetUsd: number
  readonly deadlineMs: number | null
  readonly contextWindow: number
  readonly toolOutputMaxBytes: number
  /** The Coordinator's scratch (workspace-mounted at `/kovo-scratch` when bound). */
  readonly scratch: WorkerScratch
  readonly sandbox: RuntimeSandboxPort | undefined
  readonly mounted: boolean
  readonly systemPrompt: string
  readonly opening: string
  /** Raw observed surface lines written for the run (finish reflection fact). */
  readonly observedLines: number
  readonly progress: TurnProgress
  readonly counter: (name: string, delta?: number) => void
  readonly now: () => number
}

/** Raw Law-3 live facts of one active worker for the footer (counts and route keys only; never a gate). */
function liveFacts(f: SwarmWorkerFacts): Readonly<Record<string, unknown>> {
  const { live401, live5xx, probesSinceProve, lastReject, unprovedDiffs } = f
  return { live401, live5xx, probesSinceProve, lastReject, unprovedDiffs }
}

/** Scratch file the Coordinator's handoff note is saved to. */
export const HANDOFF_FILE = 'handoff.md'

type ToolArgs = Readonly<Record<string, unknown>>

/** Tool arguments as a JSON object (an empty string is a zero-parameter call); a string is the usage error. */
function toolArgs(name: string, raw: string): ToolArgs | string {
  let parsed: unknown = {}
  try {
    if (raw.trim() !== '') parsed = JSON.parse(raw)
  } catch (err) {
    return `${name}: arguments are not valid JSON (${errorSummary(err)})`
  }
  const isObject = typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
  return isObject ? (parsed as ToolArgs) : `${name}: arguments must be a JSON object`
}

class CoordinatorSession {
  private readonly o: CoordinatorSessionOptions
  private readonly messages: SwarmLlmMessage[] = []
  private readonly handlers: CodingSwarmToolHandlers
  private sessionTurns = 0
  private transcriptIndex = 0
  private outputSeq = 0
  private finished = false

  constructor(o: CoordinatorSessionOptions) {
    this.o = o
    this.handlers = {
      kovoRun: async () =>
        usageError(
          'kovo-run: the Coordinator never sends target traffic; brief a worker (spawn_worker / message_worker)',
        ),
      kovoBoard: (argv, stdin) => this.kovoBoard(argv, stdin),
      shell: (command, argv, stdin) => this.shell(command, argv, stdin),
      pipeBuiltin: (output, filterArgv) => this.pipe(output, filterArgv),
      counter: name => o.counter(`coordinator.${name}`),
    }
  }

  async run(): Promise<CoordinatorSessionEnd> {
    const { o } = this
    await this.append({ role: 'system', content: o.systemPrompt })
    await this.append({ role: 'user', content: o.opening })
    let handoffRequested = false
    for (;;) {
      if (o.signal.aborted) return { kind: 'aborted' }
      if (!o.admitTurn()) return { kind: 'refused' }
      let res: SwarmLlmResponse
      try {
        res = await o.llm.complete({
          messages: [...this.messages],
          tools: COORDINATOR_SESSION_TOOLS,
          toolChoice: 'auto',
          conversation: { id: o.conversationId, turn: this.sessionTurns },
        })
      } catch (err) {
        if (o.signal.aborted) return { kind: 'aborted' }
        if (isRunRefusal(err)) return { kind: 'refused' }
        if (isContextLengthRejection(err))
          return { kind: 'handoff', cause: 'reactive_context_length_400', note: null }
        throw err
      }
      await this.noteTurn(res)
      if (handoffRequested) {
        await runToolCallBatch(res.toolCalls, this.toolBatch)
        if (this.finished) return { kind: 'finished' }
        return { kind: 'handoff', cause: 'proactive_context_share', note: await this.saveNote(res) }
      }
      if (res.toolCalls.length === 0) {
        // Narration only is NEVER a finish: only finish_scan, the turn gate, abort or a provider failure end it.
        o.counter('coordinator.narration_only')
        await this.append(
          { role: 'user', content: this.narrationNotice() },
          { narrationNotice: true },
        )
      }
      await runToolCallBatch(res.toolCalls, this.toolBatch)
      if (this.finished) return { kind: 'finished' }
      const promptTokens = res.usage.inputTokens
      if (promptTokens >= o.contextWindow * COORDINATOR_HANDOFF_CONTEXT_RATIO) {
        o.counter('coordinator.handoff.proactive_requested')
        const path = o.scratch.shown(join(o.scratch.root, HANDOFF_FILE))
        const content = renderHandoffRequest(promptTokens, o.contextWindow, path)
        await this.append({ role: 'user', content }, { handoffRequest: true })
        handoffRequested = true
      }
    }
  }

  private async noteTurn(res: SwarmLlmResponse): Promise<void> {
    const { o } = this
    this.sessionTurns += 1
    o.state.turns += 1
    o.ledger.turns += 1
    o.counter('coordinator.turn')
    o.counter('coordinator.llm.cached_input_tokens', res.usage.cachedInputTokens)
    const toolCalls = res.toolCalls.length > 0 ? { tool_calls: res.toolCalls } : {}
    const thinking = res.thinking?.trim() ? { thinking: res.thinking } : {}
    await this.append(
      { role: 'assistant', content: res.text, ...toolCalls },
      { model: res.model, cachedInputTokens: res.usage.cachedInputTokens, ...thinking },
    )
  }

  /** The handoff note: the reply prose, else a note the Coordinator wrote with bash; saved to `handoff.md`. */
  private async saveNote(res: SwarmLlmResponse): Promise<string | null> {
    const path = join(this.o.scratch.root, HANDOFF_FILE)
    const text = res.text.trim()
    if (text !== '') {
      await writeFile(path, `${text}\n`)
      this.o.scratch.shareWithWorker(path)
      return text
    }
    let written = ''
    try {
      written = await readFile(path, 'utf8')
    } catch {
      // Counted: the model replied with tool calls only and wrote no note; the seed then rebuilds from the board.
      this.o.counter('coordinator.handoff.note_missing')
    }
    return written.trim() || null
  }

  private narrationNotice(): string {
    const { o } = this
    const elapsedSec = o.rt.telemetry.elapsedSec()
    const facts = {
      activeWorkers: o.pool.busy + o.pool.queued,
      idleSlots: Math.max(0, o.pool.target - o.pool.busy),
      spendUsd: o.rt.telemetry.spendUsd(),
      budgetUsd: o.budgetUsd,
      elapsedSec,
      windowSec: coordinatorWindowSec(elapsedSec, o.deadlineMs, o.now()),
    }
    return renderNarrationOnlyNotice(facts, NARRATION_TOOLS)
  }

  /**
   * One raw-fact reflection per run while workers are still active, or while more observed surface lines than distinct
   * 2xx operations remain with budget and time left; `null` = accept the finish.
   */
  private reflection(): string | null {
    const { o } = this
    if (o.state.reflections > 0) return null
    const spend = o.rt.telemetry.spendUsd()
    const budgetLeft = spend < o.budgetUsd
    const timeLeft = o.deadlineMs === null || o.now() < o.deadlineMs
    const active = o.pool.busy + o.pool.queued
    const distinct2xxOps = o.ledger.ok2xxOps.size
    const unprobedRoom = o.observedLines > distinct2xxOps && budgetLeft && timeLeft
    if (active === 0 && !unprobedRoom) return null
    o.state.reflections += 1
    o.counter('coordinator.finish.reflection')
    const facts = {
      activeWorkers: o.pool.activeFacts(),
      observedSurfaceLines: o.observedLines,
      distinct2xxOps,
      spendUsd: Number(spend.toFixed(4)),
      budgetUsd: o.budgetUsd,
      secondsToDeadline:
        o.deadlineMs === null ? null : Math.max(0, Math.round((o.deadlineMs - o.now()) / 1000)),
    }
    return [
      '[host] finish_scan not applied yet (one raw-fact reflection per run). Raw facts:',
      JSON.stringify(facts, null, 1),
      'Call finish_scan again to finish (in-flight workers are then awaited), or continue.',
    ].join('\n')
  }

  /**
   * Independent `bash` calls of a turn dispatch concurrently; every Coordinator control tool is an ordered barrier
   * (`finish_scan` stops the batch). The footer, spill and append run in call-index order.
   */
  private readonly toolBatch: ToolCallBatch<string> = {
    schedule: call => (call.function.name === 'bash' ? codingSwarmCallScheduling(call) : 'ordered'),
    execute: call => {
      this.o.counter(`coordinator.tool.${call.function.name}`)
      return this.dispatch(call)
    },
    commit: async (call, out) => {
      const content = await this.shapeOutput(`${out}\n${this.footer()}`)
      const msg = { role: 'tool', tool_call_id: call.id, content } as const
      await this.append(msg, undefined, call.function.name)
    },
    stopped: () => this.finished,
    counter: name => this.o.counter(name),
  }

  private async dispatch(call: SwarmLlmToolCall): Promise<string> {
    const name = call.function.name
    if (name === 'bash') {
      const r = await dispatchCodingSwarmToolCall(call, this.handlers)
      return `exit=${r.exitCode}\n${r.text}`
    }
    const args = toolArgs(name, call.function.arguments)
    if (typeof args === 'string') return args
    switch (name) {
      case 'spawn_worker':
        return this.spawn(args)
      case 'wait_for_workers':
        return this.waitForWorkers(args)
      case 'message_worker':
        return this.message(args)
      case 'finish_scan':
        return this.finishScan(args)
      default:
        return `unknown tool '${name}' (tools: ${COORDINATOR_SESSION_TOOLS.map(t => t.function.name).join(', ')})`
    }
  }

  private spawn(args: ToolArgs): string {
    const brief = parseWorkerBrief(args)
    if (typeof brief === 'string') return brief
    const out = this.o.pool.spawn(brief.area, workerId => renderWorkerBrief(workerId, brief))
    switch (out.kind) {
      case 'started':
        return `spawned ${out.workerId} on area '${brief.area}' (full brief delivered); slots ${out.busy}/${out.target} busy`
      case 'queued':
        return `queued ${out.workerId} on area '${brief.area}' at position ${out.position}: it starts when a slot frees or unlocks`
      case 'refused':
        return `spawn_worker refused: ${out.reason}`
      default:
        return assertNever(out, 'SwarmSpawnOutcome')
    }
  }

  /** Forward the advertised `waitSec` / `timeoutSec` heartbeat to the pool; its range refusal is the tool error. */
  private async waitForWorkers(args: ToolArgs): Promise<string> {
    const { waitSec, timeoutSec } = args
    if (waitSec !== undefined && typeof waitSec !== 'number')
      return 'wait_for_workers: waitSec must be a number'
    if (timeoutSec !== undefined && typeof timeoutSec !== 'number')
      return 'wait_for_workers: timeoutSec must be a number'
    try {
      return JSON.stringify(await this.o.pool.wait(this.o.signal, waitSec, timeoutSec), null, 1)
    } catch (err) {
      if (err instanceof RangeError) return err.message
      throw err
    }
  }

  private message(args: ToolArgs): string {
    const workerId = typeof args.workerId === 'string' ? args.workerId.trim() : ''
    const text = typeof args.message === 'string' ? args.message.trim() : ''
    if (workerId === '' || text === '')
      return 'message_worker: workerId and message must be non-empty strings'
    if (this.o.pool.message(workerId, text))
      return `queued for ${workerId}: appended before its next turn in the same session`
    const running = this.o.pool.activeFacts().map(f => `${f.workerId}(${f.status})`)
    return `message_worker refused: ${workerId} is not running (active: ${running.join(', ') || 'none'})`
  }

  private async finishScan(args: ToolArgs): Promise<string> {
    const summary = typeof args.summary === 'string' ? args.summary.trim() : ''
    if (summary === '') return 'finish_scan: summary must be a non-empty string'
    const reflection = this.reflection()
    if (reflection !== null) return reflection
    const awaited = this.o.pool.busy + this.o.pool.queued
    await this.o.pool.drain()
    this.finished = true
    this.o.counter('coordinator.finish.accepted')
    return JSON.stringify({ finished: true, awaitedInFlight: awaited }, null, 1)
  }

  /** H3 footer: one `[host progress]` line + the `SwarmBoard` delta since the cursor + per-oracle prove counts. */
  private footer(): string {
    const { o } = this
    const delta = o.board.readDeltaSince(o.state.boardCursor)
    const from = o.state.boardCursor
    o.state.boardCursor = delta.cursor
    const pool = o.pool
    const zeroSec = pool.zeroWorkerElapsedSec
    const progress = [
      o.progress.line(o.state.turns),
      `slots ${pool.busy}/${pool.target} busy (max ${pool.maxSlots})`,
      `idle_slots=${Math.max(0, pool.target - pool.busy)}`,
      `queued ${pool.queued}`,
      ...(zeroSec !== null ? [`zero_worker_elapsed=${zeroSec}s`] : []),
      `idle_slot_seconds=${pool.idleSlotSeconds}s`,
      `ramp=${pool.rampFact}`,
    ].join(' · ')
    const proves = [...pool.proveCountsByOracle()].map(([k, n]) => `${k}=${n}`).join(' ')
    const active = pool.activeFacts()
    const reads =
      active.length > 0
        ? [
            `reads_since_live_probe ${active.map(f => `${f.workerId}=${f.readsSinceLiveProbe}`).join(' ')}`,
            `worker_live_facts ${JSON.stringify(Object.fromEntries(active.map(f => [f.workerId, liveFacts(f)])))}`,
          ]
        : []
    const withDiffs = active.filter(f => f.unprovedDiffs.length > 0).length
    if (withDiffs > 0) o.counter('unproved_diffs_surfaced', withDiffs)
    const withReject = active.filter(f => f.lastReject !== null).length
    if (withReject > 0) o.counter('worker.last_reject_reported', withReject)
    const board =
      delta.events.length > 0
        ? [
            `[board +${delta.events.length} since #${from}]`,
            ...delta.events.map(renderSwarmBoardEvent),
          ]
        : []
    return [progress, ...reads, ...board, `proveCalls by oracle: ${proves || 'none'}`].join('\n')
  }

  private kovoBoard(argv: string[], stdin: string | undefined): CodingSwarmToolOutput {
    const id = COORDINATOR_BOARD_ID
    return runKovoBoardCommand(this.o.board, id, argv, stdin)
  }

  /** Read-only discovery: the workspace sandbox when bound, else the host read-only fallback (ls / cat / sed -n). */
  private async shell(
    command: string,
    argv: string[],
    stdin: string | undefined,
  ): Promise<CodingSwarmToolOutput> {
    const { o } = this
    // An empty `stdin: ""` is no stdin (identical to omitted).
    if (stdin !== undefined && stdin.length > 0)
      return usageError('bash: stdin is only accepted by kovo-* builtins; use a heredoc')
    o.progress.noteExplore()
    if (o.sandbox) {
      try {
        const env = { KOVO_SCRATCH: o.scratch.shownRoot }
        const r = await o.sandbox.execBash({ command, env })
        return { exitCode: r.exitCode, text: renderSandboxResult(r) }
      } catch (err) {
        o.counter('coordinator.sandbox_error')
        return { exitCode: 1, text: `bash: sandbox error: ${errorSummary(err)}` }
      }
    }
    const served = await o.scratch.readOnly(argv, o.rt.repo)
    return (
      served ?? {
        exitCode: 127,
        text: `bash: '${argv[0]}' unavailable without a workspace sandbox (read-only: ls, cat, sed -n 'A,Bp')`,
      }
    )
  }

  private async pipe(
    output: string,
    filterArgv: readonly string[],
  ): Promise<CodingSwarmToolOutput> {
    const { o } = this
    const r = await o.scratch.pipeBuiltin(output, filterArgv, o.sandbox, o.mounted)
    return (
      r ?? {
        exitCode: 127,
        text: `bash: '${filterArgv[0]}' unavailable without a workspace sandbox`,
      }
    )
  }

  /** Spill-before-append: an output above the registered in-context bound goes to scratch; head + tail stay inline. */
  private async shapeOutput(text: string): Promise<string> {
    const { o } = this
    const buf = Buffer.from(text, 'utf8')
    const inlineMax = o.toolOutputMaxBytes
    if (buf.byteLength <= inlineMax) return text
    this.outputSeq += 1
    const spill = await spillOversizedOutput({
      buf,
      inlineMax,
      path: join(o.scratch.root, `${o.conversationId}-out-${this.outputSeq}.txt`),
      shareDirs: [],
      scratch: o.scratch,
    })
    o.counter(spill.kind === 'written' ? 'coordinator.spill' : 'coordinator.spill_failed')
    return `(${spill.lead})\n${spill.preview}`
  }

  private async append(
    msg: SwarmLlmMessage,
    metadata?: Record<string, unknown>,
    toolName?: string,
  ): Promise<void> {
    this.messages.push(Object.freeze({ ...msg }))
    const sink = this.o.rt.transcript
    if (!sink) return
    await sink.recordTurn({
      sessionId: this.o.sessionId,
      turnIndex: this.transcriptIndex++,
      role: msg.role,
      content: msg.content ?? '',
      timestampMs: this.o.now(),
      ...(toolName ? { toolName } : {}),
      metadata: {
        workerId: COORDINATOR_BOARD_ID,
        conversationId: this.o.conversationId,
        ...metadata,
        ...toolCallTranscriptMetadata(msg),
      },
    })
  }
}

/** Run one Coordinator session to its end (finish, refusal, abort, or a handoff the engine re-boots from). */
export async function runCoordinatorSession(
  o: CoordinatorSessionOptions,
): Promise<CoordinatorSessionEnd> {
  return new CoordinatorSession(o).run()
}
