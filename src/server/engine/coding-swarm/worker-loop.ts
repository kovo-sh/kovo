/**
 * One session of the production coding swarm: the run's Universal Root Agent (Turn 0, control tools, non-terminal
 * narration) or a Root-spawned sub-worker (`root-session.ts` binds the role). The host serves `kovo-run`
 * through the broker and confirmation kernel and `kovo-board` through the run's one `SwarmBoard`. Every session opens
 * with the run-constant `buildWorkerSystemPrompt()` prefix, the run-shared plane facts (`/kovo-shared`) and its brief.
 * Other commands run in the session's own workspace container (scratch at `/kovo-scratch`), else the run sandbox, with a
 * read-only fallback for repo and host scratch files (`ls`, `cat`, `sed -n 'A,Bp'`). Messages are append-only for KV
 * caching; large tool results spill before append; context overflow starts a fresh session from a checkpoint
 * (`worker-checkpoint.ts`: the conversation, its opening turn and the proactive + reactive overflow checkpoint).
 */
import { SWARM_ROOT_EMPTY_RESPONSE_RESETS } from '../../core/budgets/run-safety-budgets-swarm.ts'
import { settleDeadlineMs } from '../../core/budgets/run-safety-budgets-deadline.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../verify/coding-prove/kovo-run-grammar.ts'
import { settledOracleOf } from './prove-rejection-disposition.ts'
import { classifyUnifiedKovoRun } from '../../verify/coding-prove/kovo-run-unified-route.ts'
import { mkdir } from 'node:fs/promises'
import { join } from 'node:path'
import type {
  ExploreScriptExchange,
  ExploreScriptOutcome,
  KovoScanRuntime,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime-proof.ts'
import {
  createTurnProgress,
  isRunRefusal,
  type TurnProgress,
} from '../../core/budgets/turn-gate.ts'
import { agenticConfirmationOf } from './shared-plane-receipts.ts'
import { recordBoardConfirmation } from './host-confirmation-boarding.ts'
import {
  autoRefusedThenDoneConfirmationsOf,
  exploreAutoMatrixConfirmationsOf,
} from './host-confirmation-boarding.ts'
import { RoundProjections } from './round-projections.ts'
import { leadRouteOf, renderSwarmBoardEvent } from './swarm-board.ts'
import type { SwarmHostFacts } from './swarm-host-facts.ts'
import type { SwarmBoard, SwarmBoardEvent } from './swarm-board.ts'
import * as role from './root-session.ts'
import { PREFIX_CACHE_HIT_TURNS_COUNTER } from './types.ts'
import { buildWorkerSystemPrompt, sessionKindOf } from './swarm-prompt-doctrine.ts'
import { emptySendTally, tallyLedgerSend } from './swarm-floor.ts'
import type { SwarmFloorLedger, SwarmFloorPersona } from './swarm-floor.ts'
import {
  kovoRunHelpOf,
  kovoRunRouteUsageError,
  kovoRunTimeoutInput,
  parseKovoRunArgv,
  proveScriptSourceOf,
  renderProveRun,
  type KovoRunArgs,
} from './kovo-run-render.ts'
import { kovoRunScriptOf } from './kovo-run-inline.ts'
import { renderExploreOutput } from './kovo-run-explore-output.ts'
import { premiseQueryOf, renderPremiseQuery } from './kovo-run-premise.ts'
import {
  dispatchCodingSwarmToolCall,
  runToolCallBatch,
  NO_RELAY_USAGE,
  usageError,
  type CodingSwarmToolHandlers,
  type KovoRunOrigin,
  type ShellHostBuiltins,
  type ShellTimeoutClass,
  type CodingSwarmToolOutput,
  type ToolCallBatch,
} from './tool-surface.ts'
import {
  errorSummary,
  kovoRunHostError,
  WorkerScratch,
  type RunSharedPlane,
  type SwarmWorkspace,
} from './run-artifacts.ts'
import { readExploreStateSnapshot } from '../../verify/coding-prove/prove-explore-state.ts'
import { SessionShell } from './session-shell.ts'
import { workerExploreAdmission } from './worker-explore-admission.ts'
import { WorkerTurnShape } from './worker-turn-shape.ts'
import { FRESH_ROOT_FOOTER, type RootFooterDeltaState } from './root-finish-telemetry.ts'
import { renderCheckpointResumeFacts } from './worker-checkpoint-state.ts'
import { SourceLeadEmitter } from './source-leads.ts'
import { SourceRouteSink } from './source-route-sink.ts'
import { isContextLengthRejection } from './swarm-llm-types.ts'
import type { SwarmLlmPort, SwarmLlmResponse } from './swarm-llm-types.ts'
import type { RouteHopTap } from './swarm-hop-tap.ts'
import { RunReplayStore } from './run-replay-store.ts'
import { WorkerSession } from './worker-checkpoint.ts'
import { runKovoGraphBuiltin } from './code-graph-plane.ts'
import { emptyShellHealthTally, type ShellHealthTally, WorkerShellHealth } from './shell-health.ts'
import { WorkerUsageTally } from './worker-usage-telemetry.ts'
import { turnUsageMetadata } from '../live-transcript-writer.ts'

export type {
  SwarmLlmToolCall,
  SwarmLlmMessage,
  SwarmLlmToolDef,
  SwarmLlmRequest,
  SwarmLlmResponse,
  SwarmLlmPort,
} from './swarm-llm-types.ts'

export type SwarmPersonaSummary = SwarmFloorPersona

/** Structural extension of `KovoScanRuntime` satisfied by the hosted runtime without importing `app/`. */
export interface MinimalSwarmRuntime extends KovoScanRuntime, SwarmHostFacts {
  readonly runId?: string
  readonly llm?: SwarmLlmPort | null
  readonly personas?: readonly SwarmPersonaSummary[]
  /** The seam send's scrubbed per-hop feed (the engine subscribes the run's route ledger). */
  readonly hopTap: RouteHopTap
  /** Non-secret pathnames of the personas' attested auth URLs (the Root card's base-prefix evidence). */
  readonly authPaths?: readonly string[]
  readonly repo:
    | (NonNullable<KovoScanRuntime['repo']> & {
        listFiles?(prefix?: string): Promise<readonly string[]>
      })
    | null
  /** Host-provisioned per-worker workspace (dedicated container + `/kovo-scratch` mount); absent = host-only scratch. */
  openWorkspace?(workerId: string, signal: AbortSignal): Promise<SwarmWorkspace>
  /** The run's persistent scratch root (`<dataDir>/scratch/<runId>`); absent/null = ephemeral temp host scratch. */
  readonly runScratchDir?: string | null
}

/** Run ledger: the deterministic floor and every worker write into the same one (agentic adds to the floor). */
export interface SwarmRunLedger extends SwarmFloorLedger {
  /** Completed LLM turns across all workers (including workers that later fail). */
  turns: number
  /** Every session's settled sandbox shell calls (the run-end dead-shell gate reads it: `shell-health.ts`). */
  readonly shell: ShellHealthTally
  /** Every explore round's script + `kovo.state` by `<worker>:r<N>`: what `--prove --from` replays, run-wide. */
  readonly replays: RunReplayStore
  readonly sourceRoutes: SourceRouteSink // `kovo-board route` rows + verified anchors (the coordinator binds the run)
}

export function createSwarmRunLedger(): SwarmRunLedger {
  const shell = emptyShellHealthTally()
  return {
    ...emptySendTally(),
    turns: 0,
    confirmedByOracle: {},
    shell,
    replays: new RunReplayStore(),
    sourceRoutes: new SourceRouteSink(),
  }
}

/** One kernel-settled confirmation a worker scored (receipt-bearing; `subject`: its method-exact operation, or `null`). */
export interface MinimalConfirmation {
  readonly oracle: string
  readonly subject: string | null
  readonly receiptId: string
}

/**
 * A confirmed proof's method-exact board subject: the host's `<probe METHOD> <path template>`, else a `METHOD /path`
 * `--op`; `null` when neither is method-exact (the board then dedupes by receipt id alone, never `GET /x` vs `DELETE /x`).
 */
const provedOperationOf = (o: ProofScriptOutcome, op: string | undefined): string | null =>
  (o.probeMethod && o.pathTemplate ? leadRouteOf(`${o.probeMethod} ${o.pathTemplate}`) : null) ??
  (op === undefined ? null : leadRouteOf(op))

/** The host notice appended after a reply the provider truncated at its output-token ceiling (`finishReason: length`). */
const LENGTH_CONTINUATION_NOTICE =
  '[host notice] Your previous reply was cut off at the output-token limit. Continue exactly where it stopped.'

export interface MinimalWorkerOptions {
  readonly rt: MinimalSwarmRuntime
  readonly llm: SwarmLlmPort
  /** The run's one board: notes, leads, lifecycle and receipt-deduplicated confirmations. */
  readonly board: SwarmBoard
  readonly ledger: SwarmRunLedger
  readonly workerId: string
  readonly area: string
  readonly target: string
  /** Durable transcript session id (one per worker). */
  readonly sessionId: string
  /** This worker's private host scratch dir (spills + checkpoint + explore archive); the workspace's when bound. */
  readonly scratchDir: string
  /** The worker's workspace (its scratch mounted at `mountedAt`); every command runs in it. */
  readonly workspace?: SwarmWorkspace
  /** The run's one host-only plane when sessions have no workspace; absent = a lone session's `<scratchDir>/shared`. */
  readonly hostPlane?: RunSharedPlane
  readonly signal: AbortSignal
  /** Shared turn admission: `false` once the run's USD / turn budget refuses another LLM turn. */
  readonly admitTurn: () => boolean
  /** The run stop gate's pure admission read (`RunStopGate.admits()`): `false` from its first trip on; never trips. */
  readonly admitsWork: () => boolean
  /** Resolved model-profile context window in tokens (`resolveProfileContextWindow`); drives the overflow guard. */
  readonly contextWindow: number
  /** Registered window-scaled in-context bound for one tool result (`resolveToolOutputMaxBytes`). */
  readonly toolOutputMaxBytes: number
  /** Root (control tools, non-terminal narration) or a Root-spawned child with its brief. */
  readonly role: role.SwarmSessionRole
  /** Run USD budget + live deadline read (epoch ms): when either is bound, each turn appends a host progress line. */
  readonly budgetUsd?: number
  readonly deadlineMs?: () => number | null
}

/** `empty_response`: the provider kept returning empty turns (0 tool calls, 0 text) past the glitch retries. */
export type MinimalWorkerStopReason = 'finished' | 'budget' | 'aborted' | 'empty_response'

export interface MinimalWorkerResult {
  readonly workerId: string
  readonly area: string
  readonly turns: number
  readonly toolCalls: number
  readonly spills: number
  readonly checkpointResets: number
  readonly confirmed: readonly MinimalConfirmation[]
  readonly stopReason: MinimalWorkerStopReason
  /** The session's final text reply, else an explicit `empty_exit` fact line (`WorkerTurnShape.exitSummary`). */
  readonly summary: string
}

type ToolOutput = CodingSwarmToolOutput

/** One worker; its conversation (append-only, checkpoint resets) is its `WorkerSession`. */
class MinimalCodingWorker {
  private readonly confirmed: MinimalConfirmation[] = []
  private readonly outputsDir: string
  private readonly scratch: WorkerScratch
  private readonly systemPrompt: string
  private readonly now: () => number
  private readonly session: WorkerSession
  private turns = 0
  private toolCalls = 0
  private finished = false // the Root's accepted `finish_scan` (ends its session after the batch commits)
  /** Last explore round number (`r<N>`); the round's script is persisted as `exchanges/r<N>.js`. */
  private exploreSeq = 0
  /** Last staged `--prove` execution number (`p<N>`): each is staged as `exchanges/p<N>.{js,out,json}`. */
  private proveSeq = 0
  /** Host progress meter; `null` when the engine bound no budget / deadline into this worker. */
  private readonly progress: TurnProgress | null
  private emptyResets = 0 // fresh sessions the Root's spent empty-response retries opened
  private seenResets = 0 // the checkpoint reset whose resume facts were appended
  private rootFooter: RootFooterDeltaState = FRESH_ROOT_FOOTER // the Root's per-session footer baseline
  private readonly turnShape = new WorkerTurnShape()
  private readonly leads: SourceLeadEmitter // own board leads + final reply -> the durable run board at emission
  private readonly shellExec: SessionShell // sandbox shell + spill-before-append (feeds the run ledger's shell tally)
  /** Per-worker billed usage + true last-active time, emitted once at the session's end (`worker-usage-telemetry.ts`). */
  readonly usage = new WorkerUsageTally()
  private readonly o: MinimalWorkerOptions
  readonly toolHandlers: CodingSwarmToolHandlers = {
    kovoRun: async (argv, stdin, origin) =>
      this.scratch.stageKovoRun(await this.kovoRun(argv, stdin, origin), n => this.counter(n)),
    kovoBoard: (argv, stdin) => this.refuseAfterStop('kovo-board') ?? this.kovoBoard(argv, stdin),
    kovoGraph: (argv, stdin) =>
      this.refuseAfterStop('kovo-graph') ??
      runKovoGraphBuiltin(this.scratch.shared, argv, stdin, this.swarmCounter),
    shell: async (...call) => this.refuseAfterStop('bash') ?? this.shell(...call),
    counter: name => this.counter(name),
  }

  constructor(o: MinimalWorkerOptions) {
    this.o = o
    this.outputsDir = join(o.scratchDir, 'outputs')
    this.scratch = new WorkerScratch(o.scratchDir, o.workspace, o.hostPlane)
    this.systemPrompt = buildWorkerSystemPrompt(o.rt, o.target, sessionKindOf(o.role))
    this.now = o.rt.hostRuntime.wallNow
    this.leads = new SourceLeadEmitter(o)
    this.shellExec = new SessionShell({
      scratch: this.scratch,
      outputsDir: this.outputsDir,
      toolOutputMaxBytes: o.toolOutputMaxBytes,
      health: new WorkerShellHealth(o.ledger.shell, o.workerId),
      signal: o.signal,
      deadlineMs: settleDeadlineMs(o.deadlineMs?.() ?? undefined, this.now()), // a relayed proof round may still be settling
      now: this.now,
      counter: name => this.counter(name),
    })
    this.session = new WorkerSession({
      o,
      scratch: this.scratch,
      systemPrompt: this.systemPrompt,
      outputsDir: this.outputsDir,
      now: this.now,
      counter: (name, delta) => this.counter(name, delta),
      swarmCounter: this.swarmCounter,
      stats: () => ({
        turns: this.turns,
        toolCalls: this.toolCalls,
        spills: this.shellExec.spills,
      }),
    })
    const bound = o.budgetUsd !== undefined || o.deadlineMs !== undefined
    this.progress = !bound
      ? null
      : createTurnProgress({
          spendUsd: () => o.rt.telemetry.spendUsd(),
          elapsedSec: () => o.rt.telemetry.elapsedSec(),
          ...(o.budgetUsd !== undefined ? { budgetUsd: o.budgetUsd } : {}),
          ...(o.deadlineMs !== undefined ? { deadlineMs: o.deadlineMs } : {}),
          now: this.now,
          counter: (name, delta) => this.counter(name, delta),
        })
  }

  async run(): Promise<MinimalWorkerResult> {
    const { workerId, signal } = this.o
    const { session } = this
    await mkdir(this.outputsDir, { recursive: true })
    await session.open()
    let stopReason: MinimalWorkerStopReason = 'finished'
    for (;;) {
      if (signal.aborted) {
        stopReason = 'aborted'
        break
      }
      await this.deliverBoardDelta()
      await session.checkpointIfOverflowing()
      if (session.checkpointResets !== this.seenResets) await this.appendResumeFacts()
      if (!this.o.admitTurn()) {
        stopReason = 'budget'
        break
      }
      // Append-only host progress line (never a rewrite of prior history; the KV-cached prefix stays intact),
      // rendered once the engine threaded the run's budget / deadline in; a fresh session opens with its brief.
      if (this.progress && session.sessionTurns > 0) {
        const roleFacts = role.roleProgressFacts(this.o.role, this.swarmCounter, this.rootFooter)
        this.rootFooter = roleFacts.footer
        const content = `${this.progress.line(this.turns)}${roleFacts.text}`
        await session.append({ role: 'user', content }, { metadata: { hostProgress: true } })
      }
      let res: SwarmLlmResponse
      const turnStartMs = this.now()
      try {
        // No output-token cap; transient provider failures are retried only by the hosted port's bounded retry.
        res = await this.o.llm.complete({
          messages: session.snapshot(),
          tools: role.sessionTools(this.o.role),
          toolChoice: 'auto',
          conversation: { id: session.conversationId(), turn: session.sessionTurns },
          signal,
        })
      } catch (err) {
        if (signal.aborted) stopReason = 'aborted'
        else if (isRunRefusal(err)) stopReason = 'budget'
        else if (isContextLengthRejection(err) && session.sessionTurns > 0) {
          // Reactive twin of the proactive guard (Coordinator parity): the provider rejected the physical window
          // (e.g. parallel tool outputs landed between estimates) -> the same checkpoint + fresh session, never a
          // rewrite of the rejected history. A fresh session (0 turns) that still overflows has nothing to shed.
          this.counter('checkpoint_reset.reactive_context_overflow')
          await session.checkpointAndReset()
          continue
        } else throw err
        break
      }
      this.usage.noteServed(res) // billed even when served after the stop
      if (signal.aborted) {
        // Served after the stop: its tool calls never run, but a tool-less reply is the session's paid-for last word.
        this.counter('turn.served_after_stop')
        await this.keepReplyAfterStop(res, turnStartMs)
        stopReason = 'aborted'
        break
      }
      this.usage.noteActive(this.now())
      this.turns += 1
      // The first turn after a checkpoint reset had only pointers to the archived results: it read no delivery yet.
      const resumed = session.checkpointResets > 0 && session.sessionTurns === 0
      if (!resumed) role.acknowledgeRoleDeliveries(this.o.role)
      this.o.board.reads.acknowledge(workerId, session.seenSeq)
      session.noteResponse(res) // re-bases the proactive overflow estimate on the provider-reported usage
      this.o.ledger.turns += 1
      this.counter('turn')
      // Provider KV-cache hits (prefix reuse of the append-only history) are recorded per turn and run-wide.
      const { cachedInputTokens } = res.usage
      this.counter('llm.cached_input_tokens', cachedInputTokens)
      if (cachedInputTokens > 0) this.o.rt.telemetry.recordCounter(PREFIX_CACHE_HIT_TURNS_COUNTER)
      this.turnShape.noteTurn(res)
      await this.appendServedTurn(res, turnStartMs)
      if (signal.aborted) {
        if (res.toolCalls.length === 0) this.leads.finalReply(res.text)
        stopReason = 'aborted' // stopped while the pre-stop turn was appended: its tool calls never execute
        break
      }
      if (res.toolCalls.length === 0 && res.finishReason === 'length') {
        // Cut at the provider's output ceiling: the truncated reply stays verbatim (Law 1); one appended notice continues.
        this.counter('llm.length_continuation')
        await session.append(
          { role: 'user', content: LENGTH_CONTINUATION_NOTICE },
          { metadata: { lengthContinuation: true } },
        )
        continue
      }
      if (res.toolCalls.length === 0) {
        // An empty glitch (0 tool calls, 0 text) is re-asked with one appended host notice, never a clean finish.
        const textOnly = this.turnShape.textOnlyTurn()
        if (textOnly.kind === 'retry') {
          this.counter('llm.empty_response_retry')
          const metadata = { emptyResponseNotice: true }
          await session.append({ role: 'user', content: textOnly.notice }, { metadata })
          continue
        }
        if (textOnly.kind === 'exhausted' && (await this.emptyResponseReset())) continue
        // A Root reply never ends the scan; a child's second text-only reply ends its session.
        const notice = textOnly.kind === 'reply' ? role.narrationNotice(this.o.role) : null
        if (notice !== null) {
          await session.append({ role: 'user', content: notice }, { metadata: { narration: true } })
          continue
        }
        if (textOnly.kind === 'reply') {
          this.leads.finalReply(res.text) // persisted before the session ends
          // A note or confirmation landed while this reply was generated: the child reads it before it may exit.
          const late = await this.deliverBoardDelta()
          const unread = late.some(e => e.kind !== 'lifecycle')
          if (unread) this.counter('board.read_before_finish')
          const warning = this.turnShape.endWarning()
          if (warning !== null) {
            this.counter('llm.text_only_warning')
            const metadata = { textOnlyWarning: true }
            await session.append({ role: 'user', content: warning }, { metadata })
          }
          if (unread || warning !== null) {
            this.turnShape.holdReply()
            continue
          }
        }
        stopReason = textOnly.kind === 'exhausted' ? 'empty_response' : 'finished'
        break
      }
      await runToolCallBatch(res.toolCalls, this.toolBatch)
      if (this.finished) break // the Root's accepted finish_scan (stopReason stays `finished`)
    }
    const { turns, toolCalls, confirmed, o } = this
    const spills = this.shellExec.spills
    const counts = { turns, toolCalls, spills, checkpointResets: session.checkpointResets }
    const summary = this.turnShape.exitSummary()
    return { workerId, area: o.area, ...counts, confirmed, stopReason, summary }
  }

  /**
   * The Root's empty-glitch retries are spent: continue in a fresh checkpointed session instead of ending the scan, at
   * most `SWARM_ROOT_EMPTY_RESPONSE_RESETS` times per run (`false`: settle as `empty_response`, as a child always does).
   */
  private async emptyResponseReset(): Promise<boolean> {
    const { session } = this
    if (this.o.role.kind !== 'root' || session.sessionTurns === 0) return false
    if (this.emptyResets >= SWARM_ROOT_EMPTY_RESPONSE_RESETS) return false
    this.emptyResets += 1
    this.counter('checkpoint_reset.root_empty_response')
    await session.checkpointAndReset()
    return true
  }

  /** Append the role's unseen board events (one `user` message) and advance the session's board cursor. */
  private async deliverBoardDelta(): Promise<readonly SwarmBoardEvent[]> {
    const { session } = this
    const { cursor, events } = role.unseenBoardEvents(this.o, session.seenSeq, this.swarmCounter)
    if (events.length > 0) {
      const title = `Board update (#${session.seenSeq + 1}..#${cursor}):`
      const content = [title, ...events.map(renderSwarmBoardEvent)].join('\n')
      await session.append({ role: 'user', content })
    }
    session.seenSeq = cursor
    return events
  }

  /** One served turn, appended verbatim with its usage. */
  private appendServedTurn(res: SwarmLlmResponse, turnStartMs: number): Promise<void> {
    return this.session.append(
      {
        role: 'assistant',
        content: res.text,
        ...(res.toolCalls.length > 0 ? { tool_calls: res.toolCalls } : {}),
        ...(res.reasoning ? { reasoning: res.reasoning } : {}), // verbatim, replayed every later turn (Law 1)
      },
      {
        metadata: {
          ...turnUsageMetadata(res, this.now() - turnStartMs),
          ...(res.thinking?.trim() ? { thinking: res.thinking } : {}),
        },
      },
    )
  }

  /** A tool-less reply served after the stop: durable lead, report summary and transcript (no counted turn). */
  private async keepReplyAfterStop(res: SwarmLlmResponse, turnStartMs: number): Promise<void> {
    if (res.toolCalls.length > 0 || res.text.trim() === '') return
    const { board, workerId } = this.o
    if (board.isDisposed()) return this.counter('turn.final_reply_after_dispose') // abandoned past the drain grace
    this.counter('turn.final_reply_after_stop')
    this.turnShape.noteTurn(res)
    board.reads.acknowledge(workerId, this.session.seenSeq)
    this.leads.finalReply(res.text)
    await this.appendServedTurn(res, turnStartMs)
  }

  /** A fresh `wN.rK` session's resume facts (latest `r<N>`); the Root's footer re-bases to a full one. */
  private async appendResumeFacts(): Promise<void> {
    this.seenResets = this.session.checkpointResets
    const latestRound = this.exploreSeq > 0 ? `r${this.exploreSeq}` : null
    this.rootFooter = FRESH_ROOT_FOOTER
    role.noteRoleFreshConversation(this.o.role)
    const content = renderCheckpointResumeFacts({ reset: this.seenResets, latestRound })
    await this.session.append(
      { role: 'user', content },
      { metadata: { checkpointResumeFacts: true } },
    )
  }

  private counter(name: string, delta = 1): void {
    this.o.rt.telemetry.recordCounter(`coding_swarm_minimal.${name}`, delta)
  }
  private readonly swarmCounter: role.SwarmCounter = (name, delta = 1) =>
    this.o.rt.telemetry.recordCounter(`coding_swarm.${name}`, delta)

  /** Independent calls of a turn dispatch concurrently; spill + append run in call-index order. */
  private readonly toolBatch: ToolCallBatch<ToolOutput> = {
    schedule: call => role.sessionCallScheduling(this.o.role, call),
    execute: async call => {
      this.toolCalls += 1
      const control = await role.dispatchRootControl(this.o.role, call)
      if (control === null) return dispatchCodingSwarmToolCall(call, this.toolHandlers)
      this.finished ||= control.finished
      return control.output
    },
    commit: async (call, out) => {
      const content = await this.shellExec.shape(out)
      const msg = { role: 'tool', tool_call_id: call.id, content } as const
      await this.session.append(msg, { toolName: call.function.name })
      role.noteRoleToolResult(this.o.role, call)
      if (!this.o.signal.aborted) this.usage.noteActive(this.now())
    },
    stopped: () => this.finished || this.o.signal.aborted, // an abort mid-batch skips every later call
    counter: name => this.swarmCounter(name),
  }

  /** Every command but one plain builtin call; `relayed` builtins need the workspace's relay shims. */
  private async shell(
    command: string,
    argv: string[],
    stdin: string | undefined,
    hostBuiltins: ShellHostBuiltins,
    timeout: ShellTimeoutClass,
  ): Promise<ToolOutput> {
    const { rt, workspace } = this.o
    if (hostBuiltins === 'relayed' && !workspace) {
      this.counter('tool.relay_without_workspace')
      return usageError(NO_RELAY_USAGE)
    }
    if (hostBuiltins === 'relayed') this.counter('tool.relay_compound')
    const sandbox = workspace?.sandbox ?? rt.sandbox
    // Unmounted host scratch / `/kovo-sdk` are invisible to the run sandbox: only those reads are served host-side.
    if (sandbox && (workspace || !argv.slice(1).some(p => this.scratch.servesHostSide(p)))) {
      const r = await this.shellExec.exec(sandbox, command, stdin, timeout)
      // A shell command is never live-probe progress: only `kovo-run` explores advance `explores_since_prove`.
      return r.output
    }
    this.counter('tool.read_only')
    const served = await this.scratch.readOnly(argv, rt.repo)
    return (
      served ?? {
        exitCode: 127,
        text: `bash: '${argv[0]}' unavailable without a workspace sandbox (read-only: ls, cat, sed -n 'A,Bp')`,
      }
    )
  }

  /** `kovo-run`: help, `--premise`, explore (one zero-custody round) or a proof (`kovo.prove(...)` / `--oracle`). */
  private async kovoRun(argv: string[], stdin: string | undefined, origin: KovoRunOrigin) {
    const help = this.refuseAfterStop('kovo-run') ?? kovoRunHelpOf(argv) // zero-LLM help: no round/egress
    if (help !== null) return help
    role.countKovoRun(this.o.role, this.swarmCounter)
    const args = parseKovoRunArgv(argv)
    if (typeof args === 'string') {
      this.counter('tool.invalid_args')
      return usageError(args)
    }
    // `-e <code>` or the heredoc / stdin script: ONE script source, the same preflight + round either way.
    const scriptInput = kovoRunScriptOf(args.inline, stdin)
    if ('usage' in scriptInput) {
      this.counter('tool.invalid_args')
      return usageError(scriptInput.usage)
    }
    const { script } = scriptInput
    // One command, routed by script shape: a `kovo.prove(...)` mark settles without any `--prove` mode switch.
    const route = classifyUnifiedKovoRun(args, script ?? '')
    this.counter(`kovo_run.route.${route}`)
    const routeUsage = kovoRunRouteUsageError(args, route)
    if (routeUsage !== null) {
      this.counter('tool.invalid_args')
      return usageError(routeUsage)
    }
    if (args.premise !== undefined)
      return this.kovoRunPremise({ ...args, premise: args.premise }, script)
    if (route === 'explore') return this.kovoRunExplore(script, args, origin)
    // `prove_inline` without a `--prove` token settles through the universal set settlement (bare `--prove`).
    const prove = { ...args, prove: args.prove ?? UNIVERSAL_PROVE_ORACLE }
    const source = proveScriptSourceOf(prove, script, this.o.ledger.replays.viewOf(this.o.workerId))
    if ('usage' in source) {
      this.counter(source.counter)
      return usageError(source.usage)
    }
    return this.kovoRunProve(prove.prove, source, prove)
  }

  /** `kovo-run --premise`: the host's zero-send RBAC premise cascade answer (no round, no lease, no request). */
  private kovoRunPremise(
    a: KovoRunArgs & { readonly premise: string },
    script: string | undefined,
  ): ToolOutput {
    const query = premiseQueryOf(a, script)
    if ('usage' in query) {
      this.counter('tool.invalid_args')
      return usageError(query.usage)
    }
    this.counter(query.kind === 'operation' ? 'kovo_run.premise_query' : 'kovo_run.premise_listing')
    return renderPremiseQuery(this.o.rt.kernel.queryRbacPremise(query))
  }

  private async kovoRunExplore(script: string | undefined, a: KovoRunArgs, origin: KovoRunOrigin) {
    const { rt, ledger, workerId } = this.o
    if (script === undefined) {
      this.counter('tool.invalid_args')
      return usageError("kovo-run: provide an explore script (kovo-run <<'EOF' ... EOF, or stdin)")
    }
    const id = `r${++this.exploreSeq}`
    try {
      this.scratch.stageExploreScript(id, script, n => this.counter(n), origin, this.o.sessionId)
    } catch (err) {
      this.counter('kovo_run.explore_script_stage_error')
      return kovoRunHostError('kovo-run: host error: ', err)
    }
    ledger.replays.begin(workerId, id, script)
    this.progress?.noteExplore()
    let out: ExploreScriptOutcome
    try {
      const archive = this.scratch.exploreArchive(id)
      out = await rt.kernel.runExploreScript({
        script,
        archive,
        ...(a.args ? { args: a.args } : {}),
        ...kovoRunTimeoutInput(a, this.o.deadlineMs, this.now, n => this.counter(n)),
        autoMatrix: workerExploreAdmission(this.o), // each auto-matrix proof row: session abort + run stop gate
      })
    } catch (err) {
      this.counter('kovo_run.error')
      return kovoRunHostError('kovo-run: host error: ', err)
    } finally {
      ledger.replays.settle(workerId, id, () => readExploreStateSnapshot(this.scratch.root))
    }
    // The seam's auto-matrix receipts board under the floor's method-exact `<METHOD> <path>` key (replay: `--from id`).
    for (const c of exploreAutoMatrixConfirmationsOf(out, n => this.swarmCounter(`explore.${n}`)))
      this.boardConfirmation(
        { oracle: c.oracle, subject: c.operationKey, receiptId: c.receiptId },
        script,
      )
    this.boardAutoRefusedThenDone(out, script)
    // Run-wide differentials (`/kovo-shared/route-ledger.jsonl`) ride the round's host notes (`kovo-run-diff.ts`).
    this.recordRunExchanges(out.exchanges)
    // `kovo.diff` reading: raw facts + copy-paste `--prove` commands; the agent decides whether to prove.
    this.counter(`kovo_run.diff_settle.${out.autoSettle.kind}`)
    // The round already ran: a failed share is a host note on its outcome, never a retryable host error.
    const projections = new RoundProjections('explore', this.swarmCounter)
    projections.run('archive_share', undefined, () =>
      this.scratch.shareExploreArchive(out.exchanges),
    )
    const text = renderExploreOutput(id, projections.annotate(out), this.scratch.shared, a.json)
    return { exitCode: out.exitCode, text }
  }

  /** Tap host-recorded exchanges into the run ledger with the deterministic floor's op key (`GET /path`). */
  private recordRunExchanges(exchanges: readonly ExploreScriptExchange[]): void {
    const { ledger, target } = this.o
    const targetOrigin = new URL(target).origin
    for (const ex of exchanges) {
      let op: string | null = null
      if (URL.canParse(ex.path, target)) {
        const url = new URL(ex.path, target)
        const where = url.origin === targetOrigin ? '' : url.origin
        op = `${ex.method.toUpperCase()} ${where}${url.pathname}`
      } else this.counter('kovo_run.unparsable_exchange_path')
      tallyLedgerSend(ledger, ex.persona, ex.status, op)
    }
  }

  private async kovoRunProve(
    oracle: string,
    { script, state }: Exclude<ReturnType<typeof proveScriptSourceOf>, { readonly usage: string }>,
    args: KovoRunArgs,
  ): Promise<ToolOutput> {
    const { rt } = this.o
    // The replayed round's `kovo.state`, else the worker's own, frozen once for both rounds (unreadable state fails closed, never reset).
    let stateSnapshot: Readonly<Record<string, unknown>>
    try {
      if (state.kind === 'unreadable') throw state.error
      stateSnapshot =
        state.kind === 'settled' ? state.snapshot : readExploreStateSnapshot(this.scratch.root)
    } catch (err) {
      this.counter('prove.state_snapshot_error')
      return kovoRunHostError('kovo-run --prove: explore kovo.state unreadable: ', err)
    }
    if (!args.dryRun) this.progress?.noteProve(this.turns)
    let outcome: ProofScriptOutcome
    try {
      outcome = await rt.kernel.runProofScript({
        oracle,
        script,
        stateSnapshot,
        ...(args.hypothesis ? { hypothesis: args.hypothesis } : {}),
        ...(args.op ? { opId: args.op } : {}),
        ...(args.path ? { targetPath: args.path } : {}),
        ...(args.mode ? { mode: args.mode } : {}),
        ...(args.args ? { args: args.args } : {}),
        ...kovoRunTimeoutInput(args, this.o.deadlineMs, this.now, n => this.counter(n)),
        ...(args.dryRun ? { dryRun: true } : {}),
        ...(args.parentReceiptIds.length > 0 ? { parentReceiptIds: args.parentReceiptIds } : {}),
      })
    } catch (err) {
      this.counter('prove.error')
      return kovoRunHostError('kovo-run --prove: kernel error: ', err)
    }
    const target = args.op ?? outcome.pathTemplate ?? args.path
    const seq = ++this.proveSeq
    const req = {
      oracle,
      dryRun: args.dryRun,
      script,
      output: args.json ? ('json' as const) : ('text' as const),
      savedSeq: seq,
      ...(args.mode ? { mode: args.mode } : {}),
      ...(args.op ? { op: args.op } : {}),
      ...(target ? { target } : {}),
    }
    const r = renderProveRun(req, outcome, this.session.recipeCards)
    if (r.recipe !== undefined) this.counter('kovo_run.recipe_card')
    if (outcome.confirmed && !r.confirmed) {
      // A confirmation without a host receipt can be neither audited nor cited: fail closed (count, never score).
      this.counter('prove.confirmed_without_receipt')
    } else if (r.confirmed && outcome.receiptId) {
      // A universal proof (bare `--prove`) boards the one oracle its set settlement confirmed.
      const settled = settledOracleOf(oracle, outcome)
      const subject = provedOperationOf(outcome, args.op)
      this.boardConfirmation({ oracle: settled, subject, receiptId: outcome.receiptId }, script)
    }
    this.boardAutoRefusedThenDone(outcome, script)
    if (r.diagnostics) rt.telemetry.recordCounter('coding_prove.rejection_diagnostics_emitted')
    if (r.confirmed && outcome.escalation)
      rt.telemetry.recordCounter('coding_prove.confirm_escalation_rendered')
    const run = { script, output: r.text, exitCode: r.exitCode, outcome, confirmed: r.confirmed }
    const at = { mode: args.mode ?? null, opKey: target ?? null, dryRun: args.dryRun }
    try {
      this.scratch.stageProveRun(seq, { ...run, ...at }, n => this.counter(n))
    } catch (err) {
      // The verdict stands (never a retryable host error); `--json` stays one parseable document (counted only).
      this.counter('kovo_run.prove_run_stage_error')
      if (!args.json) {
        const notice = `[host notice] exchanges/p${seq}.json not written (this verdict is final): ${errorSummary(err)}`
        return { exitCode: r.exitCode, text: `${r.text}\n${notice}` }
      }
    }
    return { exitCode: r.exitCode, text: r.text }
  }

  /** Board one kernel receipt: deduplicated by receipt id AND oracle + subject (one evidence set never scores twice). */
  private boardConfirmation(c: MinimalConfirmation, script: string): void {
    const { board, ledger, workerId } = this.o
    const input = agenticConfirmationOf(board, workerId, c, script)
    if (recordBoardConfirmation(board, ledger, input, this.swarmCounter).kind === 'boarded') {
      this.confirmed.push(c)
      this.counter('confirmed')
    } else this.counter('confirmed.duplicate')
  }

  /** The rounds' persisted auto refused-then-done receipts board like a `--prove` confirmation (board == run totals). */
  private boardAutoRefusedThenDone(
    out: Pick<ExploreScriptOutcome, 'autoRefusedThenDone'>,
    script: string,
  ): void {
    for (const c of autoRefusedThenDoneConfirmationsOf(out, n => this.swarmCounter(n)))
      this.boardConfirmation(
        { oracle: c.oracle, subject: c.endpoint, receiptId: c.receiptId },
        script,
      )
  }

  /** The run signal is live and the bound deadline (if any) has not passed (the zero-prove notice's runway fact). */
  private refuseAfterStop(builtin: string): ToolOutput | null {
    if (this.o.signal.aborted) this.counter('tool.refused_after_abort') // relayed: until unbind
    return this.o.signal.aborted ? usageError(`${builtin}: refused: the run was aborted`) : null
  }
  private kovoBoard(argv: string[], stdin: string | undefined): ToolOutput {
    this.counter('tool.kovo_board')
    return this.leads.runBoardCommand(argv, stdin)
  }
}

export async function runMinimalCodingWorker(
  opts: MinimalWorkerOptions,
): Promise<MinimalWorkerResult> {
  const worker = new MinimalCodingWorker(opts) // its host builtins serve in-container shims while it runs
  const unbindRelay = opts.workspace?.bindBuiltinRelayDispatcher(worker.toolHandlers)
  return worker.run().finally(() => {
    unbindRelay?.()
    // Every exit (finished, stopped, thrown) emits the session's usage once, before the engine's host summary.
    worker.usage.emit(opts.workerId, (name, delta) =>
      opts.rt.telemetry.recordCounter(`coding_swarm.${name}`, delta),
    )
  })
}
