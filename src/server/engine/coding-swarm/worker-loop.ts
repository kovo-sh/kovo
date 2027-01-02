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
import {
  attestedOriginOf,
  confirmedSubjectOf,
  proveDispositionOf,
  settledOracleOf,
} from './prove-rejection-disposition.ts'
import { mkdir } from 'node:fs/promises'
import { join } from 'node:path'
import type { ExploreScriptOutcome, KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime-proof.ts'
import {
  createTurnProgress,
  isRunRefusal,
  type TurnProgress,
} from '../../core/budgets/turn-gate.ts'
import { agenticConfirmationOf } from './shared-plane-receipts.ts'
import { settledOracleRefsOf } from './seam-receipt-identity.ts'
import type { OracleRef } from '../../verify/coding-prove/prove-oracle-routing.ts'
import { recordBoardConfirmation } from './host-confirmation-boarding.ts'
import { RoundProjections } from './round-projections.ts'
import type { Turn0Timeline } from '../../observability/turn0-timeline.ts'
import { UNRECORDED_AGENT, type LoopTimeline } from '../../observability/loop-timeline.ts'
import type { CallFacts } from '../../observability/loop-call-facts.ts'
import { redact } from '../../redact.ts'
import type { SwarmHostFacts } from './swarm-host-facts.ts'
import type { SwarmBoard } from './swarm-board.ts'
import * as role from './root-session.ts'
import type { DutyCall } from './worker-mode.ts'
import { PREFIX_CACHE_HIT_TURNS_COUNTER, type SwarmRoleMeter } from './types.ts'
import { buildWorkerSystemPrompt, sessionKindOf } from './swarm-prompt-doctrine.ts'
import type { SwarmFloorPersona } from './swarm-floor.ts'
import {
  KOVO_RUN_EXIT,
  kovoRunRouteOf,
  kovoRunRouteUsageError,
  kovoRunTimeoutInput,
  parseKovoRunCommand,
  proveScriptSourceOf,
  renderKovoRunHelp,
  renderProveRun,
  type KovoRunPremiseCommand,
  type KovoRunProveCommand,
  type KovoRunScriptCommand,
} from './kovo-run-render.ts'
import { withPriorRoundFacts } from './kovo-run-prove-render.ts'
import { kovoRunScriptOf } from './kovo-run-inline.ts'
import { renderExploreOutput } from './kovo-run-explore-output.ts'
import { premiseQueryOf, renderPremiseQuery } from './kovo-run-premise.ts'
import {
  dispatchCodingSwarmToolCall,
  endTaskReportOf,
  runToolCallBatch,
  NO_RELAY_USAGE,
  shellWordsOf,
  usageError,
  type CodingSwarmSessionHandlers,
  type KovoRunOrigin,
  type RelayedToolHandlers,
  type ShellHostBuiltins,
  type ShellTimeoutClass,
  type CodingSwarmToolOutput,
  type ToolCallBatch,
} from './tool-surface.ts'
import {
  errorSummary,
  kovoRunHostError,
  WorkerScratch,
  type SwarmWorkspace,
  type SwarmWorkspaceProvider,
} from './run-artifacts.ts'
import { readExploreStateSnapshot } from '../../verify/coding-prove/prove-explore-state.ts'
import { SessionShell } from './session-shell.ts'
import { LENGTH_CONTINUATION_NOTICE, WorkerTurnShape } from './worker-turn-shape.ts'
import { ContractBreachLatch } from './swarm-contracts.ts'
import { SourceLeadEmitter } from './source-leads.ts'
import { isPromptTooLarge } from './swarm-llm-types.ts'
import type { SwarmLlmPort, SwarmLlmResponse } from './swarm-llm-types.ts'
import type { RouteHopTap } from './swarm-hop-tap.ts'
import type { KernelBindings } from './seam-kernel-port.ts'
import { WorkerSession } from './worker-checkpoint.ts'
import type { MinimalConfirmation, MinimalWorkerOptions } from './worker-session-options.ts'
import { runKovoGraphBuiltin } from './code-graph-plane.ts'
import { unreadRouteFileLine } from './source-read-ranges.ts'
import { WorkerShellHealth } from './shell-health.ts'
import type { AttemptEnd } from '../../../shared/unfinished-checks.ts'
import { WorkerUsageTally } from './worker-usage-telemetry.ts'
import { servedTurnMessage, tallyExploreExchanges } from './worker-turn-records.ts'
import { CallObserver, watchLeads, type BoardedClaim } from './worker-call-facts.ts'
import {
  acknowledgeWorkerEvents,
  freshTurnBoundary,
  runRootTurnBoundary,
  type TurnBoundaryDeps,
} from './turn-boundary.ts'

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
export interface MinimalSwarmRuntime extends KovoScanRuntime, SwarmHostFacts, KernelBindings {
  /** The run's id: keys its broker feeds, receipt plane and transcript sessions. */
  readonly runId: string
  readonly llm?: SwarmLlmPort | null
  /** The run's role meter when `llm` already reports to it (`runCodingSwarmOnSeam`); absent = the engine meters `llm`. */
  readonly roleMeter?: SwarmRoleMeter
  readonly personas?: readonly SwarmPersonaSummary[]
  /** The seam send's scrubbed per-hop feed (the engine subscribes the run's route ledger). */
  readonly hopTap: RouteHopTap
  /** Adds a proof attempt that ended to the stored count of the run. */
  readonly recordProofAttempt: (end: AttemptEnd) => void
  readonly repo:
    | (NonNullable<KovoScanRuntime['repo']> & {
        listFiles?(prefix?: string): Promise<readonly string[]>
      })
    | null
  /** Host-provisioned per-worker workspaces (dedicated container + `/kovo-scratch` mount), or named host-only scratch. */
  readonly workspaces: SwarmWorkspaceProvider
  /** The run's persistent scratch root (`<dataDir>/scratch/<runId>`); absent/null = ephemeral temp host scratch. */
  readonly runScratchDir?: string | null
  /** Where this session records its Turn-0 steps. */
  readonly timeline: Turn0Timeline
  /** Where every agent records the turns of its loop, and the host each sub-worker's start and stop. */
  readonly loopTimeline: LoopTimeline
}

export { createSwarmRunLedger, type SwarmRunLedger } from './swarm-run-ledger.ts'
export type {
  MinimalConfirmation,
  MinimalWorkerOptions,
  WorkerExecutionPlane,
  WorkerRunway,
} from './worker-session-options.ts'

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
  /** The session's `end_task` report, else its last prose or an `empty_exit` fact line (`WorkerTurnShape.exitSummary`). */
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
  private taskEnded = false // a sub-worker's `end_task` was accepted
  /** Last explore round number (`r<N>`); the round's script is persisted as `exchanges/r<N>.js`. */
  private exploreSeq = 0
  /** Last staged `--prove` execution number (`p<N>`): each is staged as `exchanges/p<N>.{js,out,json}`. */
  private proveSeq = 0
  private readonly progress: TurnProgress // host progress meter (its line reads `unbounded` / `none` without a runway)
  private readonly boundary: TurnBoundaryDeps // what runs between two model calls (`turn-boundary.ts`)
  private readonly shown = freshTurnBoundary() // what the boundary already showed this session
  private readonly workspace: SwarmWorkspace | null
  private readonly deadlineMs: () => number | null
  private emptyResets = 0 // fresh sessions the Root's spent empty-response retries opened
  private readonly turnShape = new WorkerTurnShape()
  private readonly breach = new ContractBreachLatch()
  private readonly leads: SourceLeadEmitter // own board leads + final reply -> the durable run board at emission
  private readonly shellExec: SessionShell // sandbox shell + spill-before-append (feeds the run ledger's shell tally)
  /** Per-worker billed usage + true last-active time, emitted once at the session's end (`worker-usage-telemetry.ts`). */
  readonly usage = new WorkerUsageTally()
  private recorder = UNRECORDED_AGENT // observes only; opened once the opening message (a Turn-0 step) is appended
  private readonly o: MinimalWorkerOptions
  private readonly observer: CallObserver
  /** Serves the builtins this session's shell commands call. */
  readonly relayedHandlers: RelayedToolHandlers = {
    serve: ({ builtin, argv, stdin }, run) =>
      this.recorder.relayed({ builtin, argv, stdin, save: this.observer.save }, facts =>
        run(this.handlersFor(facts)),
      ),
  }

  /** The host builtins and shell that answer one call; `facts` takes what its timeline record says of it. */
  private handlersFor(facts: CallFacts): CodingSwarmSessionHandlers {
    return {
      kovoRun: async (argv, stdin, origin) =>
        this.refuseOutsideDuty({ builtin: 'kovo-run' }) ??
        this.breach.watch(async () =>
          this.scratch.stageKovoRun(await this.kovoRun(argv, stdin, origin, facts), n =>
            this.counter(n),
          ),
        ),
      kovoBoard: (argv, stdin) =>
        this.refuseAfterStop('kovo-board') ??
        this.refuseOutsideDuty({ builtin: 'kovo-board', verb: argv[0] }) ??
        this.kovoBoard(argv, stdin, facts),
      kovoGraph: (argv, stdin) => {
        facts.describe(() => ({ kind: 'code_graph' }))
        return (
          this.refuseAfterStop('kovo-graph') ??
          runKovoGraphBuiltin(this.scratch.shared, argv, stdin, this.swarmCounter)
        )
      },
      shell: async (...call) => this.refuseAfterStop('bash') ?? this.shell(facts, ...call),
      endTask: summary => this.endTask(summary),
      counter: name => this.counter(name),
    }
  }

  constructor(o: MinimalWorkerOptions) {
    this.o = o
    this.outputsDir = join(o.scratchDir, 'outputs')
    const { executionPlane: plane, runway } = o
    this.workspace = plane.kind === 'workspace' ? plane.workspace : null
    this.scratch =
      plane.kind === 'workspace'
        ? new WorkerScratch(o.scratchDir, plane.workspace)
        : new WorkerScratch(o.scratchDir, undefined, plane.hostPlane)
    this.deadlineMs = runway.kind === 'bounded' ? runway.deadlineMs : () => null
    this.systemPrompt = buildWorkerSystemPrompt(o.rt, o.target, sessionKindOf(o.role))
    this.now = o.rt.hostRuntime.wallNow
    this.leads = new SourceLeadEmitter({ ...o, plane: this.scratch.shared })
    const openedMs = this.now()
    this.shellExec = new SessionShell({
      scratch: this.scratch,
      outputsDir: this.outputsDir,
      toolOutputMaxBytes: o.toolOutputMaxBytes,
      health: new WorkerShellHealth(o.ledger.shell, o.workerId),
      signal: o.signal,
      deadlineMs: () => settleDeadlineMs(this.deadlineMs() ?? undefined, openedMs), // a relayed proof round may still be settling
      now: this.now,
      counter: name => this.counter(name),
    })
    this.observer = new CallObserver(o.rt, o.workerId, this.scratch.exploreDir)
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
      observeRestart: (reason, restart) => this.recorder.restart(reason, restart),
    })
    this.progress = createTurnProgress({
      spendUsd: () => o.rt.telemetry.spendUsd(),
      elapsedSec: () => o.rt.telemetry.elapsedSec(),
      ...(runway.kind === 'bounded' ? { budgetUsd: runway.budgetUsd } : {}),
      deadlineMs: this.deadlineMs,
      now: this.now,
      counter: (name, delta) => this.counter(name, delta),
    })
    this.boundary = {
      o,
      session: this.session,
      progress: this.progress,
      swarmCounter: this.swarmCounter,
      turns: () => this.turns,
      beginTurn: () => this.recorder.beginTurn(this.turns + 1),
      latestRound: () => (this.exploreSeq > 0 ? `r${this.exploreSeq}` : null),
      readWire: this.leads.readWire,
    }
  }

  async run(): Promise<MinimalWorkerResult> {
    const { workerId, signal, rt, sessionId } = this.o
    const { session } = this
    await mkdir(this.outputsDir, { recursive: true })
    await session.open()
    const scrub = (text: string): string => redact(text, rt.vaultSecrets())
    const { kind } = this.o.role
    this.recorder = rt.loopTimeline.openAgent({ kind, sessionId, signal, scrub })
    let stopReason: MinimalWorkerStopReason = 'finished'
    for (;;) {
      const next = await runRootTurnBoundary(this.boundary, this.shown)
      if (next.kind === 'stop') {
        stopReason = next.reason
        break
      }
      let res: SwarmLlmResponse
      const turnStartMs = this.now()
      try {
        // No output-token cap; transient provider failures are retried only by the hosted port's bounded retry.
        res = await this.recorder.ask(session.nextTranscriptIndex, () =>
          this.o.llm.complete({
            messages: session.snapshot(),
            tools: role.sessionTools(this.o.role),
            toolChoice: 'auto',
            conversation: session.conversation(),
            signal,
          }),
        )
      } catch (err) {
        if (signal.aborted) stopReason = 'aborted'
        else if (isRunRefusal(err)) stopReason = 'budget'
        else if (isPromptTooLarge(err) && (session.sessionTurns > 0 || session.isForked)) {
          // Reactive twin of the proactive guard (Coordinator parity): the provider rejected the physical window, or
          // Kovo its own request size limit (e.g. parallel tool outputs landed between estimates) -> the same checkpoint + fresh session, never a
          // rewrite of the rejected history. A fresh session (0 turns) that still overflows has nothing to shed; a forked
          // one sheds the conversation it inherited.
          this.counter('checkpoint_reset.reactive_context_overflow')
          await session.checkpointAndReset('context_overflow')
          continue
        } else throw err
        break
      }
      this.usage.noteServed(res) // billed even when served after the stop
      if (signal.aborted) {
        // Served after the stop: its tool calls never run, but a reply or `end_task` report is the paid-for last word.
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
      acknowledgeWorkerEvents(this.o.role, res)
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
        if (res.toolCalls.length === 0) this.leads.finalReply(this.turnShape.reply)
        this.turnShape.endTask(endTaskReportOf(res.toolCalls) ?? '')
        stopReason = 'aborted' // stopped while the pre-stop turn was appended: its tool calls never execute
        break
      }
      if (res.toolCalls.length === 0 && res.finishReason === 'length') {
        // Cut at the provider's output ceiling: the truncated reply stays verbatim (Law 1); one appended notice continues.
        this.counter('llm.length_continuation')
        this.turnShape.holdCutReply()
        await session.append(
          { role: 'user', content: LENGTH_CONTINUATION_NOTICE },
          { metadata: { lengthContinuation: true } },
        )
        continue
      }
      if (res.toolCalls.length === 0) {
        // An empty glitch (0 tool calls, 0 text) is re-asked with one appended host notice, never a clean finish.
        const textOnly = this.turnShape.textOnlyTurn()
        if (textOnly.kind === 'thought_only' && role.parksOnThought(this.o.role, this.turnShape))
          continue
        if (textOnly.kind === 'retry' || textOnly.kind === 'thought_only') {
          this.counter('llm.empty_response_retry')
          const metadata = { emptyResponseNotice: true }
          await session.append({ role: 'user', content: textOnly.notice }, { metadata })
          continue
        }
        if (textOnly.kind === 'exhausted' && (await this.emptyResponseReset())) continue
        if (textOnly.kind === 'reply') {
          // Narration never ends a session: the Root finishes with `finish_scan`, a child with `end_task`.
          const after = role.afterReply(this.o.role, this.o.board)
          if (after.kind === 'notice') {
            const metadata = { narration: true }
            await session.append({ role: 'user', content: after.text }, { metadata })
          }
          continue
        }
        stopReason = 'empty_response'
        break
      }
      await runToolCallBatch(res.toolCalls, this.toolBatch)
      this.breach.rethrow()
      if (!signal.aborted && res.finishReason !== 'length') session.publishContext()
      if (this.isFinished()) break // stopReason stays `finished`
    }
    // The `end_task` report, or the prose a session stopped by something else leaves.
    if (!this.o.board.isDisposed()) this.leads.finalReply(this.turnShape.lastWord)
    const { turns, toolCalls, confirmed, o } = this
    const spills = this.shellExec.spills
    const counts = { turns, toolCalls, spills, checkpointResets: session.checkpointResets }
    const summary = [this.turnShape.exitSummary(), ...this.auditedFileFacts()].join('\n')
    return { workerId, area: o.area, ...counts, confirmed, stopReason, summary }
  }

  /** The `unread=` line of each route file an auditor leaves: appended to its report once it ended, never a hold on it. */
  private auditedFileFacts(): string[] {
    const { role: session, ledger, workerId } = this.o
    if (session.kind !== 'subworker' || session.duty !== 'auditor') return []
    const files = ledger.sourceRoutes.unreadRouteFiles(workerId)
    if (files.length > 0) this.counter('auditor.route_file_facts', files.length)
    return files.map(unreadRouteFileLine)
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
    await session.checkpointAndReset('empty_response_retries')
    return true
  }

  /** One served turn, appended verbatim with its usage. */
  private appendServedTurn(res: SwarmLlmResponse, turnStartMs: number): Promise<void> {
    return this.session.append(...servedTurnMessage(res, this.now() - turnStartMs))
  }

  /** A tool-less reply served after the stop: durable lead, report summary and transcript (no counted turn). */
  private async keepReplyAfterStop(res: SwarmLlmResponse, turnStartMs: number): Promise<void> {
    const report = endTaskReportOf(res.toolCalls)
    if (report === null && (res.toolCalls.length > 0 || res.text.trim() === '')) return
    const { board, workerId } = this.o
    if (board.isDisposed()) return this.counter('turn.final_reply_after_dispose') // abandoned past the drain grace
    this.counter('turn.final_reply_after_stop')
    this.turnShape.noteTurn(res)
    this.turnShape.endTask(report ?? '')
    board.reads.acknowledge(workerId, this.session.seenSeq)
    this.leads.finalReply(report ?? this.turnShape.reply)
    await this.appendServedTurn(res, turnStartMs)
  }

  private counter(name: string, delta = 1): void {
    this.o.rt.telemetry.recordCounter(`coding_swarm_minimal.${name}`, delta)
  }
  private readonly swarmCounter: role.SwarmCounter = (name, delta = 1) =>
    this.o.rt.telemetry.recordCounter(`coding_swarm.${name}`, delta)

  /** Independent calls of a turn dispatch concurrently; spill + append run in call-index order. */
  private readonly toolBatch: ToolCallBatch<ToolOutput> = {
    schedule: call => role.sessionCallScheduling(this.o.role, call),
    execute: call =>
      this.recorder.tool(call, async facts => {
        this.toolCalls += 1
        const control = await role.dispatchRootControl(this.o.role, call, decision =>
          facts.settle(() => ({ kind: 'result', result: decision })),
        )
        return control ?? dispatchCodingSwarmToolCall(call, this.handlersFor(facts))
      }),
    commit: async (call, out) => {
      const content = await this.shellExec.shape(out)
      const msg = { role: 'tool', tool_call_id: call.id, content } as const
      await this.session.append(msg, { toolName: call.function.name })
      role.noteRoleToolResult(this.o.role, call)
      this.o.ledger.sourceRoutes.noteServedText(shellWordsOf(call), content)
      if (!this.o.signal.aborted) this.usage.noteActive(this.now())
    },
    stopped: () => this.isFinished() || this.o.signal.aborted, // an abort mid-batch skips every later call
    counter: name => this.swarmCounter(name),
  }

  /** Every command but one plain builtin call; `relayed` builtins need the workspace's relay shims. */
  private async shell(
    facts: CallFacts,
    command: string,
    argv: string[],
    stdin: string | undefined,
    hostBuiltins: ShellHostBuiltins,
    timeout: ShellTimeoutClass,
  ): Promise<ToolOutput> {
    const { workspace } = this
    const { rt } = this.o
    if (hostBuiltins === 'relayed' && !workspace) {
      this.counter('tool.relay_without_workspace')
      return usageError(NO_RELAY_USAGE)
    }
    facts.describe(() => ({ kind: 'shell' })) // from here on a relayed builtin may name this call as its parent
    if (hostBuiltins === 'relayed') this.counter('tool.relay_compound')
    const sandbox = workspace?.sandbox ?? rt.sandbox
    // Unmounted host scratch / `/kovo-sdk` are invisible to the run sandbox: only those reads are served host-side.
    if (sandbox && (workspace || !argv.slice(1).some(p => this.scratch.servesHostSide(p)))) {
      const r = await this.shellExec.exec(sandbox, command, stdin, timeout)
      this.observer.shellAnswered(facts, r)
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
  private async kovoRun(
    argv: string[],
    stdin: string | undefined,
    origin: KovoRunOrigin,
    facts: CallFacts,
  ) {
    const refused = this.refuseAfterStop('kovo-run')
    if (refused !== null) return refused
    const command = parseKovoRunCommand(argv)
    // Zero-LLM help: no round, no request, no `kovo-run` count.
    if (typeof command === 'object' && command.kind === 'help')
      return { exitCode: KOVO_RUN_EXIT.ok, text: renderKovoRunHelp() }
    if (typeof command === 'object' && command.kind === 'premise')
      facts.describe(() => ({ kind: 'role_facts' }))
    role.countKovoRun(this.o.role, this.swarmCounter)
    if (typeof command === 'string') return this.invalidArgs(command)
    // `-e <code>` or the heredoc / stdin script: ONE script source, the same preflight + round either way.
    const scriptInput = kovoRunScriptOf(command.kind === 'premise' ? null : command.inline, stdin)
    if ('usage' in scriptInput) return this.invalidArgs(scriptInput.usage)
    const { script } = scriptInput
    // One command, routed by script shape: a `kovo.prove(...)` mark settles without any `--prove` mode switch.
    const route = kovoRunRouteOf(command, script ?? '')
    this.counter(`kovo_run.route.${route}`)
    if (command.kind === 'premise') return this.kovoRunPremise(command, script)
    if (command.kind === 'prove') return this.kovoRunProve(command, script, facts)
    const routeUsage = kovoRunRouteUsageError(command, route)
    if (routeUsage !== null) return this.invalidArgs(routeUsage)
    if (route === 'explore') return this.kovoRunExplore(script, command, origin, facts)
    // An inline `kovo.prove(...)` settles through the universal set settlement (bare `--prove`).
    const prove = { ...command, kind: 'prove', oracle: UNIVERSAL_PROVE_ORACLE } as const
    return this.kovoRunProve(prove, script, facts)
  }

  private invalidArgs(usage: string): ToolOutput {
    this.counter('tool.invalid_args')
    return usageError(usage)
  }

  /** `kovo-run --premise`: the host's zero-send RBAC premise cascade answer (no round, no lease, no request). */
  private kovoRunPremise(c: KovoRunPremiseCommand, script: string | undefined): ToolOutput {
    const query = premiseQueryOf(c, script)
    if ('usage' in query) return this.invalidArgs(query.usage)
    this.counter(query.kind === 'operation' ? 'kovo_run.premise_query' : 'kovo_run.premise_listing')
    return renderPremiseQuery(this.o.rt.kernel.queryRbacPremise(query))
  }

  private async kovoRunExplore(
    script: string | undefined,
    a: KovoRunScriptCommand,
    origin: KovoRunOrigin,
    facts: CallFacts,
  ) {
    const { rt, ledger, workerId } = this.o
    if (script === undefined)
      return this.invalidArgs(
        "kovo-run: provide an explore script (kovo-run <<'EOF' ... EOF, or stdin)",
      )
    const id = `r${++this.exploreSeq}`
    try {
      this.scratch.stageExploreScript(id, script, n => this.counter(n), origin, this.o.sessionId)
    } catch (err) {
      this.counter('kovo_run.explore_script_stage_error')
      return kovoRunHostError('kovo-run: host error: ', err)
    }
    this.observer.probeStarted(facts, id)
    ledger.replays.begin(workerId, id, script)
    this.progress.noteExplore()
    let out: ExploreScriptOutcome
    try {
      const archive = this.scratch.exploreArchive(id)
      out = await rt.kernel.runExploreScript({
        script,
        archive,
        ...(a.args ? { args: a.args } : {}),
        ...kovoRunTimeoutInput(a, this.deadlineMs, this.now, n => this.counter(n)),
      })
    } catch (err) {
      this.breach.note(err)
      this.counter('kovo_run.error')
      return kovoRunHostError('kovo-run: host error: ', err)
    } finally {
      ledger.replays.settle(workerId, id, () => readExploreStateSnapshot(this.scratch.root))
    }
    this.observer.probeEnded(facts, id, out)
    // Run-wide differentials (`/kovo-shared/route-ledger.jsonl`) ride the round's host notes (`kovo-run-diff.ts`).
    tallyExploreExchanges(ledger, this.o.target, out.exchanges, n => this.counter(n))
    // The round already ran: a failed share is a host note on its outcome, never a retryable host error.
    const projections = new RoundProjections('explore', this.swarmCounter)
    projections.run('archive_share', undefined, () =>
      this.scratch.shareExploreArchive(out.exchanges),
    )
    const text = renderExploreOutput(id, projections.annotate(out), this.scratch.shared, a.json)
    return { exitCode: out.exitCode, text }
  }

  private async kovoRunProve(
    args: KovoRunProveCommand,
    proofScript: string | undefined,
    facts: CallFacts,
  ): Promise<ToolOutput> {
    const { oracle } = args
    const replays = this.o.ledger.replays.viewOf(this.o.workerId)
    const source = proveScriptSourceOf(args, proofScript, replays)
    if ('usage' in source) {
      this.counter(source.counter)
      return usageError(source.usage)
    }
    const { script, state } = source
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
    if (!args.dryRun) this.progress.noteProve(this.turns)
    let outcome: ProofScriptOutcome
    const seq = ++this.proveSeq
    const requests = this.observer.collectProofRequests()
    try {
      outcome = await rt.kernel.runProofScript({
        oracle,
        script,
        stateSnapshot,
        roundId: `${this.o.workerId}:p${seq}`,
        ...(args.hypothesis ? { hypothesis: args.hypothesis } : {}),
        ...(args.op ? { opId: args.op } : {}),
        ...(args.path ? { targetPath: args.path } : {}),
        ...(args.mode ? { mode: args.mode } : {}),
        ...(args.args ? { args: args.args } : {}),
        ...kovoRunTimeoutInput(args, this.deadlineMs, this.now, n => this.counter(n)),
        ...(args.dryRun ? { dryRun: true } : {}),
        ...(args.parentReceiptIds.length > 0 ? { parentReceiptIds: args.parentReceiptIds } : {}),
      })
    } catch (err) {
      this.breach.note(err)
      this.counter('prove.error')
      return kovoRunHostError('kovo-run --prove: kernel error: ', err)
    } finally {
      requests.stop()
    }
    const target = args.op ?? outcome.pathTemplate ?? args.path
    const rounds = [`p${seq}`, ...(args.from === null ? [] : [args.from])] as const
    const { board, workerId } = this.o
    const settledAs = proveDispositionOf({ oracle }, outcome)
    const prior = board.leads.seals.priorTo(`${workerId}:p${seq}`, settledAs, outcome)
    if (prior !== null) this.counter('kovo_run.prior_round_fact')
    const observe = () => board.leads.observeProof(workerId, rounds, outcome)
    const { leads: sealed } = watchLeads(board, observe)
    const req = {
      oracle,
      dryRun: args.dryRun,
      script,
      output: args.json ? ('json' as const) : ('text' as const),
      savedSeq: seq,
      ...(args.mode ? { mode: args.mode } : {}),
      ...(target ? { target } : {}),
    }
    const r = renderProveRun(req, withPriorRoundFacts(outcome, prior), this.session.recipeCards)
    if (r.recipe !== undefined) this.counter('kovo_run.recipe_card')
    let boarded: readonly BoardedClaim[] = []
    if (outcome.confirmed && !r.confirmed) {
      // A confirmation without a host receipt can be neither audited nor cited: fail closed (count, never score).
      this.counter('prove.confirmed_without_receipt')
    } else if (r.confirmed && outcome.receiptId) {
      // A universal proof (bare `--prove`) boards every claim its set settlement confirmed, each under its own receipt.
      const board = (claim: ProofScriptOutcome, receiptId: string) => {
        const settled = settledOracleOf(oracle, claim)
        const subject = confirmedSubjectOf(claim)
        const origin = attestedOriginOf(claim)
        const settles = settledOracleRefsOf(settled, args.mode ?? null, claim)
        return this.boardConfirmation(
          { oracle: settled, subject, origin, receiptId },
          settles,
          script,
        )
      }
      boarded = [outcome, ...(outcome.additionalConfirmations ?? [])].flatMap(claim =>
        claim.receiptId === undefined ? [] : [board(claim, claim.receiptId)],
      )
    }
    if (r.confirmed && outcome.escalation)
      rt.telemetry.recordCounter('coding_prove.confirm_escalation_rendered')
    const run = { script, output: r.text, exitCode: r.exitCode, outcome, confirmed: r.confirmed }
    const at = { mode: args.mode, opKey: target ?? null, dryRun: args.dryRun }
    const stage = { ...run, ...at }
    try {
      this.scratch.stageProveRun(seq, stage, n => this.counter(n))
    } catch (err) {
      // The verdict stands (never a retryable host error); `--json` stays one parseable document (counted only).
      this.counter('kovo_run.prove_run_stage_error')
      if (!args.json) {
        const notice = `[host notice] exchanges/p${seq}.json not written (this verdict is final): ${errorSummary(err)}`
        return { exitCode: r.exitCode, text: `${r.text}\n${notice}` }
      }
    } finally {
      this.observer.proofEnded(facts, seq, { stage, requests: requests.read(), sealed, boarded })
    }
    return { exitCode: r.exitCode, text: r.text }
  }

  /** `end_task`: accepted on its first call. The Root ends its scan with `finish_scan`. */
  private endTask(summary: string): ToolOutput {
    if (this.o.role.kind === 'root')
      return usageError("end_task: a sub-worker's tool; the Root ends the scan with finish_scan")
    this.taskEnded = true
    this.turnShape.endTask(summary)
    this.counter('end_task')
    return { exitCode: 0, text: 'end_task accepted: your report is with the Root' }
  }

  /** An accepted `finish_scan` / `end_task` ends the session once its batch is committed. */
  private isFinished(): boolean {
    return this.taskEnded || role.isScanFinished(this.o.role)
  }

  private refuseOutsideDuty(call: DutyCall): ToolOutput | null {
    const refusal = role.roleRefusal(this.o.role, call)
    if (refusal === null) return null
    this.counter('tool.refused_outside_duty')
    return usageError(refusal)
  }

  /** Board one kernel receipt: deduplicated by receipt id AND `confirmationDedupKey` (one evidence set never scores twice). */
  private boardConfirmation(
    c: MinimalConfirmation,
    settles: readonly OracleRef[],
    script: string,
  ): BoardedClaim {
    const { board, ledger, workerId } = this.o
    const input = agenticConfirmationOf(board, workerId, { ...c, settles }, script)
    const { value, leads } = watchLeads(board, () =>
      recordBoardConfirmation(board, ledger, input, this.swarmCounter),
    )
    const scored = value.kind === 'boarded'
    if (scored) this.confirmed.push(c)
    this.counter(scored ? 'confirmed' : 'confirmed.duplicate')
    return { oracle: c.oracle, receiptId: c.receiptId, scored, leads }
  }

  private refuseAfterStop(builtin: string): ToolOutput | null {
    if (this.o.signal.aborted) this.counter('tool.refused_after_abort') // relayed: until unbind
    return this.o.signal.aborted ? usageError(`${builtin}: refused: the run was aborted`) : null
  }
  private kovoBoard(argv: string[], stdin: string | undefined, facts: CallFacts): ToolOutput {
    this.counter('tool.kovo_board')
    try {
      const run = () => this.leads.runBoardCommand(argv, stdin)
      const { value, leads } = watchLeads(this.o.board, run)
      facts.describe(() => ({ kind: 'leads_board', leads }))
      return value
    } catch (err) {
      this.breach.note(err)
      throw err
    }
  }
}

export async function runMinimalCodingWorker(
  opts: MinimalWorkerOptions,
): Promise<MinimalWorkerResult> {
  const worker = new MinimalCodingWorker(opts) // its host builtins serve in-container shims while it runs
  const { executionPlane: plane } = opts
  const unbindRelay =
    plane.kind === 'workspace'
      ? plane.workspace.bindBuiltinRelayDispatcher(worker.relayedHandlers)
      : undefined
  return worker.run().finally(() => {
    unbindRelay?.()
    // Every exit (finished, stopped, thrown) emits the session's usage once, before the engine's host summary.
    worker.usage.emit(opts.workerId, (name, delta) =>
      opts.rt.telemetry.recordCounter(`coding_swarm.${name}`, delta),
    )
  })
}
