/**
 * One session of the production coding swarm: the run's Universal Root Agent (Turn 0, control tools, non-terminal
 * narration) or a Root-spawned area-leased sub-worker (`root-session.ts` binds the role). The host serves `kovo-run`
 * through the broker and confirmation kernel and `kovo-board` through the run's one `SwarmBoard`. Every session opens
 * with the run-constant `buildWorkerSystemPrompt()` prefix, the run-shared plane facts (`/kovo-shared`) and its brief.
 * Other commands run in the session's own workspace container (scratch at `/kovo-scratch`), else the run sandbox, with a
 * read-only fallback for repo and host scratch files (`ls`, `cat`, `sed -n 'A,Bp'`). Messages are append-only for KV
 * caching; large tool results spill before append; context overflow starts a fresh session from a checkpoint
 * (`worker-checkpoint.ts`: the conversation, its opening turn and the proactive + reactive overflow checkpoint).
 */
import { isUniversalProveOracle } from '../../verify/coding-prove/kovo-run-grammar.ts'
import { mkdir } from 'node:fs/promises'
import { join } from 'node:path'
import type {
  ExploreScriptExchange,
  ExploreScriptOutcome,
  KovoScanRuntime,
  ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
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
import { renderSwarmBoardEvent, type SwarmBoard } from './swarm-board.ts'
import * as role from './root-session.ts'
import { PREFIX_CACHE_HIT_TURNS_COUNTER } from './types.ts'
import { buildWorkerSystemPrompt, modelRoleOf, sessionKindOf } from './swarm-prompt-doctrine.ts'
import { emptySendTally, tallyLedgerSend } from './swarm-floor.ts'
import type { SwarmFloorLedger, SwarmFloorPersona } from './swarm-floor.ts'
import {
  kovoRunHelpOf,
  parseKovoRunArgv,
  proveGuardAnchorOf,
  proveScriptSourceOf,
  renderProveRun,
} from './kovo-run-render.ts'
import type { KovoRunArgs } from './kovo-run-render.ts'
import { kovoRunScriptOf } from './kovo-run-inline.ts'
import { renderExploreOutput } from './kovo-run-explore-output.ts'
import {
  autoSettleProveArgs,
  promotedRoundOutput,
  AutoSettlePromotions,
  unpromotedMatchesOf,
} from './kovo-run-auto-settle.ts'
import { premiseQueryOf, renderPremiseQuery } from './kovo-run-premise.ts'
import {
  dispatchCodingSwarmToolCall,
  renderSandboxResult,
  runToolCallBatch,
  NO_RELAY_USAGE,
  usageError,
  type CodingSwarmToolHandlers,
  type ShellHostBuiltins,
  type ShellTimeoutClass,
  shellTimeoutMsOf,
  type CodingSwarmToolOutput,
  type ToolCallBatch,
} from './tool-surface.ts'
import {
  errorSummary,
  kovoRunHostError,
  WorkerScratch,
  type SwarmWorkspace,
} from './run-artifacts.ts'
import { readExploreStateSnapshot } from '../../verify/coding-prove/prove-explore-state.ts'
import { spillOversizedOutput } from './spill-output.ts'
import { postUnprovedSignalLeads, WorkerActivity } from './worker-activity.ts'
import { HostFactDelta, renderHostFacts, type WorkerProgressKey } from './host-facts.ts'
import { FRESH_ROOT_FOOTER, type RootFooterDeltaState } from './root-finish-telemetry.ts'
import { renderCheckpointResumeFacts } from './worker-checkpoint-state.ts'
import { SourceLeadEmitter } from './source-leads.ts'
import { isContextLengthRejection } from './swarm-llm-types.ts'
import type { SwarmLlmPort, SwarmLlmResponse } from './swarm-llm-types.ts'
import { WorkerSession } from './worker-checkpoint.ts'
import { workerSandboxStartupFailureOf } from '../../runtime/sandbox/worker-sandbox-startup-error.ts'
import { emptyShellHealthTally, type ShellHealthTally, WorkerShellHealth } from './shell-health.ts'
import { WorkerUsageTally } from './worker-usage-telemetry.ts'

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
export interface MinimalSwarmRuntime extends KovoScanRuntime {
  readonly runId?: string
  readonly llm?: SwarmLlmPort | null
  readonly personas?: readonly SwarmPersonaSummary[]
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
}

export function createSwarmRunLedger(): SwarmRunLedger {
  const shell = emptyShellHealthTally()
  return { ...emptySendTally(), turns: 0, ok2xxOps: new Set(), confirmedByOracle: {}, shell }
}

/** One kernel-settled confirmation a worker scored (receipt-bearing; `subject` = the proved op / path, else oracle). */
export interface MinimalConfirmation {
  readonly oracle: string
  readonly subject: string
  readonly receiptId: string
}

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
  readonly signal: AbortSignal
  /** Shared turn admission: `false` once the run's USD / turn budget refuses another LLM turn. */
  readonly admitTurn: () => boolean
  /** Resolved model-profile context window in tokens (`resolveProfileContextWindow`); drives the overflow guard. */
  readonly contextWindow: number
  /** Registered window-scaled in-context bound for one tool result (`resolveToolOutputMaxBytes`). */
  readonly toolOutputMaxBytes: number
  /** Root (control tools, non-terminal narration) or a Root-spawned child (`audit` | `verify`) with its brief. */
  readonly role: role.SwarmSessionRole
  /** Live raw activity tally a pool reads while the worker runs (the pool's observed kernel records exchanges + proves). */
  readonly activity?: WorkerActivity
  /** Run USD budget + absolute deadline (epoch ms): when either is bound, each turn appends a host progress line. */
  readonly budgetUsd?: number
  readonly deadlineMs?: number
  readonly nowMs?: () => number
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
}

type ToolOutput = CodingSwarmToolOutput

/** One area-leased worker; its conversation (append-only, checkpoint resets) is its `WorkerSession`. */
class MinimalCodingWorker {
  private readonly confirmed: MinimalConfirmation[] = []
  private readonly outputsDir: string
  private readonly scratch: WorkerScratch
  private readonly systemPrompt: string
  private readonly now: () => number
  private readonly session: WorkerSession
  private turns = 0
  private toolCalls = 0
  private spills = 0
  private outputSeq = 0
  private finished = false // the Root's accepted `finish_scan` (ends its session after the batch commits)
  /** Last explore round number (`r<N>`); the round's script is persisted as `exchanges/r<N>.js`. */
  private exploreSeq = 0
  /** Last staged `--prove` execution number (`p<N>`): each is staged as `exchanges/p<N>.{js,out,json}`. */
  private proveSeq = 0
  /** Once-per-`(oracle, mode, op)` promotions of explore rounds' `kovo.diff` auto-settle readings. */
  private readonly autoSettle = new AutoSettlePromotions()
  /** Host progress meter; `null` when the engine bound no budget / deadline into this worker. */
  private readonly progress: TurnProgress | null
  /** Session-scoped delta of the `[host progress]` activity facts (re-based by each checkpoint's resume facts). */
  private readonly progressDelta = new HostFactDelta<WorkerProgressKey>()
  private seenResets = 0 // the checkpoint reset whose resume facts were appended
  private rootFooter: RootFooterDeltaState = FRESH_ROOT_FOOTER // the Root's per-session footer baseline
  private readonly activity: WorkerActivity
  private readonly leads: SourceLeadEmitter // own board leads + final reply -> the durable run board at emission
  private readonly shellHealth: WorkerShellHealth // feeds the run ledger's shell tally; owns the retry streak
  /** Per-worker billed usage + true last-active time, emitted once at the session's end (`worker-usage-telemetry.ts`). */
  readonly usage = new WorkerUsageTally()
  private readonly o: MinimalWorkerOptions
  readonly toolHandlers: CodingSwarmToolHandlers = {
    kovoRun: async (argv, stdin) =>
      this.scratch.stageKovoRun(await this.kovoRun(argv, stdin), n => this.counter(n)),
    kovoBoard: (argv, stdin) => this.refuseAfterStop('kovo-board') ?? this.kovoBoard(argv, stdin),
    shell: async (...call) => this.refuseAfterStop('bash') ?? this.shell(...call),
    counter: name => this.counter(name),
  }

  constructor(o: MinimalWorkerOptions) {
    this.o = o
    this.outputsDir = join(o.scratchDir, 'outputs')
    this.scratch = new WorkerScratch(o.scratchDir, o.workspace)
    this.systemPrompt = buildWorkerSystemPrompt(o.rt, o.target, sessionKindOf(o.role))
    this.now = o.nowMs ?? Date.now
    this.activity = o.activity ?? new WorkerActivity()
    this.leads = new SourceLeadEmitter(o)
    this.shellHealth = new WorkerShellHealth(o.ledger.shell, o.workerId)
    this.session = new WorkerSession({
      o,
      scratch: this.scratch,
      systemPrompt: this.systemPrompt,
      outputsDir: this.outputsDir,
      now: this.now,
      counter: (name, delta) => this.counter(name, delta),
      swarmCounter: this.swarmCounter,
      stats: () => ({ turns: this.turns, toolCalls: this.toolCalls, spills: this.spills }),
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
      const delta = role.unseenBoardEvents(this.o, session.seenSeq, this.swarmCounter)
      if (delta.events.length > 0) {
        const title = `Board update (#${session.seenSeq + 1}..#${delta.cursor}):`
        await session.append({
          role: 'user',
          content: [title, ...delta.events.map(renderSwarmBoardEvent)].join('\n'),
        })
      }
      session.seenSeq = delta.cursor
      await session.checkpointIfOverflowing()
      if (session.checkpointResets !== this.seenResets) await this.appendResumeFacts()
      if (!this.o.admitTurn()) {
        stopReason = 'budget'
        break
      }
      role.beginRoleTurn(this.o.role)
      // Append-only host progress line (never a rewrite of prior history; the KV-cached prefix stays intact),
      // rendered once the engine threaded the run's budget / deadline in; a fresh session opens with its brief.
      if (this.progress && session.sessionTurns > 0) {
        const roleFacts = role.roleProgressFacts(this.o.role, this.swarmCounter, this.rootFooter)
        this.rootFooter = roleFacts.footer
        const facts = roleFacts.text
        const changed = this.progressDelta.changed(this.activity.progressFactList())
        const tail = changed.length > 0 ? ` · ${renderHostFacts(changed, 'progress_tail')}` : ''
        const content = `${this.progress.line(this.turns)}${tail}${facts}`
        await session.append({ role: 'user', content }, { metadata: { hostProgress: true } })
      }
      let res: SwarmLlmResponse
      try {
        // No output-token cap; transient provider failures are retried only by the hosted port's bounded retry.
        res = await this.o.llm.complete({
          messages: session.snapshot(),
          tools: role.sessionTools(this.o.role),
          toolChoice: 'auto',
          modelRole: modelRoleOf(sessionKindOf(this.o.role)), // pure of the readonly role: immutable per worker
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
        // Served after the stop: no turn, no transcript record, no activity (its tool calls would never run).
        this.counter('turn.served_after_stop')
        stopReason = 'aborted'
        break
      }
      this.usage.noteActive(this.now())
      this.turns += 1
      session.noteResponse(res) // re-bases the proactive overflow estimate on the provider-reported usage
      this.o.ledger.turns += 1
      this.counter('turn')
      // Provider KV-cache hits (prefix reuse of the append-only history) are recorded per turn and run-wide.
      const { cachedInputTokens } = res.usage
      this.counter('llm.cached_input_tokens', cachedInputTokens)
      if (cachedInputTokens > 0) this.o.rt.telemetry.recordCounter(PREFIX_CACHE_HIT_TURNS_COUNTER)
      this.activity.noteTurn(res)
      await session.append(
        {
          role: 'assistant',
          content: res.text,
          ...(res.toolCalls.length > 0 ? { tool_calls: res.toolCalls } : {}),
          ...(res.reasoning ? { reasoning: res.reasoning } : {}), // verbatim, replayed every later turn (Law 1)
        },
        {
          metadata: {
            model: res.model,
            cachedInputTokens,
            ...(res.thinking?.trim() ? { thinking: res.thinking } : {}),
          },
        },
      )
      if (signal.aborted) {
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
        const textOnly = this.activity.textOnlyTurn()
        if (textOnly.kind === 'retry') {
          this.counter('llm.empty_response_retry')
          const metadata = { emptyResponseNotice: true }
          await session.append({ role: 'user', content: textOnly.notice }, { metadata })
          continue
        }
        // A Root reply never ends the scan; a child's ends its session unless its open leads earn one fact notice.
        const notice =
          textOnly.kind === 'reply'
            ? role.narrationNotice(
                this.o.role,
                this.activity,
                this.swarmCounter,
                this.runwayRemains(),
              )
            : null
        if (notice !== null) {
          await session.append({ role: 'user', content: notice }, { metadata: { narration: true } })
          continue
        }
        if (textOnly.kind === 'reply') this.leads.finalReply(res.text) // persisted before the session ends
        stopReason = textOnly.kind === 'exhausted' ? 'empty_response' : 'finished'
        break
      }
      await runToolCallBatch(res.toolCalls, this.toolBatch)
      if (this.finished) break // the Root's accepted finish_scan (stopReason stays `finished`)
    }
    const sink = { ...this.o, workerId: 'host' } // host-authored: never the settling worker's own lead
    const posted = postUnprovedSignalLeads(sink, workerId, this.activity)
    if (posted > 0) this.swarmCounter('worker.unproved_signal_leads_posted', posted)
    const { turns, toolCalls, spills, confirmed, o } = this
    const counts = { turns, toolCalls, spills, checkpointResets: session.checkpointResets }
    return { workerId, area: o.area, ...counts, confirmed, stopReason }
  }

  /** A fresh `wN.rK` session's resume facts (latest `r<N>` + full activity facts) re-base the progress delta. */
  private async appendResumeFacts(): Promise<void> {
    this.seenResets = this.session.checkpointResets
    const latestRound = this.exploreSeq > 0 ? `r${this.exploreSeq}` : null
    const facts = this.activity.progressFactList()
    this.progressDelta.reset()
    this.progressDelta.changed(facts)
    this.rootFooter = FRESH_ROOT_FOOTER
    const progressFacts = renderHostFacts(facts, 'progress_tail')
    const content = renderCheckpointResumeFacts({
      reset: this.seenResets,
      latestRound,
      progressFacts,
    })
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
      const content = await this.shapeOutput(out)
      const msg = { role: 'tool', tool_call_id: call.id, content } as const
      await this.session.append(msg, { toolName: call.function.name })
      if (!this.o.signal.aborted) this.usage.noteActive(this.now())
    },
    stopped: () => this.finished || this.o.signal.aborted, // an abort mid-batch skips every later call
    counter: name => this.swarmCounter(name),
  }

  /** Spill-before-append: large outputs go to disk first; the inline result is a head+tail preview + path. */
  private async shapeOutput(out: ToolOutput): Promise<string> {
    this.outputSeq += 1
    const header = `exit=${out.exitCode}`
    const buf = Buffer.from(out.text, 'utf8')
    const inlineMax = this.o.toolOutputMaxBytes
    if (buf.byteLength <= inlineMax) return `${header}\n${out.text}`
    // `call-<seq>`: disjoint from the container's own `turn-<seq>` spills in the same shared `outputs/` dir.
    const spill = await spillOversizedOutput({
      buf,
      inlineMax,
      path: join(this.outputsDir, `call-${this.outputSeq}.txt`),
      shareDirs: [this.outputsDir],
      scratch: this.scratch,
    })
    if (spill.kind === 'written') this.spills += 1
    this.counter(spill.kind === 'written' ? 'spill' : 'spill_failed')
    return `${header} (${spill.lead})\n${spill.preview}`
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
      if (stdin !== undefined && stdin.length > 0) {
        // An empty `stdin: ""` is no stdin (identical to omitted): only real stdin needs a builtin.
        return usageError('bash: stdin is only accepted by kovo-* builtins; use a heredoc')
      }
      this.counter('tool.sandbox_exec')
      const begun = this.shellHealth.begin()
      let r: Awaited<ReturnType<typeof sandbox.execBash>>
      try {
        const timeoutMs = shellTimeoutMsOf(timeout, this.o.deadlineMs, this.now())
        const env = { KOVO_SCRATCH: this.scratch.shownRoot }
        r = await sandbox.execBash({ command, env, timeoutMs })
      } catch (err) {
        return this.sandboxError(err, begun)
      }
      this.shellHealth.succeeded() // the shell answered: any command exit status (`rg` no-match = 1) is healthy
      // A shell command is a source read (`source_reads`), never live-probe progress: only `kovo-run` explores
      // advance `explores_since_prove`, so a source-read loop never reads as probing in [host progress].
      this.activity.noteCommand()
      return { exitCode: r.exitCode, text: renderSandboxResult(r) }
    }
    this.counter('tool.read_only')
    const served = await this.scratch.readOnly(argv, rt.repo)
    if (served !== null) this.activity.noteCommand()
    return (
      served ?? {
        exitCode: 127,
        text: `bash: '${argv[0]}' unavailable without a workspace sandbox (read-only: ls, cat, sed -n 'A,Bp')`,
      }
    )
  }

  /**
   * One transient sandbox failure is a structured tool error (counted), never a dead worker lane. A sandbox that
   * cannot start at all (`WorkerSandboxStartupError`) fails every later command identically: it ends the lane, and
   * the run settles `sandbox_unavailable` instead of burning its budget on a dead shell. So does a shell that died
   * mid-run (`shell-health.ts`: consecutive failed retries with zero recovery -> `sandbox_dead_shell_mid_run`). A
   * failure of the run's own stop is no infra fault (never tallied).
   */
  private sandboxError(err: unknown, begun: number): ToolOutput {
    const dead = this.o.signal.aborted ? null : this.shellHealth.failed(begun, err)
    if (workerSandboxStartupFailureOf(err) !== null) {
      this.counter('tool.sandbox_unavailable')
      throw err
    }
    if (dead !== null) {
      this.counter('tool.sandbox_dead_shell')
      throw dead
    }
    this.counter('tool.sandbox_error')
    return { exitCode: 1, text: `bash: sandbox error: ${errorSummary(err)}` }
  }

  /** `kovo-run`: help (any role), `--premise` (zero-send query), explore (one zero-custody round) or `--prove`. */
  private async kovoRun(argv: string[], stdin: string | undefined): Promise<ToolOutput> {
    const help = this.refuseAfterStop('kovo-run') ?? kovoRunHelpOf(argv) // zero-LLM help: no round/egress
    if (help !== null) return help
    role.countKovoRun(this.o.role, this.swarmCounter, argv)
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
    if (args.premise !== undefined)
      return this.kovoRunPremise({ ...args, premise: args.premise }, script)
    if (args.prove === undefined) return this.kovoRunExplore(script, args)
    let source: ReturnType<typeof proveScriptSourceOf>
    try {
      source = proveScriptSourceOf(args, script, this.scratch.exploreScripts)
    } catch (err) {
      this.counter('kovo_run.from_read_error')
      return kovoRunHostError('kovo-run: host error: ', err)
    }
    if ('usage' in source) {
      this.counter(source.counter)
      return usageError(source.usage)
    }
    return this.kovoRunProve(args.prove, source.script, args)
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

  private async kovoRunExplore(script: string | undefined, a: KovoRunArgs): Promise<ToolOutput> {
    const { rt } = this.o
    if (script === undefined) {
      this.counter('tool.invalid_args')
      return usageError("kovo-run: provide an explore script (kovo-run <<'EOF' ... EOF, or stdin)")
    }
    const id = `r${++this.exploreSeq}`
    try {
      this.scratch.stageExploreScript(id, script, n => this.counter(n))
    } catch (err) {
      this.counter('kovo_run.explore_script_stage_error')
      return kovoRunHostError('kovo-run: host error: ', err)
    }
    this.progress?.noteExplore()
    let out: ExploreScriptOutcome
    try {
      const archive = this.scratch.exploreArchive(id)
      out = await rt.kernel.runExploreScript({
        script,
        archive,
        ...(a.args ? { args: a.args } : {}),
        autoMatrix: { kind: 'gated', admit: () => !this.o.signal.aborted },
      })
    } catch (err) {
      this.counter('kovo_run.error')
      return kovoRunHostError('kovo-run: host error: ', err)
    }
    // The seam's auto-matrix receipts of the round board exactly like a `--prove` confirmation (replay: `--from id`).
    for (const c of exploreAutoMatrixConfirmationsOf(out, n => this.swarmCounter(`explore.${n}`)))
      this.boardConfirmation(
        { oracle: c.oracle, subject: c.pathTemplate, receiptId: c.receiptId },
        script,
      )
    this.boardAutoRefusedThenDone(out, script)
    // Run-wide differentials (`/kovo-shared/route-ledger.jsonl`) ride the round's host notes (`kovo-run-diff.ts`).
    this.recordRunExchanges(out.exchanges)
    this.activity.noteRoundSignals(id, out.exchanges)
    // `kovo.diff` auto-settle: a `promote` replays this round through `--prove` (once per oracle, mode, op).
    const plan = this.autoSettle.plan(out.autoSettle, this.o.signal.aborted)
    this.counter(`kovo_run.auto_settle.${plan.kind}`)
    this.activity.noteCrossPrincipalMatches(id, unpromotedMatchesOf(plan))
    const text = renderExploreOutput(id, out, this.scratch.shared, a.json, plan)
    try {
      this.scratch.shareExploreArchive(out.exchanges)
    } catch (err) {
      this.counter('kovo_run.archive_share_error')
      return kovoRunHostError(`${text}\nkovo-run: host error: `, err)
    }
    if (plan.kind !== 'promote') return { exitCode: out.exitCode, text }
    const args = autoSettleProveArgs(id, plan.settle, a)
    const proved = await this.kovoRunProve(plan.settle.oracle, script, args)
    return promotedRoundOutput(text, proved)
  }

  /** Tap host-recorded exchanges into the run ledger with the deterministic floor's op key (`GET /path`). */
  private recordRunExchanges(exchanges: readonly ExploreScriptExchange[]): void {
    const { ledger, target } = this.o
    const targetOrigin = new URL(target).origin
    for (const ex of exchanges) {
      const ok = tallyLedgerSend(ledger, ex.persona, ex.status)
      let url: URL
      try {
        url = new URL(ex.path, target)
      } catch {
        this.counter('kovo_run.unparsable_exchange_path')
        continue
      }
      const where = url.origin === targetOrigin ? '' : url.origin
      const method = ex.method.toUpperCase()
      if (ok) ledger.ok2xxOps.add(`${method} ${where}${url.pathname}`)
    }
  }

  private async kovoRunProve(
    oracle: string,
    script: string,
    args: KovoRunArgs,
  ): Promise<ToolOutput> {
    const { rt } = this.o
    const anchored = proveGuardAnchorOf(args)
    if (typeof anchored === 'string') {
      this.counter('tool.invalid_args')
      return usageError(anchored)
    }
    // The worker's explore `kovo.state`, frozen once for both rounds (unreadable state fails closed, never reset).
    let stateSnapshot: Readonly<Record<string, unknown>>
    try {
      stateSnapshot = readExploreStateSnapshot(this.scratch.root)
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
        ...(args.dryRun ? { dryRun: true } : {}),
        ...(args.parentReceiptIds.length > 0 ? { parentReceiptIds: args.parentReceiptIds } : {}),
        ...anchored,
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
      const settled = isUniversalProveOracle(oracle) ? outcome.oracle : oracle
      this.boardConfirmation(
        { oracle: settled, subject: target ?? settled, receiptId: outcome.receiptId },
        script,
      )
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
      this.counter('kovo_run.prove_run_stage_error')
      return kovoRunHostError(`${r.text}\nkovo-run: host error: `, err)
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
  private runwayRemains(): boolean {
    const { deadlineMs, signal } = this.o
    return !signal.aborted && (deadlineMs === undefined || this.now() < deadlineMs)
  }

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
