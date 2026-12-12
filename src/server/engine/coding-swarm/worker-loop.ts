/**
 * One session of the production coding swarm: the run's Universal Root Agent (Turn 0, control tools, non-terminal
 * narration) or a Root-spawned area-leased sub-worker (`root-session.ts` binds the role). The host serves `kovo-run`
 * through the broker and confirmation kernel and `kovo-board` through the run's one `SwarmBoard`. Every session opens
 * with the run-constant `buildWorkerSystemPrompt()` prefix, the run-shared plane facts (`/kovo-shared`) and its brief.
 * Other commands run in the session's own workspace container (scratch at `/kovo-scratch`), else the run sandbox, with a
 * read-only fallback for repo and host scratch files (`ls`, `cat`, `sed -n 'A,Bp'`). Messages are append-only for KV
 * caching; large tool results spill before append; context overflow starts a fresh session from a checkpoint.
 */
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import type {
  ExploreScriptExchange,
  ExploreScriptOutcome,
  KovoScanRuntime,
  ProofScriptOutcome,
  RuntimeTranscriptTurn,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  resolveSwarmSessionBriefMaxBytes,
  SWARM_SESSION_BUDGET_BOUNDS,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import {
  createTurnProgress,
  isRunRefusal,
  type TurnProgress,
} from '../../core/budgets/turn-gate.ts'
import {
  appendProbeCoverage,
  observedSurfaceLines,
  publishObservedSurface,
  renderSharedPlaneFacts,
  type ProbeCoverageRecord,
} from './shared-plane-surface.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { renderSwarmBoardEvent, type SwarmBoard } from './swarm-board.ts'
import * as role from './root-session.ts'
import { PREFIX_CACHE_HIT_TURNS_COUNTER } from './types.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
  sessionKindOf,
} from './swarm-prompt-doctrine.ts'
import { emptySendTally, renderNewestWithinBytes, tallyLedgerSend } from './swarm-floor.ts'
import type { SwarmFloorLedger, SwarmFloorPersona } from './swarm-floor.ts'
import {
  kovoRunHelpOf,
  KovoRunRecipeCards,
  parseKovoRunArgv,
  proveGuardAnchorOf,
  proveScriptSourceOf,
  renderExploreDifferentialFacts,
  renderProveRun,
  statusBucketOf,
} from './kovo-run-render.ts'
import type { KovoRunArgs } from './kovo-run-render.ts'
import { renderExploreOutput } from './kovo-run-explore-output.ts'
import { toolCallTranscriptMetadata } from './transcript-tool-calls.ts'
import {
  dispatchCodingSwarmToolCall,
  renderSandboxResult,
  runToolCallBatch,
  usageError,
  type CodingSwarmToolHandlers,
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
import { WorkerActivity } from './worker-activity.ts'
import { SourceLeadEmitter } from './source-leads.ts'
import { isContextLengthRejection } from './swarm-llm-types.ts'
import type { SwarmLlmMessage, SwarmLlmPort, SwarmLlmResponse } from './swarm-llm-types.ts'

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
}

export function createSwarmRunLedger(): SwarmRunLedger {
  return { ...emptySendTally(), turns: 0, ok2xxOps: new Set(), confirmedByOracle: {} }
}

/** One kernel-settled confirmation a worker scored (receipt-bearing; `subject` = the proved op / path, else oracle). */
export interface MinimalConfirmation {
  readonly oracle: string
  readonly subject: string
  readonly receiptId: string
}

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

// ---- Physical guards (bytes / ms) ----

/** Rough bytes-per-token for estimating tokens appended since the last provider-reported usage. */
const BYTES_PER_TOKEN_ESTIMATE = 4
/** Upper bound on one `renderNewestWithinBytes` omission marker line, excluding its hint. */
const OMISSION_MARKER_RESERVE_BYTES = 64

/** Bounded checkpoint header (counters + paths) + last reasoning; the full checkpoint stays on disk at `path`. */
type CheckpointBrief = {
  readonly header: string
  readonly reasoning: string
  readonly path: string
}

// ---- The worker ----

type ToolOutput = CodingSwarmToolOutput
type TranscriptExtra = { readonly toolName?: string; readonly metadata?: Record<string, unknown> }

/** One area-leased worker session. `messages` is append-only; an overflow reset swaps in a NEW array. */
class MinimalCodingWorker {
  private readonly confirmed: MinimalConfirmation[] = []
  private readonly outputsDir: string
  private readonly scratch: WorkerScratch
  private readonly systemPrompt: string
  private readonly now: () => number
  private messages: SwarmLlmMessage[] = []
  private turns = 0
  private toolCalls = 0
  private spills = 0
  private outputSeq = 0
  private checkpointResets = 0
  private transcriptIndex = 0
  private seenSeq = 0
  private pendingBytes = 0
  private lastUsageTokens = 0
  private lastAssistantText = ''
  private finished = false // the Root's accepted `finish_scan` (ends its session after the batch commits)
  /** Turns served in the current (post-reset) conversation. */
  private sessionTurns = 0
  /** `kovo-run` explore scripts by id (`r<N>`), oldest first; total bytes bounded by the session brief budget. */
  private readonly exploreScripts = new Map<string, string>()
  private exploreScriptBytes = 0
  private exploreSeq = 0
  /** First-miss recipe cards already shown this session (one per registry oracle mode). */
  private readonly recipeCards = new KovoRunRecipeCards()
  /** Host progress meter; `null` when the engine bound no budget / deadline into this worker. */
  private readonly progress: TurnProgress | null
  private readonly activity: WorkerActivity
  private readonly leads: SourceLeadEmitter // own board leads + final reply -> the durable run board at emission

  private readonly o: MinimalWorkerOptions
  readonly toolHandlers: CodingSwarmToolHandlers = {
    kovoRun: async (argv, stdin) =>
      this.scratch.stageKovoRun(await this.kovoRun(argv, stdin), n => this.counter(n)),
    kovoBoard: (argv, stdin) => this.kovoBoard(argv, stdin),
    shell: (command, argv, stdin) => this.shell(command, argv, stdin),
    pipeBuiltin: (output, filterArgv) => this.pipeBuiltin(output, filterArgv),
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
    const { board, workerId, signal } = this.o
    await mkdir(this.outputsDir, { recursive: true })
    await this.startSession()
    let stopReason: MinimalWorkerStopReason = 'finished'
    for (;;) {
      if (signal.aborted) {
        stopReason = 'aborted'
        break
      }
      const delta = role.unseenBoardEvents(this.o, this.seenSeq, this.swarmCounter)
      if (delta.events.length > 0) {
        const title = `Board update (#${this.seenSeq + 1}..#${delta.cursor}):`
        await this.append({
          role: 'user',
          content: [title, ...delta.events.map(renderSwarmBoardEvent)].join('\n'),
        })
      }
      this.seenSeq = delta.cursor
      await this.checkpointIfOverflowing()
      if (!this.o.admitTurn()) {
        stopReason = 'budget'
        break
      }
      // Append-only host progress line (never a rewrite of prior history; the KV-cached prefix stays intact),
      // rendered once the engine threaded the run's budget / deadline in; a fresh session opens with its brief.
      if (this.progress && this.sessionTurns > 0) {
        const facts = role.roleProgressFacts(this.o.role, this.swarmCounter)
        const content = `${this.progress.line(this.turns)} · ${this.activity.progressFacts()}${facts}`
        await this.append({ role: 'user', content }, { metadata: { hostProgress: true } })
      }
      let res: SwarmLlmResponse
      try {
        // No output-token cap; transient provider failures are retried only by the hosted port's bounded retry.
        const messages = [...this.messages]
        res = await this.o.llm.complete({
          messages,
          tools: role.sessionTools(this.o.role),
          toolChoice: 'auto',
          conversation: { id: this.conversationId(), turn: this.sessionTurns },
        })
      } catch (err) {
        if (signal.aborted) stopReason = 'aborted'
        else if (isRunRefusal(err)) stopReason = 'budget'
        else if (isContextLengthRejection(err) && this.sessionTurns > 0) {
          // Reactive twin of the proactive guard (Coordinator parity): the provider rejected the physical window
          // (e.g. parallel tool outputs landed between estimates) -> the same checkpoint + fresh session, never a
          // rewrite of the rejected history. A fresh session (0 turns) that still overflows has nothing to shed.
          this.counter('checkpoint_reset.reactive_context_overflow')
          await this.checkpointAndReset()
          continue
        } else throw err
        break
      }
      this.turns += 1
      this.sessionTurns += 1
      this.o.ledger.turns += 1
      this.counter('turn')
      this.lastUsageTokens = res.usage.inputTokens + res.usage.outputTokens
      // Provider KV-cache hits (prefix reuse of the append-only history) are recorded per turn and run-wide.
      const { cachedInputTokens } = res.usage
      this.counter('llm.cached_input_tokens', cachedInputTokens)
      if (cachedInputTokens > 0) this.o.rt.telemetry.recordCounter(PREFIX_CACHE_HIT_TURNS_COUNTER)
      this.pendingBytes = 0
      this.lastAssistantText = res.text
      this.activity.noteTurn(res)
      await this.append(
        {
          role: 'assistant',
          content: res.text,
          ...(res.toolCalls.length > 0 ? { tool_calls: res.toolCalls } : {}),
        },
        {
          metadata: {
            model: res.model,
            cachedInputTokens,
            ...(res.thinking?.trim() ? { thinking: res.thinking } : {}),
          },
        },
      )
      if (res.toolCalls.length === 0) {
        // An empty glitch (0 tool calls, 0 text) is re-asked with one appended host notice, never a clean finish.
        const textOnly = this.activity.textOnlyTurn()
        if (textOnly.kind === 'retry') {
          this.counter('llm.empty_response_retry')
          const metadata = { emptyResponseNotice: true }
          await this.append({ role: 'user', content: textOnly.notice }, { metadata })
          continue
        }
        // A Root reply never ends the scan (one fact line, keep looping); a child's text-only reply ends its session.
        const notice = textOnly.kind === 'reply' ? role.narrationNotice(this.o.role) : null
        if (notice !== null) {
          await this.append({ role: 'user', content: notice }, { metadata: { narration: true } })
          continue
        }
        if (textOnly.kind === 'reply') this.leads.finalReply(res.text) // persisted before the session ends
        stopReason = textOnly.kind === 'exhausted' ? 'empty_response' : 'finished'
        break
      }
      await runToolCallBatch(res.toolCalls, this.toolBatch)
      if (this.finished) break // the Root's accepted finish_scan (stopReason stays `finished`)
    }
    // Run-scoped explore scripts die with the session (deterministic disposal).
    this.exploreScripts.clear()
    this.exploreScriptBytes = 0
    const { turns, toolCalls, spills, checkpointResets, confirmed, o } = this
    const counts = { turns, toolCalls, spills, checkpointResets }
    return { workerId, area: o.area, ...counts, confirmed, stopReason }
  }

  private counter(name: string, delta = 1): void {
    this.o.rt.telemetry.recordCounter(`coding_swarm_minimal.${name}`, delta)
  }
  private readonly swarmCounter: role.SwarmCounter = (name, delta = 1) =>
    this.o.rt.telemetry.recordCounter(`coding_swarm.${name}`, delta)

  private async record(
    turnRole: RuntimeTranscriptTurn['role'],
    content: string,
    extra?: TranscriptExtra,
  ): Promise<void> {
    const sink = this.o.rt.transcript
    if (!sink) return
    await sink.recordTurn({
      sessionId: this.o.sessionId,
      turnIndex: this.transcriptIndex++,
      role: turnRole,
      content,
      timestampMs: this.now(),
      ...(extra?.toolName ? { toolName: extra.toolName } : {}),
      metadata: { workerId: this.o.workerId, area: this.o.area, ...(extra?.metadata ?? {}) },
    })
  }

  private async append(msg: SwarmLlmMessage, extra?: TranscriptExtra): Promise<void> {
    this.messages.push(Object.freeze({ ...msg }))
    const content = msg.content ?? ''
    this.pendingBytes += Buffer.byteLength(content, 'utf8')
    if (msg.tool_calls)
      this.pendingBytes += Buffer.byteLength(JSON.stringify(msg.tool_calls), 'utf8')
    await this.record(msg.role, content, {
      ...extra,
      metadata: { ...extra?.metadata, ...toolCallTranscriptMetadata(msg) },
    })
  }

  /**
   * Fresh-session opening turn: the run-shared plane facts (the observed surface is published there first), then the
   * live loop's role-scoped board view (`unseenBoardEvents`: no foreign DMs / Root-only notes for a child; a checkpoint
   * resume adds its OWN events + last reasoning) newest-first within their share of the registered brief budget, then
   * the role's full, untruncated brief. Every drop is counted and stays readable in a scratch file (`board.md` /
   * `checkpoint.md`) via `sed -n`.
   */
  private async openingUser(cp?: CheckpointBrief): Promise<string> {
    const { board, workerId, area, scratchDir, rt } = this.o
    const { cursor, events } = role.unseenBoardEvents(this.o, 0, this.swarmCounter)
    this.seenSeq = cursor
    const siblings = events.map(renderSwarmBoardEvent)
    const own = (cp ? board.readDeltaSince(0).events : []).filter(e => e.workerId === workerId)
    const mine = own.map(renderSwarmBoardEvent)
    const plane = this.scratch.shared
    const observed = observedSurfaceLines(rt)
    let surface = 'Observed surface: none recorded yet.'
    if (observed.length > 0) {
      const at = publishObservedSurface(plane, observed)
      this.counter('surface.observed_lines_published', observed.length)
      surface = `Observed surface: ${observed.length} raw JSON line(s) at ${at} (jq -c . / rg it).`
    }
    const head = [
      `Your area lease: ${area}`,
      `Worker id: ${workerId}`,
      cp?.header ?? '',
      renderSharedPlaneFacts(plane),
      surface,
    ]
    const tail = SESSION_OPENING_TAIL[sessionKindOf(this.o.role)]
    const fixed = Buffer.byteLength([...head, tail].filter(Boolean).join('\n\n'), 'utf8') + 3 * 2
    const spare = Math.max(0, resolveSwarmSessionBriefMaxBytes(this.o.contextWindow) - fixed)
    const parts: string[] = []
    const boardPath = join(scratchDir, 'board.md')
    const title = `Board (#1..#${cursor}, sibling events):`
    parts.push(await this.brief(title, siblings, spare * (cp ? 0.5 : 1), boardPath, 'board'))
    if (cp) {
      parts.push(await this.brief('My board events:', mine, spare / 4, cp.path, 'own_posts'))
      const reasoning = (cp.reasoning || '(none)').split('\n')
      parts.push(await this.brief('Last reasoning:', reasoning, spare / 4, cp.path, 'reasoning'))
    }
    return [...head, ...parts, tail, this.o.role.brief].filter(Boolean).join('\n\n')
  }

  /**
   * One opening-turn section within `share` bytes (title + omission marker included). Drops are counted as
   * `brief.<key>_omitted`; the full board is persisted to `path` (checkpoint sections already live there).
   */
  private async brief(t: string, lines: string[], share: number, path: string, key: string) {
    if (lines.length === 0) return `${t} none`
    const hint = `full text: sed -n 'A,Bp' ${this.scratch.shown(path)}`
    const reserve = Buffer.byteLength(`${t}\n${hint}`, 'utf8') + OMISSION_MARKER_RESERVE_BYTES
    const r = renderNewestWithinBytes(lines, Math.max(0, Math.floor(share) - reserve), hint)
    if (r.omitted > 0) {
      this.counter(`brief.${key}_omitted`, r.omitted)
      if (key === 'board') {
        await writeFile(path, lines.join('\n'))
        this.scratch.shareWithWorker(path)
      }
    }
    return `${t}\n${r.text}`
  }

  /** Run-relative provider conversation id (replay-stable); a checkpoint reset starts a NEW conversation. */
  private conversationId(): string {
    const { workerId } = this.o
    return this.checkpointResets === 0 ? workerId : `${workerId}.r${this.checkpointResets}`
  }

  private async startSession(checkpoint?: CheckpointBrief): Promise<void> {
    this.messages = []
    this.sessionTurns = 0
    this.pendingBytes = 0
    this.lastUsageTokens = 0
    await this.append({ role: 'system', content: this.systemPrompt })
    const meta = checkpoint ? { metadata: { checkpointReset: this.checkpointResets } } : undefined
    await this.append({ role: 'user', content: await this.openingUser(checkpoint) }, meta)
  }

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
      await this.append(msg, { toolName: call.function.name })
    },
    stopped: () => this.finished,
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

  /** Non-builtin command (`dispatchCodingSwarmToolCall` already routed the `kovo-*` builtins host-side). */
  private async shell(
    command: string,
    argv: string[],
    stdin: string | undefined,
  ): Promise<ToolOutput> {
    const { rt, workspace } = this.o
    const sandbox = workspace?.sandbox ?? rt.sandbox
    // Unmounted host scratch / `/kovo-sdk` are invisible to the run sandbox: only those reads are served host-side.
    if (sandbox && (workspace || !argv.slice(1).some(p => this.scratch.servesHostSide(p)))) {
      if (stdin !== undefined && stdin.length > 0) {
        // An empty `stdin: ""` is no stdin (identical to omitted): only real stdin needs a builtin.
        return usageError('bash: stdin is only accepted by kovo-* builtins; use a heredoc')
      }
      this.counter('tool.sandbox_exec')
      try {
        const r = await sandbox.execBash({ command, env: { KOVO_SCRATCH: this.scratch.shownRoot } })
        this.progress?.noteExplore() // an executed command (source read / probe) counts toward [host progress]
        this.activity.noteCommand()
        return { exitCode: r.exitCode, text: renderSandboxResult(r) }
      } catch (err) {
        return this.sandboxError(err)
      }
    }
    this.counter('tool.read_only')
    const served = await this.scratch.readOnly(argv, rt.repo)
    if (served !== null) {
      this.progress?.noteExplore()
      this.activity.noteCommand()
    }
    return (
      served ?? {
        exitCode: 127,
        text: `bash: '${argv[0]}' unavailable without a workspace sandbox (read-only: ls, cat, sed -n 'A,Bp')`,
      }
    )
  }

  /** One transient sandbox failure is a structured tool error (counted), never a dead worker lane. */
  private sandboxError(err: unknown): ToolOutput {
    this.counter('tool.sandbox_error')
    return { exitCode: 1, text: `bash: sandbox error: ${errorSummary(err)}` }
  }

  /** `kovo-run ... | <filter>`: the builtin's output (`last-run.out`) through the filter in the sandbox. */
  private async pipeBuiltin(output: string, filterArgv: readonly string[]): Promise<ToolOutput> {
    const { rt, workspace } = this.o
    const sandbox = workspace?.sandbox ?? rt.sandbox
    let r: ToolOutput | null
    try {
      r = await this.scratch.pipeBuiltin(output, filterArgv, sandbox, workspace !== undefined)
    } catch (err) {
      return this.sandboxError(err)
    }
    if (r === null) {
      this.counter('tool.read_only')
      return {
        exitCode: 127,
        text: `bash: '${filterArgv[0]}' unavailable without a workspace sandbox`,
      }
    }
    this.counter('tool.builtin_piped_to_sandbox')
    return r
  }

  /** `kovo-run`: help (any role), explore (one zero-custody round) or `--prove` (two kernel-settled rounds). */
  private async kovoRun(argv: string[], stdin: string | undefined): Promise<ToolOutput> {
    const help = kovoRunHelpOf(argv) // zero-LLM registry help, audit mode too: no parse, script, round or egress
    if (help !== null) return help
    const refused = role.kovoRunRefusal(this.o.role, this.swarmCounter, argv)
    if (refused !== null) return refused
    const args = parseKovoRunArgv(argv)
    if (typeof args === 'string') {
      this.counter('tool.invalid_args')
      return usageError(args)
    }
    const script = stdin?.trim() ? stdin : undefined
    if (args.prove === undefined) return this.kovoRunExplore(script, args)
    const source = proveScriptSourceOf(args, script, this.exploreScripts)
    if ('usage' in source) {
      this.counter(source.counter)
      return usageError(source.usage)
    }
    return this.kovoRunProve(args.prove, source.script, args)
  }

  private async kovoRunExplore(script: string | undefined, a: KovoRunArgs): Promise<ToolOutput> {
    const { rt } = this.o
    if (script === undefined) {
      this.counter('tool.invalid_args')
      return usageError("kovo-run: provide an explore script (kovo-run <<'EOF' ... EOF, or stdin)")
    }
    const id = `r${++this.exploreSeq}`
    this.rememberExploreScript(id, script)
    this.progress?.noteExplore()
    let out: ExploreScriptOutcome
    try {
      const archive = this.scratch.exploreArchive(id)
      out = await rt.kernel.runExploreScript({
        script,
        archive,
        ...(a.args ? { args: a.args } : {}),
      })
    } catch (err) {
      this.counter('kovo_run.error')
      return kovoRunHostError('kovo-run: host error: ', err)
    }
    const coverage = this.recordRunExchanges(out.exchanges)
    const diff = renderExploreDifferentialFacts(out.exchanges, rt.personas?.length ?? 0)
    if (diff !== undefined) rt.telemetry.recordCounter('coding_swarm.explore.delta_surfaced')
    const text = renderExploreOutput(id, out, diff, this.scratch.shared, a.json)
    try {
      this.scratch.shareExploreArchive(out.exchanges)
    } catch (err) {
      this.counter('kovo_run.archive_share_error')
      return kovoRunHostError(`${text}\nkovo-run: host error: `, err)
    }
    try {
      const { appended, dropped } = appendProbeCoverage(this.scratch.shared, coverage)
      if (appended > 0) rt.telemetry.recordCounter('coding_swarm.probe_coverage.appended', appended)
      if (dropped > 0)
        rt.telemetry.recordCounter('coding_swarm.probe_coverage.dropped_at_ceiling', dropped)
    } catch (err) {
      this.counter('kovo_run.probe_coverage_error')
      return kovoRunHostError(`${text}\nkovo-run: host error: `, err)
    }
    return { exitCode: out.exitCode, text }
  }

  /**
   * Keep explore script text for `--from r<N>` within the registered session brief budget: the oldest scripts are
   * evicted first (counted); `--from` an evicted id fails with an actionable usage error, never a stale replay.
   */
  private rememberExploreScript(id: string, script: string): void {
    const max = resolveSwarmSessionBriefMaxBytes(this.o.contextWindow)
    const bytes = Buffer.byteLength(script, 'utf8')
    this.exploreScripts.set(id, script)
    this.exploreScriptBytes += bytes
    for (const [old, text] of this.exploreScripts) {
      if (this.exploreScriptBytes <= max) break
      this.exploreScripts.delete(old)
      this.exploreScriptBytes -= Buffer.byteLength(text, 'utf8')
      this.counter('kovo_run.explore_script_evicted')
    }
  }

  /**
   * Tap host-recorded exchanges into the run ledger with the deterministic floor's op key (`GET /path`); returns the
   * round's `/kovo-shared/probe-coverage.jsonl` records (method, id-folded path template, persona name, status class).
   */
  private recordRunExchanges(exchanges: readonly ExploreScriptExchange[]): ProbeCoverageRecord[] {
    const { ledger, target } = this.o
    const targetOrigin = new URL(target).origin
    const coverage: ProbeCoverageRecord[] = []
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
      const pathTemplate = `${where}${normalizePathTemplate(url.pathname)}`
      coverage.push({
        method,
        pathTemplate,
        persona: ex.persona,
        statusBucket: statusBucketOf(ex.status),
      })
    }
    return coverage
  }

  private async kovoRunProve(
    oracle: string,
    script: string,
    args: KovoRunArgs,
  ): Promise<ToolOutput> {
    const { rt, board, ledger, workerId } = this.o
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
        ...anchored,
      })
    } catch (err) {
      this.counter('prove.error')
      return kovoRunHostError('kovo-run --prove: kernel error: ', err)
    }
    const target = args.op ?? outcome.pathTemplate ?? args.path
    const req = { oracle, dryRun: args.dryRun, ...(args.mode ? { mode: args.mode } : {}) }
    const r = renderProveRun({ ...req, ...(target ? { target } : {}) }, outcome, this.recipeCards)
    if (r.recipe !== undefined) this.counter('kovo_run.recipe_card')
    if (outcome.confirmed && !r.confirmed) {
      // A confirmation without a host receipt can be neither audited nor cited: fail closed (count, never score).
      this.counter('prove.confirmed_without_receipt')
    } else if (r.confirmed && outcome.receiptId) {
      const c: MinimalConfirmation = {
        oracle,
        subject: target ?? oracle,
        receiptId: outcome.receiptId,
      }
      // Deduplicated by receipt id AND oracle + subject: one evidence set never scores twice.
      if (
        board.markConfirmed({ workerId, oracle, receiptId: c.receiptId, operationKey: c.subject })
      ) {
        this.confirmed.push(c)
        ledger.confirmedByOracle[oracle] = (ledger.confirmedByOracle[oracle] ?? 0) + 1
        this.counter('confirmed')
      } else this.counter('confirmed.duplicate')
    }
    if (r.diagnostics) rt.telemetry.recordCounter('coding_prove.rejection_diagnostics_emitted')
    return { exitCode: r.exitCode, text: r.text }
  }

  private kovoBoard(argv: string[], stdin: string | undefined): ToolOutput {
    this.counter('tool.kovo_board')
    return this.leads.runBoardCommand(argv, stdin)
  }

  /** Physical overflow guard ONLY: at the registered checkpoint ratio, checkpoint and start a fresh session. */
  private async checkpointIfOverflowing(): Promise<void> {
    const { contextWindow: window } = this.o
    const estimate = this.lastUsageTokens + Math.ceil(this.pendingBytes / BYTES_PER_TOKEN_ESTIMATE)
    if (estimate < window * SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio) return
    await this.checkpointAndReset()
  }

  /** Save the scratch checkpoint and open a fresh session (`<worker>.r<N>`) briefed from it. */
  private async checkpointAndReset(): Promise<void> {
    const { board, workerId, area, scratchDir } = this.o
    this.checkpointResets += 1
    this.counter('checkpoint_reset')
    const path = join(scratchDir, 'checkpoint.md')
    const header = [
      `# Resuming from checkpoint ${this.checkpointResets} — ${workerId} @ ${area} (fresh session after context overflow)`,
      `Turns so far: ${this.turns}; tool calls: ${this.toolCalls}; full checkpoint: ${this.scratch.shown(path)}`,
      `Spilled outputs: ${this.spills} file(s) under ${this.scratch.shown(this.outputsDir)} (ls it; read ranges with sed -n)`,
    ].join('\n')
    // Own events (notes, leads, receipt-bearing confirmations) come from the board itself: no per-worker copy.
    const own = board.readDeltaSince(0).events.filter(e => e.workerId === workerId)
    const posts = `My board events:\n${own.map(renderSwarmBoardEvent).join('\n') || 'none'}`
    await writeFile(
      path,
      [header, posts, `Last reasoning:\n${this.lastAssistantText || '(none)'}`].join('\n\n'),
    )
    this.scratch.shareWithWorker(path)
    await this.startSession({ header, reasoning: this.lastAssistantText, path })
  }
}

export async function runMinimalCodingWorker(
  opts: MinimalWorkerOptions,
): Promise<MinimalWorkerResult> {
  const worker = new MinimalCodingWorker(opts) // its host builtins serve in-container shims while it runs
  const unbindRelay = opts.workspace?.bindBuiltinRelayDispatcher(worker.toolHandlers)
  return worker.run().finally(unbindRelay)
}
