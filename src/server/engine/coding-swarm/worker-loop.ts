/**
 * Production coding swarm (`coding-swarm-minimal`, C38 W3) — one area-leased coding worker: a single-tool (`bash`)
 * agent loop over the static tool surface in `tool-surface.ts`:
 *   - `kovo-run` (explore / `--prove`) and `kovo-board` are ALWAYS served host-side (prove host / confirmation kernel /
 *     board), so every request crosses the host broker and every verdict is settled by `rt.kernel` — never
 *     self-asserted;
 *   - any other command runs through `rt.sandbox.execBash` when a sandbox is bound; in-process (hermetic) runs fall
 *     back to a read-only subset (`ls`, `cat`, `sed -n 'A,Bp'`) over the repo port and this worker's scratch dir.
 *
 * KV-cache discipline: `messages[]` is strictly append-only within a session. The system prompt is identical for
 * every worker of a run (shared cache prefix); area context lives in the first user turn; board deltas and tool
 * results are appended, never spliced in. Large tool outputs are spilled to `<scratch>/outputs/turn-<N>.txt`
 * BEFORE they are appended (above the registered `resolveToolOutputMaxBytes` bound), leaving a head+tail preview and
 * the spill path inline. The only reset is the physical overflow guard: at the registered checkpoint ratio of the
 * model's real context window the worker writes `<scratch>/checkpoint.md` and starts a fresh session from it (a new
 * array — no earlier entry is ever edited). Every opening turn is bounded by `resolveSwarmSessionBriefMaxBytes`
 * (strictly below the checkpoint ratio), so a run-scoped board of any size never re-triggers the reset by replay.
 */
import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises'
import { isAbsolute, join, relative, resolve } from 'node:path'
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
import type { FamilyPriorityRanks } from '../../core/coverage/obligation-priority.ts'
import {
  buildAdvisorySurfaceMap,
  buildMinimalSwarmSystemPrompt,
  renderAdvisorySurfaceMap,
} from './advisory-surface-map.ts'
import { renderNewestWithinBytes } from './swarm-floor.ts'
import type { SwarmFloorLedger, SwarmFloorPersona } from './swarm-floor.ts'
import { parseKovoRunArgv, renderExploreRun, renderProveRun } from './kovo-run-render.ts'
import type { KovoRunArgs } from './kovo-run-render.ts'
import { toolCallTranscriptMetadata } from './transcript-tool-calls.ts'
import { renderBoardDelta, renderBoardEntry } from './board.ts'
import { renderCoverageWork, yieldToCoverage } from './coverage-yield.ts'
import type { CoverageStopReason, CoverageWorkItem, SwarmCoveragePort } from './coverage-yield.ts'
import type { MinimalConfirmation, MinimalSwarmBoard } from './board.ts'
import {
  CODING_SWARM_TOOLS,
  dispatchCodingSwarmToolCall,
  renderSandboxResult,
  usageError,
  type CodingSwarmToolHandlers,
  type CodingSwarmToolOutput,
} from './tool-surface.ts'

// ---- Structural LLM port (mirrors the hosted adapter's `RuntimeLlmPort`; no `app/` import) ----

export interface SwarmLlmToolCall {
  readonly id: string
  readonly type: 'function'
  readonly function: { readonly name: string; readonly arguments: string }
}

export interface SwarmLlmMessage {
  readonly role: 'system' | 'user' | 'assistant' | 'tool'
  readonly content: string | null
  readonly tool_call_id?: string
  readonly tool_calls?: readonly SwarmLlmToolCall[]
}

export interface SwarmLlmToolDef {
  readonly type: 'function'
  readonly function: {
    readonly name: string
    readonly description: string
    readonly parameters: Readonly<Record<string, unknown>>
  }
}

export interface SwarmLlmRequest {
  readonly messages: readonly SwarmLlmMessage[]
  readonly tools?: readonly SwarmLlmToolDef[]
  readonly toolChoice?: 'auto' | 'none' | 'required'
  /**
   * The append-only conversation this request extends (`id` changes on every checkpoint reset) and its 0-based turn:
   * the seam port keys provider sessions, KV-prefix guarding and failover stickiness on it.
   */
  readonly conversation?: { readonly id: string; readonly turn: number }
}

export interface SwarmLlmResponse {
  readonly text: string
  /** Provider reasoning / thinking of the served turn (host-private: persisted to the durable transcript only). */
  readonly thinking?: string
  readonly toolCalls: readonly SwarmLlmToolCall[]
  readonly finishReason: string | null
  readonly usage: {
    readonly inputTokens: number
    readonly cachedInputTokens: number
    readonly outputTokens: number
    readonly costUsd: number
  }
  readonly model: string
}

export interface SwarmLlmPort {
  readonly model: string
  /** Effective context window of the serving profile pool (tokens); else resolved from `model`. */
  readonly contextWindow?: number
  complete(req: SwarmLlmRequest): Promise<SwarmLlmResponse>
  calls(): number
  spendUsd(): number
}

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
}

/** Run ledger: the deterministic floor and every worker write into the same one (agentic adds to the floor). */
export interface SwarmRunLedger extends SwarmFloorLedger {
  /** Completed LLM turns across all workers (including workers that later fail). */
  turns: number
}

export function createSwarmRunLedger(): SwarmRunLedger {
  return { turns: 0, sends: 0, sends2xx: 0, ok2xxOps: new Set(), confirmedByOracle: {} }
}

export interface MinimalWorkerOptions {
  readonly rt: MinimalSwarmRuntime
  readonly llm: SwarmLlmPort
  readonly board: MinimalSwarmBoard
  readonly ledger: SwarmRunLedger
  readonly workerId: string
  readonly area: string
  readonly target: string
  /** Durable transcript session id (one per worker). */
  readonly sessionId: string
  /** This worker's private scratch dir (spills + checkpoint). */
  readonly scratchDir: string
  readonly signal: AbortSignal
  /** Shared turn admission: `false` once the run's USD / turn budget refuses another LLM turn. */
  readonly admitTurn: () => boolean
  /** Resolved model-profile context window in tokens (`resolveProfileContextWindow`); drives the overflow guard. */
  readonly contextWindow: number
  /** Registered window-scaled in-context bound for one tool result (`resolveToolOutputMaxBytes`). */
  readonly toolOutputMaxBytes: number
  /** Host earned-completion barrier (`rt.coverage`): a text-only reply yields to it instead of ending the session. */
  readonly coverage?: SwarmCoveragePort
  /** Coverage work item this worker was spawned on (rendered into its opening turn). */
  readonly assignment?: CoverageWorkItem
  /** Optional LLM route-family triage ranks feeding the Advisory Surface Map and backstop. */
  readonly familyPriorityRanks?: FamilyPriorityRanks
  /** Optional distinct starting focus family assigned to this worker slot (hint, not a lock-in). */
  readonly suggestedFocusFamily?: string
  readonly nowMs?: () => number
}

export type MinimalWorkerStopReason = 'finished' | 'budget' | 'aborted' | CoverageStopReason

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

function errorStatus(err: unknown): number | undefined {
  if (typeof err !== 'object' || err === null) return undefined
  const e = err as { status?: unknown; statusCode?: unknown; cause?: unknown }
  for (const v of [e.status, e.statusCode]) if (typeof v === 'number') return v
  return e.cause !== undefined && e.cause !== err ? errorStatus(e.cause) : undefined
}

function errorName(err: unknown): string {
  return typeof err === 'object' && err !== null && typeof (err as Error).name === 'string'
    ? (err as Error).name
    : ''
}

/**
 * The serving port refused the turn because the run itself stopped (USD / turn budget, wall-clock deadline, abort):
 * the worker stops with `budget`, never failing the run.
 */
export class SwarmTurnRefusedError extends Error {
  override readonly name = 'SwarmTurnRefusedError'
}

const isBudgetError = (err: unknown): boolean =>
  err instanceof SwarmTurnRefusedError || errorName(err) === 'LlmBudgetExceededError'

function errorSummary(err: unknown): string {
  const status = errorStatus(err)
  const msg = err instanceof Error ? err.message : String(err)
  return `${errorName(err) || 'Error'}${status !== undefined ? ` (status ${status})` : ''}: ${msg}`
}

function within(root: string, p: string): boolean {
  const rel = relative(root, p)
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
}

// ---- The worker ----

type ToolOutput = CodingSwarmToolOutput
type TranscriptExtra = { readonly toolName?: string; readonly metadata?: Record<string, unknown> }

/** One area-leased worker session. `messages` is append-only; an overflow reset swaps in a NEW array. */
class MinimalCodingWorker {
  private readonly confirmed: MinimalConfirmation[] = []
  private readonly outputsDir: string
  private readonly scratchRoot: string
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
  /** Turns served in the current (post-reset) conversation. */
  private sessionTurns = 0
  /** Current coverage work item (re-briefed on a checkpoint reset). */
  private work: CoverageWorkItem | undefined
  /** `kovo-run` explore scripts by id (`r<N>`), oldest first; total bytes bounded by the session brief budget. */
  private readonly exploreScripts = new Map<string, string>()
  private exploreScriptBytes = 0
  private exploreSeq = 0

  private readonly o: MinimalWorkerOptions
  private readonly toolHandlers: CodingSwarmToolHandlers = {
    kovoRun: (argv, stdin) => this.kovoRun(argv, stdin),
    kovoBoard: (argv, stdin) => this.kovoBoard(argv, stdin),
    shell: (command, argv, stdin) => this.shell(command, argv, stdin),
    counter: name => this.counter(name),
  }

  constructor(o: MinimalWorkerOptions) {
    this.o = o
    this.outputsDir = join(o.scratchDir, 'outputs')
    this.scratchRoot = resolve(o.scratchDir)
    this.systemPrompt = buildMinimalSwarmSystemPrompt(o.rt, o.target)
    this.now = o.nowMs ?? Date.now
    this.work = o.assignment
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
      const delta = board.snapshotDelta(this.seenSeq)
      const foreign = delta.entries.filter(e => e.workerId !== workerId)
      if (foreign.length > 0) {
        const content = renderBoardDelta({ seq: delta.seq, entries: foreign }, this.seenSeq)
        await this.append({ role: 'user', content })
      }
      this.seenSeq = delta.seq
      await this.checkpointIfOverflowing()
      if (!this.o.admitTurn()) {
        stopReason = 'budget'
        break
      }
      let res: SwarmLlmResponse
      try {
        // No output-token cap; transient provider failures are retried only by the hosted port's bounded retry.
        const messages = [...this.messages]
        res = await this.o.llm.complete({
          messages,
          tools: CODING_SWARM_TOOLS,
          toolChoice: 'auto',
          conversation: { id: this.conversationId(), turn: this.sessionTurns },
        })
      } catch (err) {
        if (signal.aborted) stopReason = 'aborted'
        else if (isBudgetError(err)) stopReason = 'budget'
        else throw err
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
      this.pendingBytes = 0
      this.lastAssistantText = res.text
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
        // Text-only reply: the host barrier (if bound) steers toward untouched families or settles the worker.
        const next = await yieldToCoverage(
          {
            ...this.o,
            wireTemplates: this.o.rt.vault.listTemplates(),
            surfaceTemplates: this.o.rt.surface.read()?.templates ?? [],
          },
          this.toolHandlers.counter,
        )
        if (next.kind === 'stop') {
          stopReason = next.reason
          break
        }
        this.work = next.work
        await this.append({ role: 'user', content: next.content }, { metadata: next.metadata })
        continue
      }
      for (const call of res.toolCalls) await this.executeToolCall(call)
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

  private async record(
    role: RuntimeTranscriptTurn['role'],
    content: string,
    extra?: TranscriptExtra,
  ): Promise<void> {
    const sink = this.o.rt.transcript
    if (!sink) return
    await sink.recordTurn({
      sessionId: this.o.sessionId,
      turnIndex: this.transcriptIndex++,
      role,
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
   * Fresh-session opening turn, bounded by the registered brief budget: sibling board entries (and, on a checkpoint
   * resume, this worker's own posts + last reasoning) render newest-first within their share of the budget. Every
   * drop is counted and stays readable in a scratch file (`board.md` / `checkpoint.md`) via `sed -n`.
   */
  private async openingUser(cp?: CheckpointBrief): Promise<string> {
    const { board, workerId, area, scratchDir, rt, coverage } = this.o
    const snapshot = board.snapshotDelta(0)
    this.seenSeq = snapshot.seq
    const entries = (own: boolean) =>
      snapshot.entries.filter(e => (e.workerId === workerId) === own).map(renderBoardEntry)
    const work = this.work ? renderCoverageWork(this.work) : ''
    const head = [`Your area lease: ${area}`, `Worker id: ${workerId}`, work, cp?.header ?? '']
    const tail =
      'Orient with the starting focus and Advisory Surface Map, inspect auth/tenancy logic and cross-file flows freely, post brief claims/discoveries with kovo-board, prove defects with kovo-run --prove, and reply without a tool call only when high-value leads are exhausted.'
    const advisory = buildAdvisorySurfaceMap({
      frontier: coverage?.frontier() ?? null,
      wireTemplates: rt.vault.listTemplates(),
      surfaceTemplates: rt.surface.read()?.templates ?? [],
      ...(this.o.familyPriorityRanks ? { familyPriorityRanks: this.o.familyPriorityRanks } : {}),
      board,
      workerId,
      ...(this.o.suggestedFocusFamily !== undefined
        ? { suggestedFocusFamily: this.o.suggestedFocusFamily }
        : {}),
    })
    const hasMap = advisory.families.length > 0
    const fixed =
      Buffer.byteLength([...head, tail].filter(Boolean).join('\n\n'), 'utf8') + (hasMap ? 4 : 3) * 2
    let spare = Math.max(0, resolveSwarmSessionBriefMaxBytes(this.o.contextWindow) - fixed)
    const parts: string[] = []
    if (hasMap) {
      const mapPath = join(scratchDir, 'surface-map.md')
      const rendered = renderAdvisorySurfaceMap(advisory, {
        maxBytes: Math.floor(spare * (cp ? 0.4 : 0.5)),
        fullMapPath: mapPath,
      })
      if (rendered.omitted > 0) {
        this.counter('brief.surface_map_omitted', rendered.omitted)
        await writeFile(mapPath, rendered.fullText)
      }
      if (rendered.text.length > 0) {
        parts.push(rendered.text)
        spare = Math.max(0, spare - Buffer.byteLength(rendered.text, 'utf8') - 2)
      }
    }
    const boardPath = join(scratchDir, 'board.md')
    const title = `Board (seq 1..${snapshot.seq}, sibling entries):`
    parts.push(await this.brief(title, entries(false), spare * (cp ? 0.5 : 1), boardPath, 'board'))
    if (cp) {
      parts.push(
        await this.brief('My board posts:', entries(true), spare / 4, cp.path, 'own_posts'),
      )
      const reasoning = (cp.reasoning || '(none)').split('\n')
      parts.push(await this.brief('Last reasoning:', reasoning, spare / 4, cp.path, 'reasoning'))
    }
    return [...head, ...parts, tail].filter(Boolean).join('\n\n')
  }

  /**
   * One opening-turn section within `share` bytes (title + omission marker included). Drops are counted as
   * `brief.<key>_omitted`; the full board is persisted to `path` (checkpoint sections already live there).
   */
  private async brief(t: string, lines: string[], share: number, path: string, key: string) {
    if (lines.length === 0) return `${t} none`
    const hint = `full text: sed -n 'A,Bp' ${path}`
    const reserve = Buffer.byteLength(`${t}\n${hint}`, 'utf8') + OMISSION_MARKER_RESERVE_BYTES
    const r = renderNewestWithinBytes(lines, Math.max(0, Math.floor(share) - reserve), hint)
    if (r.omitted > 0) {
      this.counter(`brief.${key}_omitted`, r.omitted)
      if (key === 'board') await writeFile(path, lines.join('\n'))
    }
    return `${t}\n${r.text}`
  }

  /**
   * Run-relative provider conversation id (the serving port adds the run scope, so the id stays replay-stable): a
   * checkpoint reset starts a NEW conversation (fresh frozen head).
   */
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

  private async executeToolCall(call: SwarmLlmToolCall): Promise<void> {
    this.toolCalls += 1
    const out = await dispatchCodingSwarmToolCall(call, this.toolHandlers)
    const content = await this.shapeOutput(out)
    await this.append(
      { role: 'tool', tool_call_id: call.id, content },
      { toolName: call.function.name },
    )
  }

  /** Spill-before-append: large outputs go to disk first; the inline result is a head+tail preview + path. */
  private async shapeOutput(out: ToolOutput): Promise<string> {
    this.outputSeq += 1
    const header = `exit=${out.exitCode}`
    const buf = Buffer.from(out.text, 'utf8')
    const inlineMax = this.o.toolOutputMaxBytes
    if (buf.byteLength <= inlineMax) return `${header}\n${out.text}`
    const path = join(this.outputsDir, `turn-${this.outputSeq}.txt`)
    await writeFile(path, buf)
    this.spills += 1
    this.counter('spill')
    // Head + tail preview together stay within the registered in-context bound.
    const headBytes = Math.floor(inlineMax / 2)
    const tailBytes = inlineMax - headBytes
    const head = buf.subarray(0, headBytes).toString('utf8')
    const tail = buf.subarray(buf.byteLength - tailBytes).toString('utf8')
    const omitted = buf.byteLength - headBytes - tailBytes
    return [
      `${header} (output ${buf.byteLength} bytes spilled to ${path})`,
      head,
      `… [${omitted} bytes omitted — full output: ${path}; read ranges with sed -n] …`,
      tail,
    ].join('\n')
  }

  /** Non-builtin command (`dispatchCodingSwarmToolCall` already routed the `kovo-*` builtins host-side). */
  private async shell(
    command: string,
    argv: string[],
    stdin: string | undefined,
  ): Promise<ToolOutput> {
    const { rt } = this.o
    const [head, ...rest] = argv
    // Spill/checkpoint files live on the host: always serve them host-side.
    if (rt.sandbox && !rest.some(p => this.isScratchPath(p))) {
      if (stdin !== undefined) {
        return usageError('bash: stdin is only accepted by kovo-* builtins; use a heredoc')
      }
      this.counter('tool.sandbox_exec')
      // No `cwd`: `rt.repo.rootDir` is a HOST path; the sandbox mounts the same checkout at its own repo root
      // (`/repos`) and starts there, so repo-relative paths resolve identically host-side and in the sandbox.
      const r = await rt.sandbox.execBash({ command, env: { KOVO_SCRATCH: this.scratchRoot } })
      return { exitCode: r.exitCode, text: renderSandboxResult(r) }
    }
    this.counter('tool.read_only')
    return (
      (await this.readOnly(argv)) ?? {
        exitCode: 127,
        text: `bash: '${head}' unavailable without a workspace sandbox (read-only: ls, cat, sed -n 'A,Bp')`,
      }
    )
  }

  /** `kovo-run`: explore (one zero-custody round) or `--prove` (two kernel-settled rounds). */
  private async kovoRun(argv: string[], stdin: string | undefined): Promise<ToolOutput> {
    const args = parseKovoRunArgv(argv)
    if (typeof args === 'string') {
      this.counter('tool.invalid_args')
      return usageError(args)
    }
    const script = stdin?.trim() ? stdin : undefined
    if (args.prove === undefined) return this.kovoRunExplore(script)
    let source = script
    if (args.from !== undefined) {
      if (script !== undefined) {
        this.counter('tool.invalid_args')
        return usageError('kovo-run: pass either --from r<N> or a script, not both')
      }
      source = this.exploreScripts.get(args.from)
      if (source === undefined) {
        this.counter('kovo_run.from_missing')
        const known = [...this.exploreScripts.keys()].join(' ') || 'none'
        return usageError(
          `kovo-run: unknown or evicted explore script '${args.from}' (available: ${known}); resubmit the script`,
        )
      }
    }
    if (source === undefined) {
      this.counter('tool.invalid_args')
      return usageError(
        "kovo-run --prove: provide the proof script (<<'EOF' or stdin) or --from r<N>",
      )
    }
    return this.kovoRunProve(args.prove, source, args)
  }

  private async kovoRunExplore(script: string | undefined): Promise<ToolOutput> {
    const { rt } = this.o
    if (!rt.kernel.runExploreScript) {
      return usageError('kovo-run: script exploration is unavailable on this host')
    }
    if (script === undefined) {
      this.counter('tool.invalid_args')
      return usageError("kovo-run: provide an explore script (kovo-run <<'EOF' ... EOF, or stdin)")
    }
    const id = `r${++this.exploreSeq}`
    this.rememberExploreScript(id, script)
    let out: ExploreScriptOutcome
    try {
      out = await rt.kernel.runExploreScript({ script })
    } catch (err) {
      this.counter('kovo_run.error')
      return { exitCode: 1, text: `kovo-run: host error: ${errorSummary(err)}` }
    }
    this.recordRunExchanges(out.exchanges)
    return { exitCode: out.exitCode, text: renderExploreRun(id, out) }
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

  /** Tap host-recorded exchanges into the run ledger with the deterministic floor's op key (`GET /path`). */
  private recordRunExchanges(exchanges: readonly ExploreScriptExchange[]): void {
    const { ledger, target } = this.o
    const targetOrigin = new URL(target).origin
    for (const ex of exchanges) {
      ledger.sends += 1
      if (ex.status < 200 || ex.status >= 300) continue
      ledger.sends2xx += 1
      let url: URL
      try {
        url = new URL(ex.path, target)
      } catch {
        this.counter('kovo_run.unparsable_exchange_path')
        continue
      }
      const where = url.origin === targetOrigin ? '' : url.origin
      ledger.ok2xxOps.add(`${ex.method.toUpperCase()} ${where}${url.pathname}`)
      this.o.board.touchFamily(this.o.workerId, url.pathname)
    }
  }

  private async kovoRunProve(
    oracle: string,
    script: string,
    args: KovoRunArgs,
  ): Promise<ToolOutput> {
    const { rt, board, ledger, workerId, area } = this.o
    if (!rt.kernel.runProofScript) {
      return usageError('kovo-run --prove: script proofs are unavailable on this host')
    }
    let outcome: ProofScriptOutcome
    try {
      outcome = await rt.kernel.runProofScript({
        oracle,
        script,
        ...(args.hypothesis ? { hypothesis: args.hypothesis } : {}),
        ...(args.op ? { opId: args.op } : {}),
        ...(args.path ? { targetPath: args.path } : {}),
        ...(args.mode ? { mode: args.mode } : {}),
      })
    } catch (err) {
      this.counter('prove.error')
      return { exitCode: 1, text: `kovo-run --prove: kernel error: ${errorSummary(err)}` }
    }
    const target = args.op ?? outcome.pathTemplate ?? args.path
    if (target) board.touchFamily(workerId, target)
    const r = renderProveRun(
      { oracle, ...(args.mode ? { mode: args.mode } : {}), ...(target ? { target } : {}) },
      outcome,
    )
    if (outcome.confirmed && !r.confirmed) {
      // A confirmation without a host receipt can be neither audited nor cited: fail closed (count, never score).
      this.counter('prove.confirmed_without_receipt')
    } else if (r.confirmed && outcome.receiptId) {
      const c: MinimalConfirmation = {
        oracle,
        subject: target ?? oracle,
        receiptId: outcome.receiptId,
      }
      if (board.markConfirmed(workerId, area, c)) {
        this.confirmed.push(c)
        ledger.confirmedByOracle[oracle] = (ledger.confirmedByOracle[oracle] ?? 0) + 1
        this.counter('confirmed')
      } else this.counter('confirmed.duplicate')
    }
    if (r.diagnostics) rt.telemetry.recordCounter('coding_prove.rejection_diagnostics_emitted')
    return { exitCode: r.confirmed ? 0 : 1, text: r.text }
  }

  private kovoBoard(argv: string[], stdin: string | undefined): ToolOutput {
    const { board, workerId, area } = this.o
    const [kind, ...rest] = argv
    this.counter('tool.kovo_board')
    if (kind === 'fact') {
      const text = rest.join(' ') || stdin || ''
      if (!text.trim()) return { exitCode: 2, text: 'kovo-board fact: empty text' }
      const e = board.postFact(workerId, area, text)
      return { exitCode: 0, text: `posted fact #${e.seq}` }
    }
    if (kind === 'lead' && rest.length >= 1) {
      const [targetArea, ...words] = rest
      const text = words.join(' ') || stdin || ''
      if (!text.trim()) return { exitCode: 2, text: 'kovo-board lead: empty text' }
      const e = board.postLead(workerId, area, targetArea!, text)
      return { exitCode: 0, text: `posted lead #${e.seq} for area ${e.targetArea}` }
    }
    return usageError('usage: kovo-board fact <text...> | kovo-board lead <targetArea> <text...>')
  }

  private isScratchPath(p: string): boolean {
    return isAbsolute(p) && within(this.scratchRoot, resolve(p))
  }

  private async readFileLines(p: string, start: number, end: number): Promise<string> {
    if (this.isScratchPath(p)) {
      const lines = (await readFile(resolve(p), 'utf8')).split('\n')
      return lines.slice(start - 1, end).join('\n')
    }
    const repo = this.o.rt.repo
    if (!repo) throw new Error('no source checkout on this run')
    return repo.readSlice(p, start, end)
  }

  /** Read-only fallback (no sandbox) + host-side scratch reads; `null` = unsupported command. */
  private async readOnly(argv: string[]): Promise<ToolOutput | null> {
    const [cmd, ...args] = argv
    try {
      if (cmd === 'cat' && args.length === 1) {
        return { exitCode: 0, text: await this.readFileLines(args[0]!, 1, Number.MAX_SAFE_INTEGER) }
      }
      if (cmd === 'sed' && args.length === 3 && args[0] === '-n') {
        const m = /^(\d+),(\d+)p$/.exec(args[1]!)
        if (!m) return { exitCode: 2, text: "sed: only -n 'A,Bp' <file> is supported" }
        return { exitCode: 0, text: await this.readFileLines(args[2]!, Number(m[1]), Number(m[2])) }
      }
      if (cmd === 'ls' && args.length <= 1) {
        const dir = args[0]
        if (dir !== undefined && this.isScratchPath(dir)) {
          return { exitCode: 0, text: (await readdir(resolve(dir))).sort().join('\n') }
        }
        const repo = this.o.rt.repo
        if (!repo?.listFiles) return { exitCode: 1, text: 'ls: no source listing on this run' }
        const files = await repo.listFiles(dir === undefined || dir === '.' ? undefined : dir)
        return { exitCode: 0, text: files.join('\n') }
      }
    } catch (err) {
      return { exitCode: 1, text: `${cmd}: ${errorSummary(err)}` }
    }
    return null
  }

  /** Physical overflow guard ONLY: at the registered checkpoint ratio, checkpoint and start a fresh session. */
  private async checkpointIfOverflowing(): Promise<void> {
    const { contextWindow: window, board, workerId, area, scratchDir } = this.o
    const estimate = this.lastUsageTokens + Math.ceil(this.pendingBytes / BYTES_PER_TOKEN_ESTIMATE)
    if (estimate < window * SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio) return
    this.checkpointResets += 1
    this.counter('checkpoint_reset')
    const path = join(scratchDir, 'checkpoint.md')
    const header = [
      `# Resuming from checkpoint ${this.checkpointResets} — ${workerId} @ ${area} (fresh session after context overflow)`,
      `Turns so far: ${this.turns}; tool calls: ${this.toolCalls}; full checkpoint: ${path}`,
      `Spilled outputs: ${this.spills} file(s) under ${this.outputsDir} (ls it; read ranges with sed -n)`,
    ].join('\n')
    // Own posts (facts, leads, receipt-bearing confirmations) come from the board itself: no per-worker copy.
    const own = board.snapshotDelta(0).entries.filter(e => e.workerId === workerId)
    const posts = `My board posts:\n${own.map(renderBoardEntry).join('\n') || 'none'}`
    await writeFile(
      path,
      [header, posts, `Last reasoning:\n${this.lastAssistantText || '(none)'}`].join('\n\n'),
    )
    await this.startSession({ header, reasoning: this.lastAssistantText, path })
  }
}

export async function runMinimalCodingWorker(
  opts: MinimalWorkerOptions,
): Promise<MinimalWorkerResult> {
  return new MinimalCodingWorker(opts).run()
}
