/**
 * Experiment `coding-swarm-minimal` — one area-leased coding worker: a single-tool (`bash`) agent loop.
 *
 * Tool surface (one tool, `bash { command, stdin? }`):
 *   - `kovo-http`, `kovo-prove`, `kovo-board` are ALWAYS served host-side (broker / confirmation kernel / board),
 *     so every request crosses the host broker and every verdict is settled by `rt.kernel` — never self-asserted;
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
  KovoScanRuntime,
  RuntimeHttpResponse,
  RuntimeSandboxExecResult,
  RuntimeTranscriptTurn,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  resolveSwarmSessionBriefMaxBytes,
  SWARM_SESSION_BUDGET_BOUNDS,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import {
  CODING_SWARM_PROOF_API_PREAMBLE,
  EXCHANGE_ID_HEADER,
  renderNewestWithinBytes,
  scriptOracleRedirect,
} from '../swarm-shared.ts'
import type { SwarmFloorLedger, SwarmFloorPersona } from '../swarm-shared.ts'
import { toolCallTranscriptMetadata } from '../transcript-tool-calls.ts'
import { renderBoardDelta, renderBoardEntry } from './board.ts'
import type { MinimalConfirmation, MinimalSwarmBoard } from './board.ts'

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
}

export interface SwarmLlmResponse {
  readonly text: string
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
  readonly nowMs?: () => number
}

export type MinimalWorkerStopReason = 'finished' | 'budget' | 'aborted'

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

const MINIMAL_SWARM_TOOLS: readonly SwarmLlmToolDef[] = Object.freeze([
  {
    type: 'function',
    function: {
      name: 'bash',
      description: [
        'Run one command. Host builtins (always available):',
        '  kovo-http [--as <persona>] <METHOD> <url-or-path> [-H "Name: value"]... [-d <body>]  (body may also come from stdin)',
        '  kovo-prove <oracle> [--op <opId>] [--path <targetPath>] [--hypothesis <text>] [--mode <mode>] < stdin=proof script',
        '    (PRIMARY: verification script on stdin, settled by the kernel in two isolated rounds)',
        '  kovo-prove <oracle> --hypothesis <text> --ref <exchangeId> [--ref <exchangeId>]...   (single-hop exchange evidence)',
        '  kovo-board fact <text...> | kovo-board lead <targetArea> <text...>',
        'Other commands run in the workspace sandbox when one is bound; otherwise only read-only',
        '`ls [dir]`, `cat <file>`, `sed -n "A,Bp" <file>` are available. Large outputs are spilled to a file;',
        'read the spill path with `sed -n`.',
      ].join('\n'),
      parameters: {
        type: 'object',
        properties: {
          command: { type: 'string', description: 'The command line.' },
          stdin: {
            type: 'string',
            description: 'Optional stdin (proof script, request body, or board text).',
          },
        },
        required: ['command'],
        additionalProperties: false,
      },
    },
  },
])

/** `kovo-prove` script-proof syntax for one script-settled oracle (the redirect hint's tool form). */
const scriptKovoProve = (oracle: string): string =>
  `kovo-prove ${oracle} --mode <mode> --path <targetPath> with the script on stdin`

/** Run-constant system prompt: byte-identical for every worker of a run so all workers share one cache prefix. */
function minimalSwarmSystemPrompt(rt: MinimalSwarmRuntime, target: string): string {
  const personas = rt.personas ?? []
  const personaLine =
    personas.length > 0
      ? personas.map(p => `${p.id}${p.authenticated ? '' : ' (unauthenticated)'}`).join(', ')
      : 'anonymous'
  const oracles = rt.kernel.listOracles?.() ?? []
  return [
    'You are one worker in a concurrent defensive QA swarm verifying multi-tenant HTTP contracts of an authorized target.',
    'You own one area lease; sibling workers own other areas and share a facts & leads board with you.',
    `Target: ${target}`,
    `In-scope origins: ${(rt.allowedOrigins ?? [new URL(target).origin]).join(', ')}`,
    `Configured personas (never invent credentials): ${personaLine}`,
    oracles.length > 0 ? `Confirmation-kernel oracles: ${oracles.join(', ')}` : '',
    rt.repo ? 'A read-only source checkout is available.' : 'Black-box run: no source checkout.',
    'Workflow: read code / probe the live target with control vs. variant requests across personas, post terse',
    'facts and cross-area leads with kovo-board, and submit every candidate to kovo-prove. Only the kernel verdict',
    'counts; never claim a finding yourself. Reply without a tool call when your area is exhausted.',
    // Script proofs are the primary path: the API contract is static per host capability (KV-prefix stable).
    rt.kernel.runProofScript
      ? `Submit proof scripts as: kovo-prove <oracle> --mode <mode> (script on stdin).\n${CODING_SWARM_PROOF_API_PREAMBLE}`
      : '',
  ]
    .filter(Boolean)
    .join('\n')
}

/** POSIX-ish argv split (single / double quotes, backslash escapes); `null` on unbalanced quotes. */
export function splitCommandLine(line: string): string[] | null {
  const out: string[] = []
  let cur = ''
  let has = false
  let quote: '"' | "'" | null = null
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!
    if (quote === "'") {
      if (ch === "'") quote = null
      else cur += ch
    } else if (quote === '"') {
      if (ch === '"') quote = null
      else if (ch === '\\' && i + 1 < line.length && '"\\$`'.includes(line[i + 1]!))
        cur += line[++i]
      else cur += ch
    } else if (ch === "'" || ch === '"') {
      quote = ch
      has = true
    } else if (ch === '\\' && i + 1 < line.length) {
      cur += line[++i]
      has = true
    } else if (/\s/.test(ch)) {
      if (has) out.push(cur)
      cur = ''
      has = false
    } else {
      cur += ch
      has = true
    }
  }
  if (quote !== null) return null
  if (has) out.push(cur)
  return out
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

const isBudgetError = (err: unknown): boolean => errorName(err) === 'LlmBudgetExceededError'

function errorSummary(err: unknown): string {
  const status = errorStatus(err)
  const msg = err instanceof Error ? err.message : String(err)
  return `${errorName(err) || 'Error'}${status !== undefined ? ` (status ${status})` : ''}: ${msg}`
}

/**
 * Render a sandbox exec result without dropping any port field: when the sandbox spilled the combined output
 * (`truncated`, empty streams), the head / tail slices, total size and the in-sandbox `outputPath` are surfaced.
 */
export function renderSandboxResult(r: RuntimeSandboxExecResult): string {
  const spill = r.truncated
    ? [
        r.head ?? '',
        `… [sandbox output spilled: ${r.totalBytes ?? 'unknown'} bytes total; full output: ${r.outputPath ?? '(no path)'}` +
          `${r.spillTruncated ? '; the spill itself hit the sandbox disk ceiling' : ''}; read ranges with sed -n] …`,
        r.tail ?? '',
      ]
    : []
  const parts = [
    r.stdout,
    r.stderr ? `[stderr]\n${r.stderr}` : '',
    ...spill,
    r.timedOut ? '[timed out]' : '',
    r.signal ? `[terminated by ${r.signal}]` : '',
  ]
  return parts.filter(Boolean).join('\n')
}

function within(root: string, p: string): boolean {
  const rel = relative(root, p)
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
}

// ---- The worker ----

type ToolOutput = { readonly text: string; readonly exitCode: number }
/** Structured usage / invalid-args tool error (exit 2): the call never ran. */
const usageError = (text: string): ToolOutput => ({ exitCode: 2, text })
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

  private readonly o: MinimalWorkerOptions

  constructor(o: MinimalWorkerOptions) {
    this.o = o
    this.outputsDir = join(o.scratchDir, 'outputs')
    this.scratchRoot = resolve(o.scratchDir)
    this.systemPrompt = minimalSwarmSystemPrompt(o.rt, o.target)
    this.now = o.nowMs ?? Date.now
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
          tools: MINIMAL_SWARM_TOOLS,
          toolChoice: 'auto',
        })
      } catch (err) {
        if (signal.aborted) stopReason = 'aborted'
        else if (isBudgetError(err)) stopReason = 'budget'
        else throw err
        break
      }
      this.turns += 1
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
        { metadata: { model: res.model, cachedInputTokens } },
      )
      if (res.toolCalls.length === 0) break
      for (const call of res.toolCalls) await this.executeToolCall(call)
    }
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
    const { board, workerId, area, scratchDir } = this.o
    const snapshot = board.snapshotDelta(0)
    this.seenSeq = snapshot.seq
    const entries = (own: boolean) =>
      snapshot.entries.filter(e => (e.workerId === workerId) === own).map(renderBoardEntry)
    const head = [`Your area lease: ${area}`, `Worker id: ${workerId}`, cp?.header ?? '']
    const tail = 'Investigate this area end to end, then reply without a tool call.'
    const fixed = Buffer.byteLength([...head, tail].join('\n\n'), 'utf8') + 3 * 2
    const spare = Math.max(0, resolveSwarmSessionBriefMaxBytes(this.o.contextWindow) - fixed)
    const boardPath = join(scratchDir, 'board.md')
    const title = `Board (seq 1..${snapshot.seq}, sibling entries):`
    const parts = [
      await this.brief(title, entries(false), spare * (cp ? 0.5 : 1), boardPath, 'board'),
    ]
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

  private async startSession(checkpoint?: CheckpointBrief): Promise<void> {
    this.messages = []
    this.pendingBytes = 0
    this.lastUsageTokens = 0
    await this.append({ role: 'system', content: this.systemPrompt })
    const meta = checkpoint ? { metadata: { checkpointReset: this.checkpointResets } } : undefined
    await this.append({ role: 'user', content: await this.openingUser(checkpoint) }, meta)
  }

  private async executeToolCall(call: SwarmLlmToolCall): Promise<void> {
    this.toolCalls += 1
    let out: ToolOutput
    let args: unknown
    try {
      args = JSON.parse(call.function.arguments)
    } catch {
      args = undefined // reported below as a malformed-args tool error (never a `{}` fallback)
    }
    const a = args as { command?: unknown; stdin?: unknown } | undefined
    if (call.function.name !== 'bash') {
      out = { exitCode: 2, text: `unknown tool '${call.function.name}'; the only tool is bash` }
    } else if (typeof a !== 'object' || a === null || typeof a.command !== 'string') {
      this.counter('tool.malformed_args')
      out = { exitCode: 2, text: 'bash: arguments must be a JSON object with a string "command"' }
    } else if (a.stdin !== undefined && typeof a.stdin !== 'string') {
      this.counter('tool.invalid_args')
      out = { exitCode: 2, text: 'bash: invalid_args: "stdin" must be a string when provided' }
    } else {
      out = await this.runBash(a.command, a.stdin)
    }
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

  private async runBash(command: string, stdin: string | undefined): Promise<ToolOutput> {
    const { rt } = this.o
    const argv = splitCommandLine(command.trim())
    if (argv === null) return { exitCode: 2, text: 'bash: unbalanced quotes' }
    if (argv.length === 0) return { exitCode: 2, text: 'bash: empty command' }
    const [head, ...rest] = argv
    if (head === 'kovo-http') return this.kovoHttp(rest, stdin)
    if (head === 'kovo-prove') return this.kovoProve(rest, stdin)
    if (head === 'kovo-board') return this.kovoBoard(rest, stdin)
    // Spill/checkpoint files live on the host: always serve them host-side.
    if (rt.sandbox && !rest.some(p => this.isScratchPath(p))) {
      if (stdin !== undefined) {
        return usageError('bash: stdin is only accepted by kovo-* builtins; use a heredoc')
      }
      this.counter('tool.sandbox_exec')
      const r = await rt.sandbox.execBash({
        command,
        ...(rt.repo ? { cwd: rt.repo.rootDir } : {}),
        env: { KOVO_SCRATCH: this.scratchRoot },
      })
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

  private personaDefault(): string {
    const personas = this.o.rt.personas ?? []
    return personas.find(p => p.authenticated)?.id ?? personas[0]?.id ?? 'anonymous'
  }

  private async kovoHttp(argv: string[], stdin: string | undefined): Promise<ToolOutput> {
    const { rt, ledger, target } = this.o
    let persona = this.personaDefault()
    const headers: Record<string, string> = {}
    let body: string | undefined = stdin
    const positional: string[] = []
    for (let i = 0; i < argv.length; i++) {
      const a = argv[i]!
      if (a === '--as' && i + 1 < argv.length) persona = argv[++i]!
      else if ((a === '-H' || a === '--header') && i + 1 < argv.length) {
        const h = argv[++i]!
        const colon = h.indexOf(':')
        if (colon <= 0) return { exitCode: 2, text: `kovo-http: malformed header '${h}'` }
        headers[h.slice(0, colon).trim()] = h.slice(colon + 1).trim()
      } else if ((a === '-d' || a === '--data') && i + 1 < argv.length) body = argv[++i]!
      else positional.push(a)
    }
    if (positional.length !== 2) {
      return usageError(
        'usage: kovo-http [--as <persona>] <METHOD> <url-or-path> [-H h]... [-d body]',
      )
    }
    const method = positional[0]!.toUpperCase()
    let url: URL
    try {
      url = new URL(positional[1]!, target)
    } catch {
      return { exitCode: 2, text: `kovo-http: invalid URL '${positional[1]}'` }
    }
    this.counter('tool.kovo_http')
    let res: RuntimeHttpResponse
    try {
      res = await rt.broker.send(persona, {
        method,
        url: url.href,
        ...(Object.keys(headers).length > 0 ? { headers } : {}),
        ...(body !== undefined ? { body } : {}),
      })
    } catch (err) {
      return { exitCode: 1, text: `kovo-http: broker refused: ${errorSummary(err)}` }
    }
    ledger.sends += 1
    if (res.status >= 200 && res.status < 300) {
      ledger.sends2xx += 1
      // Same op key as the deterministic floor (`GET /path` on the target origin) so a floor op never counts twice.
      const where = url.origin === new URL(target).origin ? '' : url.origin
      ledger.ok2xxOps.add(`${method} ${where}${url.pathname}`)
    }
    const exchangeId = res.headers[EXCHANGE_ID_HEADER] ?? 'none'
    const headerLines = Object.entries(res.headers).map(([k, v]) => `${k}: ${v}`)
    const statusLine = `HTTP ${res.status} (persona ${persona}, exchangeId ${exchangeId})`
    return { exitCode: 0, text: [statusLine, ...headerLines, '', res.body].join('\n') }
  }

  private async kovoProve(argv: string[], stdin: string | undefined): Promise<ToolOutput> {
    const { rt, board, ledger, workerId, area } = this.o
    const refs: string[] = []
    const flags: Record<string, string> = {}
    const positional: string[] = []
    for (let i = 0; i < argv.length; i++) {
      const a = argv[i]!
      if (a === '--ref' && i + 1 < argv.length) refs.push(argv[++i]!)
      else if (a.startsWith('--') && i + 1 < argv.length) flags[a.slice(2)] = argv[++i]!
      else positional.push(a)
    }
    const oracle = positional[0]
    if (!oracle || positional.length !== 1) {
      return usageError(
        'usage: kovo-prove <oracle> [--op id] [--path p] [--hypothesis h] (stdin script | --ref id...)',
      )
    }
    const script = stdin?.trim() ? stdin : undefined
    if (script === undefined && refs.length === 0) {
      return usageError(
        'kovo-prove: provide a proof script on stdin or at least one --ref exchangeId',
      )
    }
    if (script !== undefined && !rt.kernel.runProofScript) {
      return usageError(
        'kovo-prove: script proofs unavailable on this host; use --ref exchange evidence',
      )
    }
    const hypothesis = flags['hypothesis']?.trim()
    if (script === undefined && !hypothesis) {
      this.counter('tool.invalid_args')
      return usageError('kovo-prove: invalid_args: --ref proofs need a non-empty --hypothesis')
    }
    this.counter('tool.kovo_prove')
    let confirmedNow: boolean
    let subject = flags['op'] ?? flags['path'] ?? flags['hypothesis'] ?? oracle
    let receiptId: string | undefined
    let report: Record<string, unknown>
    try {
      if (script !== undefined) {
        const outcome = await rt.kernel.runProofScript!({
          oracle,
          script,
          ...(flags['hypothesis'] ? { hypothesis: flags['hypothesis'] } : {}),
          ...(flags['op'] ? { opId: flags['op'] } : {}),
          ...(flags['path'] ? { targetPath: flags['path'] } : {}),
          ...(flags['mode'] ? { mode: flags['mode'] } : {}),
        })
        confirmedNow = outcome.confirmed
        subject = flags['op'] ?? outcome.pathTemplate ?? subject
        receiptId = outcome.receiptId
        report = { ...outcome }
      } else {
        const verdict = await rt.kernel.prove({
          oracle,
          hypothesis: hypothesis!,
          ...(flags['op'] ? { opId: flags['op'] } : {}),
          evidenceRefs: refs,
        })
        confirmedNow = verdict.confirmed
        receiptId = verdict.receiptId
        const redirect = rt.kernel.runProofScript
          ? scriptOracleRedirect(verdict.oracle || oracle, verdict.reasonCode, scriptKovoProve)
          : null
        if (redirect) this.counter('prove.script_oracle_redirect')
        report = redirect ? { ...verdict, hint: redirect } : { ...verdict }
      }
    } catch (err) {
      this.counter('prove.error')
      return { exitCode: 1, text: `kovo-prove: kernel error: ${errorSummary(err)}` }
    }
    if (confirmedNow && !receiptId) {
      // A confirmation without a host receipt can be neither audited nor cited: fail closed (count, never score).
      this.counter('prove.confirmed_without_receipt')
    } else if (confirmedNow && receiptId) {
      const c: MinimalConfirmation = { oracle, subject, receiptId }
      if (board.markConfirmed(workerId, area, c)) {
        this.confirmed.push(c)
        ledger.confirmedByOracle[oracle] = (ledger.confirmedByOracle[oracle] ?? 0) + 1
        this.counter('confirmed')
      } else this.counter('confirmed.duplicate')
    }
    return { exitCode: confirmedNow ? 0 : 1, text: JSON.stringify(report, null, 2) }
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
