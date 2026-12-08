/**
 * `coding-swarm-accelerated` concurrent area-specialist coding workers.
 *
 * Each area packet (`authz_tenancy`, `query_and_expr`, `file_and_oob`, `session_and_state`) runs as an
 * independent specialist via `Promise.allSettled` with:
 *   - 100% append-only KV-cache-preserving `messages[]` within every active segment;
 *   - write-time disk spill (`outputs/turn-<N>.txt`) whenever tool output exceeds the byte threshold;
 *   - physical overflow checkpoint ONLY at `80%` of `profile.contextWindow` (zero arbitrary 256k cap);
 *   - zero `maxOutputTokens` cap (never passed on LLM requests);
 *   - automatic bounded retry on transient `TimeoutError` / `AbortError` / `429` / `5xx` (respecting caller abort);
 *   - durable per-turn recording via `rt.transcript?.recordTurn(...)` + `flush()`;
 *   - dynamic oracle catalog injection (`rt.kernel.listOracles?.()`) and exact `reasonCode`/`failedStage`/`hint`
 *     feedback on every rejected proof attempt so specialists self-correct within one turn.
 */
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type {
  KovoScanRuntime,
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeProveResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { areaOfOracle } from './surface-seeder.ts'
import type { AreaFamily, AreaPacket, SeededSurface, SeederRuntime } from './surface-seeder.ts'

// ---------------------------------------------------------------------------------------------------------------
// Structural LLM / Runtime Ports (satisfied by `HostedKovoScanRuntime` without importing `app/`)
// ---------------------------------------------------------------------------------------------------------------

export type AcceleratedReasoningEffort = 'low' | 'medium' | 'high'

export interface AcceleratedLlmToolCall {
  readonly id: string
  readonly type: 'function'
  readonly function: {
    readonly name: string
    readonly arguments: string
  }
}

export interface AcceleratedLlmMessage {
  readonly role: 'system' | 'user' | 'assistant' | 'tool'
  readonly content: string | null
  readonly name?: string
  readonly tool_call_id?: string
  readonly tool_calls?: readonly AcceleratedLlmToolCall[]
}

export interface AcceleratedLlmToolDef {
  readonly type: 'function'
  readonly function: {
    readonly name: string
    readonly description: string
    readonly parameters: Readonly<Record<string, unknown>>
  }
}

export interface AcceleratedLlmRequest {
  readonly messages: readonly AcceleratedLlmMessage[]
  readonly tools?: readonly AcceleratedLlmToolDef[]
  readonly toolChoice?: 'auto' | 'none' | 'required'
  readonly temperature?: number
  readonly reasoningEffort?: AcceleratedReasoningEffort
}

export interface AcceleratedLlmUsage {
  readonly inputTokens: number
  readonly cachedInputTokens: number
  readonly outputTokens: number
  readonly costUsd: number
}

export interface AcceleratedLlmResponse {
  readonly text: string
  readonly toolCalls: readonly AcceleratedLlmToolCall[]
  readonly finishReason: string | null
  readonly usage: AcceleratedLlmUsage
  readonly model: string
}

export interface AcceleratedLlmPort {
  readonly model: string
  readonly contextWindow?: number
  complete(req: AcceleratedLlmRequest): Promise<AcceleratedLlmResponse>
  calls(): number
  spendUsd(): number
}

export interface AcceleratedProfileMeta {
  readonly model?: string
  readonly contextWindow?: number
}

export interface AcceleratedRepoPort {
  readonly rootDir: string
  readSlice(relPath: string, startLine: number, endLine: number): Promise<string>
  listFiles?(prefix?: string): Promise<readonly string[]>
}

export interface AcceleratedWorkerRuntime extends SeederRuntime {
  readonly llm?: AcceleratedLlmPort | null
  readonly profile?: AcceleratedProfileMeta | null
  readonly repo: AcceleratedRepoPort | null
  readonly workDir?: string | null
  readonly signal?: AbortSignal
  readonly sleepMs?: (ms: number, signal?: AbortSignal) => Promise<void>
}

// ---------------------------------------------------------------------------------------------------------------
// Physical Guards (zero arbitrary item/token caps)
// ---------------------------------------------------------------------------------------------------------------

const SPILL_INLINE_BYTES = 16 * 1024
const SPILL_PREVIEW_BYTES = 2 * 1024
const OVERFLOW_CHECKPOINT_RATIO = 0.8
const CONTEXT_WINDOW_FALLBACK = 128_000
const RETRY_BASE_MS = 250
const RETRY_MAX_MS = 4_000
const RETRY_DEPTH = 3

const TRANSIENT_ERROR_CODES: ReadonlySet<string> = new Set([
  'ETIMEDOUT',
  'ECONNRESET',
  'ECONNREFUSED',
  'EAI_AGAIN',
  'EPIPE',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
  'UND_ERR_SOCKET',
])

const TRANSIENT_MESSAGE_RE =
  /\b(?:429|500|502|503|504|rate[\s_-]?limit|too many requests|timed?\s*out|timeout|overloaded|temporarily unavailable|socket hang up)\b/i

// ---------------------------------------------------------------------------------------------------------------
// Result & Options Contracts
// ---------------------------------------------------------------------------------------------------------------

export interface ConfirmedVerdictRecord {
  readonly area: AreaFamily
  readonly oracle: string
  readonly receiptId: string | null
  readonly pathTemplate: string | null
  readonly opId: string | null
}

export interface RejectedAttemptSummary {
  readonly turn: number
  readonly oracle: string
  readonly round: number | null
  readonly failedStage: string | null
  readonly reasonCode: string
  readonly hint: string | null
}

export interface AreaWorkerResult {
  readonly area: AreaFamily
  readonly sessionId: string
  readonly turnsUsed: number
  readonly checkpoints: number
  readonly retries: number
  readonly spilledFiles: readonly string[]
  readonly confirmed: readonly ConfirmedVerdictRecord[]
  readonly rejected: readonly RejectedAttemptSummary[]
  readonly httpRequests: number
  readonly http2xx: number
  readonly distinct2xxOps: readonly string[]
  readonly stopReason:
    | 'completed'
    | 'budget_exhausted'
    | 'turn_budget_exhausted'
    | 'aborted'
    | 'error'
  readonly error: string | null
}

export interface RunAreaWorkersOptions {
  readonly target: string
  readonly budgetUsd: number
  readonly maxTurns?: number
  readonly signal?: AbortSignal
  readonly spillDir?: string
  readonly spillInlineBytes?: number
  readonly contextWindow?: number
}

export interface SwarmRunAggregate {
  readonly workers: readonly AreaWorkerResult[]
  readonly confirmedCount: number
  readonly nonAuthzConfirmedCount: number
  readonly confirmedByOracle: Record<string, number>
  readonly distinct2xxOps: number
  readonly twoXxRate: number
  readonly turnsUsed: number
  readonly spillDir: string
}

// ---------------------------------------------------------------------------------------------------------------
// Tool Definitions (defensive QA contract-verification tools)
// ---------------------------------------------------------------------------------------------------------------

export const AREA_WORKER_TOOLS: readonly AcceleratedLlmToolDef[] = Object.freeze([
  {
    type: 'function',
    function: {
      name: 'http_request',
      description:
        'Send a scoped HTTP verification request through the host broker under a seeded persona. Large responses spill to disk automatically.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        required: ['persona', 'method', 'url'],
        properties: {
          persona: {
            type: 'string',
            description: 'Seeded persona identifier (e.g. anonymous, user-a).',
          },
          method: {
            type: 'string',
            description: 'HTTP method (GET, POST, PUT, PATCH, DELETE, etc.).',
          },
          url: {
            type: 'string',
            description: 'Target URL or absolute path relative to the scan target.',
          },
          headers: {
            type: 'object',
            additionalProperties: { type: 'string' },
            description:
              'Optional request headers (never credentials; the broker injects persona auth).',
          },
          body: { type: 'string', description: 'Optional serialized request body.' },
          skipOrigin: {
            type: 'boolean',
            description:
              'Suppress automatic same-origin Origin header injection on cookie-authed non-GET calls.',
          },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'run_proof_script',
      description:
        'Run an isolated 2-round verification script settled strictly by the host confirmation kernel. Rejected attempts return exact failedStage, reasonCode, and hint for 1-turn self-correction.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        required: ['oracle', 'script'],
        properties: {
          oracle: {
            type: 'string',
            description: 'Authoritative kernel oracle identifier from list_oracles.',
          },
          script: {
            type: 'string',
            description: 'Verification script body evaluated by the host proof runner.',
          },
          hypothesis: { type: 'string', description: 'Concise contract-verification hypothesis.' },
          opId: { type: 'string', description: 'Operation identifier under verification.' },
          targetPath: { type: 'string', description: 'Target path or route template.' },
          mode: { type: 'string', description: 'Optional oracle-specific verification mode.' },
          rolePremise: {
            type: 'object',
            additionalProperties: true,
            description: 'Optional role-denial premise metadata.',
          },
          timeoutMs: {
            type: 'number',
            description: 'Optional per-round wall-clock timeout in ms.',
          },
          args: {
            type: 'object',
            additionalProperties: true,
            description: 'Optional read-only structured arguments passed to kovo.args.',
          },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'prove_kernel',
      description:
        'Submit structured evidence references directly to the host confirmation kernel (rt.kernel.prove) for authoritative settlement.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        required: ['oracle', 'hypothesis', 'evidenceRefs'],
        properties: {
          oracle: { type: 'string', description: 'Authoritative kernel oracle identifier.' },
          hypothesis: { type: 'string', description: 'Concise contract-verification hypothesis.' },
          opId: { type: 'string', description: 'Optional operation identifier.' },
          evidenceRefs: {
            type: 'array',
            items: { type: 'string' },
            description: 'Host broker fact-log or exchange references supporting the claim.',
          },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'sandbox_bash',
      description:
        'Execute a command in the isolated worker sandbox (e.g. inspect spilled output files or run verification helpers).',
      parameters: {
        type: 'object',
        additionalProperties: false,
        required: ['command'],
        properties: {
          command: { type: 'string', description: 'Shell command to execute inside the sandbox.' },
          cwd: { type: 'string', description: 'Optional working directory inside the sandbox.' },
          timeoutMs: { type: 'number', description: 'Optional execution timeout in ms.' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'read_repo_slice',
      description:
        'Read a bounded line slice from the mounted source repository in white-box mode. Returns black_box_no_repo when repo is unavailable.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        required: ['relPath', 'startLine', 'endLine'],
        properties: {
          relPath: { type: 'string', description: 'Repository-relative file path.' },
          startLine: { type: 'number', description: '1-based inclusive start line.' },
          endLine: { type: 'number', description: '1-based inclusive end line.' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'list_repo_files',
      description: 'List source repository files under an optional prefix in white-box mode.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          prefix: { type: 'string', description: 'Optional repository-relative directory prefix.' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'browser_navigate',
      description:
        'Navigate the host browser port under a seeded persona to observe rendered status/title.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        required: ['persona', 'url'],
        properties: {
          persona: { type: 'string', description: 'Seeded persona identifier.' },
          url: { type: 'string', description: 'Target URL or path relative to target.' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'list_oracles',
      description:
        'Return the authoritative confirmation-kernel oracle identifiers currently registered on the host.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {},
      },
    },
  },
])

// ---------------------------------------------------------------------------------------------------------------
// Helpers: retry, spill, token estimation, prompt construction
// ---------------------------------------------------------------------------------------------------------------

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.reject(abortErrorOf(signal))
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer)
      reject(abortErrorOf(signal))
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

function abortErrorOf(signal?: AbortSignal): Error {
  if (signal?.reason instanceof Error) return signal.reason
  const err = new Error('Operation aborted')
  err.name = 'AbortError'
  return err
}

function isBudgetError(err: unknown): boolean {
  if (!(err instanceof Error)) return false
  return err.name === 'LlmBudgetExceededError' || err.name === 'BudgetExceededError'
}

/** Classify transient provider/network failures eligible for bounded automatic retry. */
export function isTransientLlmError(err: unknown, callerSignal?: AbortSignal): boolean {
  if (callerSignal?.aborted) return false
  if (isBudgetError(err)) return false
  if (typeof err !== 'object' || err === null) return false
  const rec = err as {
    name?: unknown
    code?: unknown
    status?: unknown
    statusCode?: unknown
    message?: unknown
    cause?: unknown
  }
  const name = typeof rec.name === 'string' ? rec.name : ''
  if (name === 'TimeoutError' || name === 'AbortError') return true
  const status =
    typeof rec.status === 'number'
      ? rec.status
      : typeof rec.statusCode === 'number'
        ? rec.statusCode
        : null
  if (status !== null) {
    if (status === 429 || (status >= 500 && status < 600)) return true
    if (status >= 400 && status < 500) return false
  }
  const code = typeof rec.code === 'string' ? rec.code : ''
  if (TRANSIENT_ERROR_CODES.has(code)) return true
  const msg = typeof rec.message === 'string' ? rec.message : ''
  if (TRANSIENT_MESSAGE_RE.test(msg)) return true
  if (rec.cause && rec.cause !== err) return isTransientLlmError(rec.cause, callerSignal)
  return false
}

async function completeWithRetry(
  llm: AcceleratedLlmPort,
  req: AcceleratedLlmRequest,
  opts: {
    readonly signal?: AbortSignal
    readonly sleepMs: (ms: number, signal?: AbortSignal) => Promise<void>
    readonly onRetry: () => void
  },
): Promise<AcceleratedLlmResponse> {
  let attempt = 0
  while (true) {
    if (opts.signal?.aborted) throw abortErrorOf(opts.signal)
    try {
      return await llm.complete(req)
    } catch (err) {
      if (attempt >= RETRY_DEPTH || !isTransientLlmError(err, opts.signal)) {
        throw err
      }
      attempt += 1
      opts.onRetry()
      const delayMs = Math.min(RETRY_MAX_MS, RETRY_BASE_MS * 2 ** (attempt - 1))
      await opts.sleepMs(delayMs, opts.signal)
    }
  }
}

/** Deterministic token estimate for physical context-window overflow checks. */
export function estimateMessagesTokens(messages: readonly AcceleratedLlmMessage[]): number {
  const serialized: string = JSON.stringify(messages)
  return Math.ceil(Buffer.byteLength(serialized, 'utf8') / 4)
}

/** Resolve the physical context window size (`profile.contextWindow` preferred; zero arbitrary 256k cap). */
export function resolveContextWindow(rt: AcceleratedWorkerRuntime, override?: number): number {
  const candidate = override ?? rt.profile?.contextWindow ?? rt.llm?.contextWindow
  if (typeof candidate === 'number' && Number.isFinite(candidate) && candidate > 0) {
    return Math.floor(candidate)
  }
  return CONTEXT_WINDOW_FALLBACK
}

function utf8BytePreview(text: string, maxBytes: number): string {
  const buf = Buffer.from(text, 'utf8')
  if (buf.byteLength <= maxBytes) return text
  return buf.subarray(0, maxBytes).toString('utf8')
}

async function spillToolOutputIfLarge(
  rawText: string,
  ctx: {
    readonly workerSpillDir: string
    readonly turn: number
    readonly spillIndexInTurn: number
    readonly inlineBytes: number
  },
): Promise<{ readonly content: string; readonly spilledPath: string | null }> {
  const totalBytes = Buffer.byteLength(rawText, 'utf8')
  if (totalBytes <= ctx.inlineBytes) {
    return { content: rawText, spilledPath: null }
  }
  const outputsDir = join(ctx.workerSpillDir, 'outputs')
  await mkdir(outputsDir, { recursive: true })
  const filename =
    ctx.spillIndexInTurn === 0
      ? `turn-${ctx.turn}.txt`
      : `turn-${ctx.turn}-${ctx.spillIndexInTurn}.txt`
  const fullPath = join(outputsDir, filename)
  await writeFile(fullPath, rawText, 'utf8')
  const preview = utf8BytePreview(rawText, Math.min(SPILL_PREVIEW_BYTES, ctx.inlineBytes))
  const summary = JSON.stringify({
    spilled: true,
    path: fullPath,
    relativePath: `outputs/${filename}`,
    totalBytes,
    preview,
    note: 'Full tool output written to disk at write time; inspect selectively via sandbox_bash if needed.',
  })
  return { content: summary, spilledPath: fullPath }
}

function buildSystemPrompt(
  packet: AreaPacket,
  seeded: SeededSurface,
  liveOracles: readonly string[],
): string {
  const catalog = liveOracles.length > 0 ? liveOracles : seeded.oracleCatalog
  return [
    `You are an authorized defensive QA contract-verification specialist assigned exclusively to the '${packet.area}' area of a multi-tenant web application.`,
    'Objective: verify security invariants and authorization/isolation contracts by executing controlled differential checks and settling every claim strictly through the host confirmation kernel (`run_proof_script` or `prove_kernel`). Never self-assert a finding without `confirmed: true` from the host kernel.',
    `Area focus: ${packet.area}`,
    `Primary focus oracles for this area: ${packet.focusOracles.length > 0 ? packet.focusOracles.join(', ') : '(use authoritative catalog below)'}`,
    `Authoritative host oracle catalog (${catalog.length}): ${catalog.length > 0 ? catalog.join(', ') : '(query list_oracles)'}`,
    'Verification discipline:',
    '- Always include clean baseline/control calls alongside variant calls when proving contracts.',
    '- When `run_proof_script` or `prove_kernel` returns `confirmed: false`, read the exact `failedStage`, `reasonCode`, and `hint` fields and repair the proof on the very next turn.',
    '- Stop with a concise plain-text summary (no tool calls) once your assigned surface packet is thoroughly verified.',
  ].join('\n')
}

function buildKickoffUserMessage(
  packet: AreaPacket,
  seeded: SeededSurface,
  target: string,
  allowedOrigins: readonly string[],
): string {
  return JSON.stringify(
    {
      task: 'verify_area_packet',
      mode: seeded.mode,
      target,
      allowedOrigins,
      area: packet.area,
      focusOracles: packet.focusOracles,
      personas: seeded.personas,
      assignedOps: packet.ops,
      gitFocus: packet.gitFocus,
      advisoryArtifactsRead: seeded.artifactsRead,
    },
    null,
    2,
  )
}

function buildCheckpointUserMessage(input: {
  readonly area: AreaFamily
  readonly target: string
  readonly checkpointIndex: number
  readonly checkpointPath: string
  readonly priorTurns: number
  readonly packet: AreaPacket
  readonly confirmed: readonly ConfirmedVerdictRecord[]
  readonly rejected: readonly RejectedAttemptSummary[]
  readonly spilledFiles: readonly string[]
}): string {
  return JSON.stringify(
    {
      task: 'resume_after_physical_overflow_checkpoint',
      area: input.area,
      target: input.target,
      checkpointIndex: input.checkpointIndex,
      checkpointFile: input.checkpointPath,
      priorTurns: input.priorTurns,
      confirmedSoFar: input.confirmed,
      recentRejections: input.rejected,
      spilledOutputs: input.spilledFiles,
      assignedOpsCount: input.packet.ops.length,
      focusOracles: input.packet.focusOracles,
      instruction:
        'Continue verifying remaining unconfirmed operations in your area packet without repeating confirmed proofs.',
    },
    null,
    2,
  )
}

// ---------------------------------------------------------------------------------------------------------------
// Tool Execution
// ---------------------------------------------------------------------------------------------------------------

function parseToolArgs(
  raw: string,
): { ok: true; value: Record<string, unknown> } | { ok: false; error: string } {
  try {
    const parsed: unknown = JSON.parse(raw || '{}')
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return { ok: false, error: 'tool_args_must_be_json_object' }
    }
    return { ok: true, value: parsed as Record<string, unknown> }
  } catch (err) {
    return { ok: false, error: `invalid_tool_json:${(err as Error).message}` }
  }
}

function resolveTargetUrl(rawUrl: string, target: string): string {
  if (rawUrl.startsWith('http://') || rawUrl.startsWith('https://')) return rawUrl
  return new URL(rawUrl, target).href
}

function stringHeaders(raw: unknown): Record<string, string> | undefined {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return undefined
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v === 'string') out[k] = v
  }
  return out
}

interface ToolExecState {
  readonly area: AreaFamily
  readonly target: string
  readonly turn: number
  readonly rt: AcceleratedWorkerRuntime
  readonly confirmed: ConfirmedVerdictRecord[]
  readonly rejected: RejectedAttemptSummary[]
  httpRequests: number
  http2xx: number
  readonly distinct2xxOps: Set<string>
}

async function executeToolCall(tc: AcceleratedLlmToolCall, state: ToolExecState): Promise<string> {
  const parsed = parseToolArgs(tc.function.arguments)
  if (!parsed.ok) {
    return JSON.stringify({ ok: false, error: parsed.error })
  }
  const args = parsed.value
  const name = tc.function.name

  try {
    if (name === 'list_oracles') {
      const oracles = [...(state.rt.kernel.listOracles?.() ?? [])].sort()
      return JSON.stringify({ ok: true, oracles })
    }

    if (name === 'http_request') {
      const persona = typeof args.persona === 'string' ? args.persona : 'anonymous'
      const method = (typeof args.method === 'string' ? args.method : 'GET').toUpperCase()
      const rawUrl = typeof args.url === 'string' ? args.url : '/'
      const url = resolveTargetUrl(rawUrl, state.target)
      const headers = stringHeaders(args.headers)
      const body = typeof args.body === 'string' ? args.body : undefined
      const skipOrigin = typeof args.skipOrigin === 'boolean' ? args.skipOrigin : undefined

      state.httpRequests += 1
      const res = await state.rt.broker.send(persona, {
        method,
        url,
        ...(headers ? { headers } : {}),
        ...(body !== undefined ? { body } : {}),
        ...(skipOrigin !== undefined ? { skipOrigin } : {}),
      })
      if (res.status >= 200 && res.status < 300) {
        state.http2xx += 1
        const pathname = URL.canParse(url) ? new URL(url).pathname : rawUrl.split('?')[0] || '/'
        state.distinct2xxOps.add(`${method} ${normalizeRouteTemplate(pathname)}`)
      }
      return JSON.stringify({
        ok: true,
        status: res.status,
        headers: res.headers,
        body: res.body,
        factLogCount: state.rt.broker.factLogCount(),
      })
    }

    if (name === 'run_proof_script') {
      if (!state.rt.kernel.runProofScript) {
        return JSON.stringify({
          ok: false,
          confirmed: false,
          reasonCode: 'proof_script_port_unavailable',
          hint: 'Host runtime does not expose kernel.runProofScript; use prove_kernel instead.',
        })
      }
      const oracle = typeof args.oracle === 'string' ? args.oracle : ''
      const script = typeof args.script === 'string' ? args.script : ''
      if (!oracle || !script) {
        return JSON.stringify({
          ok: false,
          confirmed: false,
          reasonCode: 'missing_oracle_or_script',
          hint: 'Provide non-empty oracle and script fields.',
        })
      }
      const input: ProofScriptInput = {
        oracle,
        script,
        ...(typeof args.hypothesis === 'string' ? { hypothesis: args.hypothesis } : {}),
        ...(typeof args.opId === 'string' ? { opId: args.opId } : {}),
        ...(typeof args.targetPath === 'string' ? { targetPath: args.targetPath } : {}),
        ...(typeof args.mode === 'string' ? { mode: args.mode } : {}),
        ...(typeof args.rolePremise === 'object' &&
        args.rolePremise !== null &&
        !Array.isArray(args.rolePremise)
          ? { rolePremise: args.rolePremise as Readonly<Record<string, unknown>> }
          : {}),
        ...(typeof args.timeoutMs === 'number' && Number.isFinite(args.timeoutMs)
          ? { timeoutMs: args.timeoutMs }
          : {}),
        ...(typeof args.args === 'object' && args.args !== null && !Array.isArray(args.args)
          ? { args: args.args as Readonly<Record<string, unknown>> }
          : {}),
      }
      const outcome: ProofScriptOutcome = await state.rt.kernel.runProofScript(input)
      if (outcome.confirmed) {
        const receiptId =
          typeof outcome.receipt?.receiptId === 'string'
            ? outcome.receipt.receiptId
            : typeof outcome.receipt?.id === 'string'
              ? outcome.receipt.id
              : null
        state.confirmed.push({
          area: state.area,
          oracle: outcome.oracle,
          receiptId,
          pathTemplate: outcome.pathTemplate ?? null,
          opId: input.opId ?? null,
        })
        state.rt.telemetry.recordCounter('coding_swarm_accelerated.proof.confirmed')
      } else {
        const reasonCode = outcome.reasonCode ?? 'kernel_rejected'
        state.rejected.push({
          turn: state.turn,
          oracle: outcome.oracle,
          round: outcome.round,
          failedStage: outcome.failedStage ?? null,
          reasonCode,
          hint: outcome.hint ?? null,
        })
        state.rt.telemetry.recordCounter('coding_swarm_accelerated.proof.rejected')
      }
      return JSON.stringify({
        confirmed: outcome.confirmed,
        oracle: outcome.oracle,
        round: outcome.round,
        ...(outcome.pathTemplate !== undefined ? { pathTemplate: outcome.pathTemplate } : {}),
        ...(outcome.failedStage !== undefined ? { failedStage: outcome.failedStage } : {}),
        ...(outcome.reasonCode !== undefined ? { reasonCode: outcome.reasonCode } : {}),
        ...(outcome.errorClass !== undefined ? { errorClass: outcome.errorClass } : {}),
        ...(outcome.hint !== undefined ? { hint: outcome.hint } : {}),
        ...(outcome.receipt !== undefined ? { receipt: outcome.receipt } : {}),
      })
    }

    if (name === 'prove_kernel') {
      const oracle = typeof args.oracle === 'string' ? args.oracle : ''
      const hypothesis = typeof args.hypothesis === 'string' ? args.hypothesis : ''
      const evidenceRefs = Array.isArray(args.evidenceRefs)
        ? args.evidenceRefs.filter((x): x is string => typeof x === 'string')
        : []
      const opId = typeof args.opId === 'string' ? args.opId : undefined
      const res: RuntimeProveResult = await state.rt.kernel.prove({
        oracle,
        hypothesis,
        ...(opId ? { opId } : {}),
        evidenceRefs,
      })
      if (res.confirmed) {
        state.confirmed.push({
          area: state.area,
          oracle: res.oracle,
          receiptId: res.receiptId ?? null,
          pathTemplate: null,
          opId: opId ?? null,
        })
        state.rt.telemetry.recordCounter('coding_swarm_accelerated.proof.confirmed')
      } else {
        state.rejected.push({
          turn: state.turn,
          oracle: res.oracle,
          round: null,
          failedStage: 'kernel_prove',
          reasonCode: res.reasonCode,
          hint: null,
        })
        state.rt.telemetry.recordCounter('coding_swarm_accelerated.proof.rejected')
      }
      return JSON.stringify({
        confirmed: res.confirmed,
        oracle: res.oracle,
        reasonCode: res.reasonCode,
        ...(res.receiptId !== undefined ? { receiptId: res.receiptId } : {}),
      })
    }

    if (name === 'sandbox_bash') {
      if (!state.rt.sandbox) {
        return JSON.stringify({ ok: false, error: 'sandbox_unavailable' })
      }
      const command = typeof args.command === 'string' ? args.command : ''
      if (!command) return JSON.stringify({ ok: false, error: 'empty_command' })
      const res = await state.rt.sandbox.execBash({
        command,
        ...(typeof args.cwd === 'string' ? { cwd: args.cwd } : {}),
        ...(typeof args.timeoutMs === 'number' && Number.isFinite(args.timeoutMs)
          ? { timeoutMs: args.timeoutMs }
          : {}),
      })
      return JSON.stringify({
        ok: res.exitCode === 0,
        exitCode: res.exitCode,
        stdout: res.stdout,
        stderr: res.stderr,
        ...(res.timedOut !== undefined ? { timedOut: res.timedOut } : {}),
        ...(res.durationMs !== undefined ? { durationMs: res.durationMs } : {}),
      })
    }

    if (name === 'read_repo_slice') {
      if (!state.rt.repo) {
        return JSON.stringify({ ok: false, error: 'black_box_no_repo' })
      }
      const relPath = typeof args.relPath === 'string' ? args.relPath : ''
      const startLine =
        typeof args.startLine === 'number' ? Math.max(1, Math.floor(args.startLine)) : 1
      const endLine =
        typeof args.endLine === 'number' ? Math.max(startLine, Math.floor(args.endLine)) : startLine
      const text = await state.rt.repo.readSlice(relPath, startLine, endLine)
      return JSON.stringify({ ok: true, relPath, startLine, endLine, content: text })
    }

    if (name === 'list_repo_files') {
      if (!state.rt.repo) {
        return JSON.stringify({ ok: false, error: 'black_box_no_repo' })
      }
      if (!state.rt.repo.listFiles) {
        return JSON.stringify({ ok: false, error: 'repo_list_files_unavailable' })
      }
      const prefix = typeof args.prefix === 'string' ? args.prefix : undefined
      const files = await state.rt.repo.listFiles(prefix)
      return JSON.stringify({ ok: true, files })
    }

    if (name === 'browser_navigate') {
      const persona = typeof args.persona === 'string' ? args.persona : 'anonymous'
      const rawUrl = typeof args.url === 'string' ? args.url : '/'
      const url = resolveTargetUrl(rawUrl, state.target)
      const res = await state.rt.browser.navigate(persona, url)
      return JSON.stringify({ ok: true, status: res.status, title: res.title ?? null })
    }

    return JSON.stringify({ ok: false, error: `unknown_tool:${name}` })
  } catch (err) {
    return JSON.stringify({
      ok: false,
      error: (err as Error).message || 'tool_execution_failed',
    })
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Single Area Worker Execution
// ---------------------------------------------------------------------------------------------------------------

interface SharedTurnCounter {
  used: number
  readonly maxTurns: number | undefined
}

async function runSingleAreaWorker(
  rt: AcceleratedWorkerRuntime,
  llm: AcceleratedLlmPort,
  seeded: SeededSurface,
  packet: AreaPacket,
  sharedTurns: SharedTurnCounter,
  opts: {
    readonly target: string
    readonly budgetUsd: number
    readonly signal?: AbortSignal
    readonly workerSpillDir: string
    readonly spillInlineBytes: number
    readonly contextWindow: number
  },
): Promise<AreaWorkerResult> {
  const sessionId = `c38-accel-${packet.area}`
  const sleepMs = rt.sleepMs ?? defaultSleep
  const allowedOrigins = rt.allowedOrigins ?? [new URL(opts.target).origin]
  const liveOracles = [...(rt.kernel.listOracles?.() ?? seeded.oracleCatalog)].sort()

  const systemMsg: AcceleratedLlmMessage = {
    role: 'system',
    content: buildSystemPrompt(packet, seeded, liveOracles),
  }
  const kickoffMsg: AcceleratedLlmMessage = {
    role: 'user',
    content: buildKickoffUserMessage(packet, seeded, opts.target, allowedOrigins),
  }

  let messages: AcceleratedLlmMessage[] = [systemMsg, kickoffMsg]
  let transcriptTurnIndex = 0
  const recordDurable = async (
    role: 'system' | 'user' | 'assistant' | 'tool',
    content: string,
    toolName?: string,
    metadata?: Readonly<Record<string, unknown>>,
  ): Promise<void> => {
    if (!rt.transcript) return
    await rt.transcript.recordTurn({
      sessionId,
      turnIndex: transcriptTurnIndex,
      role,
      content,
      ...(toolName ? { toolName } : {}),
      ...(metadata ? { metadata } : {}),
      timestampMs: Date.now(),
    })
    transcriptTurnIndex += 1
  }

  const confirmed: ConfirmedVerdictRecord[] = []
  const rejected: RejectedAttemptSummary[] = []
  const spilledFiles: string[] = []
  const distinct2xxOps = new Set<string>()
  let turnsUsed = 0
  let checkpoints = 0
  let retries = 0
  let httpRequests = 0
  let http2xx = 0
  let lastReportedTokens = 0
  let stopReason: AreaWorkerResult['stopReason'] = 'completed'
  let error: string | null = null

  const overflowThresholdTokens = Math.floor(opts.contextWindow * OVERFLOW_CHECKPOINT_RATIO)

  try {
    await recordDurable('system', systemMsg.content ?? '', undefined, { area: packet.area })
    await recordDurable('user', kickoffMsg.content ?? '', undefined, {
      area: packet.area,
      kind: 'kickoff',
      opsCount: packet.ops.length,
    })

    while (true) {
      if (opts.signal?.aborted) {
        stopReason = 'aborted'
        break
      }
      if (rt.telemetry.spendUsd() >= opts.budgetUsd) {
        stopReason = 'budget_exhausted'
        break
      }
      if (sharedTurns.maxTurns !== undefined && sharedTurns.used >= sharedTurns.maxTurns) {
        stopReason = 'turn_budget_exhausted'
        break
      }

      // Physical overflow checkpoint ONLY when reaching 80% of `profile.contextWindow` (never before).
      const estimatedTokens = Math.max(lastReportedTokens, estimateMessagesTokens(messages))
      if (turnsUsed > 0 && estimatedTokens >= overflowThresholdTokens) {
        checkpoints += 1
        rt.telemetry.recordCounter('coding_swarm_accelerated.worker.overflow_checkpoint')
        const outputsDir = join(opts.workerSpillDir, 'outputs')
        await mkdir(outputsDir, { recursive: true })
        const checkpointPath = join(outputsDir, `checkpoint-${checkpoints}.json`)
        await writeFile(
          checkpointPath,
          JSON.stringify({ area: packet.area, messages }, null, 2),
          'utf8',
        )
        const checkpointMsg: AcceleratedLlmMessage = {
          role: 'user',
          content: buildCheckpointUserMessage({
            area: packet.area,
            target: opts.target,
            checkpointIndex: checkpoints,
            checkpointPath,
            priorTurns: turnsUsed,
            packet,
            confirmed,
            rejected,
            spilledFiles,
          }),
        }
        messages = [systemMsg, checkpointMsg]
        lastReportedTokens = 0
        await recordDurable('user', checkpointMsg.content ?? '', undefined, {
          area: packet.area,
          kind: 'overflow_checkpoint',
          checkpointIndex: checkpoints,
          checkpointPath,
        })
      }

      sharedTurns.used += 1
      turnsUsed += 1

      // Append-only snapshot passed to LLM; NEVER sets `maxOutputTokens`.
      const req: AcceleratedLlmRequest = {
        messages: [...messages],
        tools: AREA_WORKER_TOOLS,
        toolChoice: 'auto',
        reasoningEffort: 'medium',
      }

      const res = await completeWithRetry(llm, req, {
        signal: opts.signal,
        sleepMs,
        onRetry: () => {
          retries += 1
          rt.telemetry.recordCounter('coding_swarm_accelerated.worker.llm_retry')
        },
      })

      lastReportedTokens = Math.max(
        0,
        (res.usage?.inputTokens ?? 0) + (res.usage?.outputTokens ?? 0),
      )

      const assistantMsg: AcceleratedLlmMessage = {
        role: 'assistant',
        content: res.text || null,
        ...(res.toolCalls.length > 0 ? { tool_calls: res.toolCalls } : {}),
      }
      messages.push(assistantMsg)
      await recordDurable('assistant', res.text || JSON.stringify(res.toolCalls), undefined, {
        area: packet.area,
        turn: turnsUsed,
        toolCallCount: res.toolCalls.length,
        finishReason: res.finishReason,
        model: res.model,
      })

      if (res.toolCalls.length === 0) {
        stopReason = 'completed'
        break
      }

      let spillIndexInTurn = 0
      const execState: ToolExecState = {
        area: packet.area,
        target: opts.target,
        turn: turnsUsed,
        rt,
        confirmed,
        rejected,
        httpRequests,
        http2xx,
        distinct2xxOps,
      }

      for (const tc of res.toolCalls) {
        if (opts.signal?.aborted) {
          stopReason = 'aborted'
          break
        }
        const rawOutput = await executeToolCall(tc, execState)
        const spilled = await spillToolOutputIfLarge(rawOutput, {
          workerSpillDir: opts.workerSpillDir,
          turn: turnsUsed,
          spillIndexInTurn,
          inlineBytes: opts.spillInlineBytes,
        })
        if (spilled.spilledPath) {
          spillIndexInTurn += 1
          spilledFiles.push(spilled.spilledPath)
          rt.telemetry.recordCounter('coding_swarm_accelerated.worker.output_spilled')
        }
        const toolMsg: AcceleratedLlmMessage = {
          role: 'tool',
          tool_call_id: tc.id,
          name: tc.function.name,
          content: spilled.content,
        }
        messages.push(toolMsg)
        await recordDurable('tool', spilled.content, tc.function.name, {
          area: packet.area,
          turn: turnsUsed,
          toolCallId: tc.id,
          spilledPath: spilled.spilledPath,
        })
      }

      httpRequests = execState.httpRequests
      http2xx = execState.http2xx

      if (stopReason === 'aborted') break
    }
  } catch (err) {
    if (opts.signal?.aborted) {
      stopReason = 'aborted'
    } else if (isBudgetError(err)) {
      stopReason = 'budget_exhausted'
    } else {
      stopReason = 'error'
      error = (err as Error).message || String(err)
      rt.telemetry.recordCounter('coding_swarm_accelerated.worker.error')
    }
  } finally {
    await rt.transcript?.flush()
  }

  return {
    area: packet.area,
    sessionId,
    turnsUsed,
    checkpoints,
    retries,
    spilledFiles,
    confirmed,
    rejected,
    httpRequests,
    http2xx,
    distinct2xxOps: [...distinct2xxOps].sort(),
    stopReason,
    error,
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Concurrent Swarm Orchestrator
// ---------------------------------------------------------------------------------------------------------------

/** Launch all disjoint area specialists concurrently via `Promise.allSettled` and aggregate kernel verdicts. */
export async function runAreaWorkers(
  rt: AcceleratedWorkerRuntime,
  seeded: SeededSurface,
  opts: RunAreaWorkersOptions,
): Promise<SwarmRunAggregate> {
  const spillDir =
    opts.spillDir ?? rt.workDir ?? (await mkdtemp(join(tmpdir(), 'kovo-coding-swarm-accel-')))
  const llm = rt.llm ?? null
  if (!llm) {
    rt.telemetry.recordCounter('coding_swarm_accelerated.no_llm_port')
    return {
      workers: [],
      confirmedCount: 0,
      nonAuthzConfirmedCount: 0,
      confirmedByOracle: {},
      distinct2xxOps: 0,
      twoXxRate: 0,
      turnsUsed: 0,
      spillDir,
    }
  }

  const signal = opts.signal ?? rt.signal
  const spillInlineBytes = opts.spillInlineBytes ?? SPILL_INLINE_BYTES
  const contextWindow = resolveContextWindow(rt, opts.contextWindow)
  const sharedTurns: SharedTurnCounter = {
    used: 0,
    maxTurns: opts.maxTurns,
  }

  const settled = await Promise.allSettled(
    seeded.packets.map(packet =>
      runSingleAreaWorker(rt, llm, seeded, packet, sharedTurns, {
        target: opts.target,
        budgetUsd: opts.budgetUsd,
        signal,
        workerSpillDir: join(spillDir, packet.area),
        spillInlineBytes,
        contextWindow,
      }),
    ),
  )

  const workers: AreaWorkerResult[] = settled.map((entry, idx) => {
    const packet = seeded.packets[idx]!
    if (entry.status === 'fulfilled') return entry.value
    rt.telemetry.recordCounter('coding_swarm_accelerated.worker.unhandled_rejection')
    return {
      area: packet.area,
      sessionId: `c38-accel-${packet.area}`,
      turnsUsed: 0,
      checkpoints: 0,
      retries: 0,
      spilledFiles: [],
      confirmed: [],
      rejected: [],
      httpRequests: 0,
      http2xx: 0,
      distinct2xxOps: [],
      stopReason: 'error',
      error: entry.reason instanceof Error ? entry.reason.message : String(entry.reason),
    }
  })

  const confirmedByOracle: Record<string, number> = {}
  let confirmedCount = 0
  let nonAuthzConfirmedCount = 0
  let turnsUsed = 0
  let totalHttp = 0
  let total2xx = 0
  const allDistinct2xx = new Set<string>()

  for (const w of workers) {
    turnsUsed += w.turnsUsed
    totalHttp += w.httpRequests
    total2xx += w.http2xx
    for (const op of w.distinct2xxOps) allDistinct2xx.add(op)
    for (const c of w.confirmed) {
      confirmedCount += 1
      confirmedByOracle[c.oracle] = (confirmedByOracle[c.oracle] ?? 0) + 1
      if (areaOfOracle(c.oracle) !== 'authz_tenancy') {
        nonAuthzConfirmedCount += 1
      }
    }
  }

  return {
    workers,
    confirmedCount,
    nonAuthzConfirmedCount,
    confirmedByOracle,
    distinct2xxOps: allDistinct2xx.size,
    twoXxRate: totalHttp > 0 ? total2xx / totalHttp : 0,
    turnsUsed,
    spillDir,
  }
}

export type { KovoScanRuntime }
