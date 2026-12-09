/**
 * Live host binding of the `KovoScanRuntime` port (EXPERIMENT-HARNESS-ARCH b, closes Opus pre-merge review R1).
 *   - broker    — in-scope HTTP sender with a per-persona header / cookie / CSRF jar, bounded same-origin
 *                 redirect following (`redirect: 'manual'` per hop), and safe `> 2 MiB` truncation instead of
 *                 crashing on `EgressDeniedError('response_too_large')`; every exchange is recorded into a
 *                 run-scoped HMAC-signed `HostFactLog`, `CapturedWireVault`, and `LiveRoleDenialLedger`;
 *   - kernel    — the public confirmation-kernel facade (`createKernel().evaluateTerminalOracle`) for both
 *                 single-hop and v8 oracle families; the adapter never mints `confirmed: true` itself and only
 *                 forwards evidence refs recorded by this runtime's own fact log;
 *   - vault     — live vault templates (plus optional `--templates-json` seeds) + live role-denial pair count;
 *   - browser   — an injected Playwright-style page when attached, else an HTTP GET through the broker;
 *   - repo      — read-only, realpath-jailed slice reader + file lister (`null` in black-box runs);
 *   - llm       — real OpenRouter / OpenAI-compatible client (`responses` & `chat-completions`) backed by
 *                 `$KOVO_DATA_DIR` credentials, tracking exact `spendUsd`, enforcing `budgetUsd`, defaulting
 *                 `reasoning.effort` to `'medium'` (per-call overridable), omitting `max_output_tokens` /
 *                 `max_tokens` unless explicitly passed by the caller, bounded `429/5xx` retries, and
 *                 strictly single-stringified `tool_calls` arguments on turn 2+;
 *   - personas  — secret-free metadata for all configured authenticated personas plus `anonymous`;
 *   - telemetry — counter map, spend meter (including LLM spend), elapsed seconds.
 *   - oob       — `oobBroker` (a live `CanaryBroker`) binds real `oob_custody` prove custody, else fails closed.
 * The host owns disposal: `dispose()` clears every per-run store.
 */
import { isReplaySafeReadMethod } from '../core/http/method-semantics.ts'
import { randomBytes, randomUUID } from 'node:crypto'
import { readdir, readFile, realpath } from 'node:fs/promises'
import { isAbsolute, join, relative, resolve, sep } from 'node:path'
import type {
  ExploreScriptInput,
  ExploreScriptOutcome,
  KovoScanRuntime,
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeProveResult,
  RuntimeTranscriptPort,
  RuntimeWireTemplate,
} from '../core/ports/kovo-scan-runtime.ts'
import {
  EgressDeniedError,
  egressFetch,
  egressRawHttp1,
  resolveAndValidateHost,
} from '../boundary/egress/gateway.ts'
import {
  OriginBudgetBreaker,
  isWireTimeout,
  type OriginBudgetBreakerConfig,
  type OriginBudgetSnapshot,
} from '../boundary/transport/origin-budget-breaker.ts'
import { CSRF_HEADER_NAMES, CapturedWireVault } from '../engine/captured-wire-vault.ts'
import { LiveRoleDenialLedger } from '../engine/live-role-denial-ledger.ts'
import type { ProjectCodingSurfaceResult } from './coding-surface-projector.ts'
import type { CoverageSummary } from '../core/coverage/coverage-summary.ts'
import { wireTemplateIdentity } from '../core/coverage/obligation-priority.ts'
import type { ResponseExchange } from '../discovery/blackbox/response-frontier-extractor.ts'
import {
  createRuntimeCoverageBinding,
  type HostedRuntimeCoveragePort,
} from '../engine/runtime-coverage-binding.ts'
import {
  createRuntimeSandboxBinding,
  observeRuntimeShell,
  type RuntimeSandboxBinding,
  type RuntimeShellSession,
  type RuntimeWorkspaceSessions,
} from './kovo-scan-runtime-sandbox.ts'
import type { NextActionHarvestDeps } from './kovo-scan-next-action-harvest.ts'
import { createRuntimePremiseGapBridge } from './kovo-scan-runtime-premise-gap.ts'
import type { PremiseGapBridge } from '../engine/coding-swarm/prove-premise-gap.ts'
import {
  createRuntimeSurfaceBinding,
  type RuntimeSurfaceSpec,
} from './kovo-scan-runtime-surface.ts'
import { HostFactLog } from '../host-fact-log.ts'
import { isLocalModelEnvEnabled } from '../../domain.ts'
import { createKernel, type BoundKernel } from '../kernel/index.ts'
import { normalizeRole, resolvePersonaIdentity, roleRank } from '../oracle-invariants.ts'
import type { ImpactStep, RoleName } from '../oracle-invariants.ts'
import { redactExactValues, type NamedSecret } from '../redact.ts'
import {
  createFailoverLlmPort,
  readUpstreamErrorBody,
  resolveEnabledProfilesFromDataDir,
  runtimeLlmRetryCounters,
  upstreamProfileHttpError,
} from './kovo-scan-runtime-llm-pool.ts'
import { LlmBudgetExceededError, LlmUpstreamHttpError } from '../core/ports/kovo-scan-runtime.ts'
import { createRuntimeWebsocketSend } from './kovo-scan-runtime-ws.ts'
import {
  buildChatCompletionsPayload,
  buildResponsesPayload,
  normalizeToolCallArguments,
} from './kovo-scan-runtime-llm-wire.ts'
import {
  reasoningUnsupportedRetryBody,
  withReasoningCapability,
} from '../runtime/llm/reasoning-capability.ts'
import {
  createCodingProveHost,
  createSwarmRpcServer,
  oracleNotRoutableHint,
  resolveKernelVulnClass,
  resolveOracleRoute,
  type CodingProveHost,
  type CodingProveWsSend,
  type SwarmRpcBoardPort,
  type SwarmRpcServer,
} from '../verify/coding-prove/index.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../verify/coding-prove/persona-aliases.ts'
import {
  bindBrokerOobCustody,
  type ProveOobBroker,
} from '../verify/coding-prove/prove-oob-custody.ts'
import {
  hostedJarKey,
  hostedWireBodyOf,
  releaseHostedSessionJars,
  withHostedContentType,
} from './kovo-scan-runtime-wire-body.ts'
import {
  absorbPersonaSetCookies,
  refuseCredentialedLogout,
  type PersonaJarCustody,
} from './kovo-scan-runtime-session-custody.ts'

/** Response header carrying the host fact-log exchange id an engine passes back as `kernel.prove` evidence. */
export const RUNTIME_EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'
/** Response header set when an oversized (`> 2 MiB`) response body was safely truncated instead of throwing. */
export const RUNTIME_TRUNCATED_HEADER = 'x-kovo-truncated'

/** Static per-persona wire credentials (headers + cookies) and metadata (tenant + role). */
export interface RuntimePersonaWire {
  readonly headers?: Readonly<Record<string, string>>
  readonly cookies?: Readonly<Record<string, string>>
  readonly tenant?: string | null
  readonly role?: string | null
}

/** Secret-free persona descriptor exposed to engines on `rt.personas`. */
export interface RuntimePersonaSummary {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
}

/** The subset of a Playwright `Page` the browser port drives. */
export interface RuntimeBrowserPage {
  goto(url: string): Promise<{ status(): number } | null>
  title(): Promise<string>
  /** Rendered document HTML (Playwright `Page.content`); mined for coverage discovery edges when present. */
  content?(): Promise<string>
}

export type RuntimeReasoningEffort = 'low' | 'medium' | 'high'

export interface RuntimeLlmToolCall {
  readonly id: string
  readonly type: 'function'
  readonly function: {
    readonly name: string
    /** Strictly single-stringified JSON object string. */
    readonly arguments: string
  }
}

export interface RuntimeLlmMessage {
  readonly role: 'system' | 'user' | 'assistant' | 'tool'
  readonly content: string | null
  readonly name?: string
  readonly tool_call_id?: string
  readonly tool_calls?: readonly RuntimeLlmToolCall[]
}

export interface RuntimeLlmToolDef {
  readonly type: 'function'
  readonly function: {
    readonly name: string
    readonly description: string
    readonly parameters: Readonly<Record<string, unknown>>
  }
}

export interface RuntimeLlmRequest {
  readonly messages: readonly RuntimeLlmMessage[]
  readonly tools?: readonly RuntimeLlmToolDef[]
  readonly toolChoice?: 'auto' | 'none' | 'required'
  readonly temperature?: number
  readonly maxOutputTokens?: number
  /** Defaults to `'medium'` (matching `defaultThinkingForRole('tactical')`); callers may request `'low'` or `'high'`. */
  readonly reasoningEffort?: RuntimeReasoningEffort
}

export interface RuntimeLlmUsage {
  readonly inputTokens: number
  readonly cachedInputTokens: number
  readonly outputTokens: number
  readonly costUsd: number
}

export interface RuntimeLlmResponse {
  readonly text: string
  readonly toolCalls: readonly RuntimeLlmToolCall[]
  readonly finishReason: string | null
  readonly usage: RuntimeLlmUsage
  readonly model: string
}

export interface RuntimeLlmPort {
  readonly model: string
  complete(req: RuntimeLlmRequest): Promise<RuntimeLlmResponse>
  calls(): number
  spendUsd(): number
}

export interface RuntimeLlmProfileConfig {
  /** Operator-facing profile name, used only to label upstream failures (falls back to `model`). */
  readonly name?: string
  readonly endpoint: string
  readonly model: string
  readonly protocol: 'responses' | 'chat-completions'
  readonly apiKey: string
  readonly inputCostPerMtok: number
  readonly cachedInputCostPerMtok: number
  readonly outputCostPerMtok: number
  readonly reasoningEffort?: RuntimeReasoningEffort
}

export { LlmBudgetExceededError }

export { resolveEnabledProfilesFromDataDir } from './kovo-scan-runtime-llm-pool.ts'
export { normalizeToolCallArguments } from './kovo-scan-runtime-llm-wire.ts'

export interface HostedRepoPort {
  readonly rootDir: string
  readSlice(relPath: string, startLine: number, endLine: number): Promise<string>
  listFiles(prefix?: string): Promise<readonly string[]>
}

/** The run's canary broker (a real `CanaryBroker` satisfies it); `unsubscribeRun` evicts this run on `dispose()`. */
export interface RuntimeOobBroker extends ProveOobBroker {
  unsubscribeRun(runId: string): unknown
}

export interface KovoScanRuntimeOptions {
  /** In-scope target URL; the broker refuses origins outside `allowedOrigins` (fail-closed). */
  readonly target: string
  /** Optional additional in-scope origins (defaults to `[new URL(target).origin]`). */
  readonly allowedOrigins?: readonly string[]
  /** Optional pre-built multi-origin budget + tarpit quarantine breaker. */
  readonly originBudgetBreaker?: OriginBudgetBreaker
  /** Optional configuration when instantiating a runtime-owned `OriginBudgetBreaker`. */
  readonly originBudgetConfig?: OriginBudgetBreakerConfig
  readonly runId?: string
  readonly personas?: Readonly<Record<string, RuntimePersonaWire>>
  readonly fetchImpl?: typeof fetch
  /** Per-persona headless page; personas without one fall back to an HTTP GET through the broker. */
  readonly browserPages?: Readonly<Record<string, RuntimeBrowserPage>>
  /** Repository root for white-box runs; `null` / absent => black-box (`repo: null`). */
  readonly repoDir?: string | null
  /**
   * Live worker session backing `sandbox.execBash` exclusively through `WorkerSession.shellExec` (session
   * `shell_exec`); absent => no `sandbox` port (white-box hosted runners open a worker session over `repoDir`).
   * A session without `shellExec` fails fast at construction.
   */
  readonly shellSession?: RuntimeShellSession
  /** Dedicated scratch-mounted worker sessions backing `openWorkspace` (one sticky container per swarm worker). */
  readonly workspaceSessions?: RuntimeWorkspaceSessions
  /** Optional pre-harvested surface directory path. */
  readonly surfaceDir?: string | null
  /** Optional durable transcript sink. */
  readonly transcript?: RuntimeTranscriptPort
  /** Optional per-round timeout in ms for `CodingProveHost` (minimum 30_000 ms default). */
  readonly proveRoundTimeoutMs?: number
  /** Optional Unix-domain socket path for lifecycle-managed `SwarmRpcServer`. */
  readonly rpcSocketPath?: string
  /** Per-worker bearer tokens required when `rpcSocketPath` is set. */
  readonly rpcWorkerTokens?: Readonly<Record<string, string>>
  /** Optional board port exposed through `SwarmRpcServer`. */
  readonly boardPort?: SwarmRpcBoardPort
  /** Optional wire templates loaded from `--templates-json` to seed `vault.listTemplates()`. */
  readonly seedTemplates?: readonly RuntimeWireTemplate[]
  /** Hard USD budget enforced by the LLM port (optional). */
  readonly budgetUsd?: number
  /** Direct LLM port override (primarily for hermetic tests). */
  readonly llm?: RuntimeLlmPort | null
  /** Explicit LLM profile configuration (endpoint, model, protocol, API key, pricing). */
  readonly llmConfig?: RuntimeLlmProfileConfig | null
  /** Kovo data directory containing `kovo.sqlite` + `credentials/` for OpenRouter profile lookup. */
  readonly dataDir?: string | null
  /** Optional name/model/endpoint filter over the `dataDir` priority pool (default: every enabled profile). */
  readonly profileFilter?: string
  /** Injectable fetch implementation for the OpenRouter LLM client (for unit tests). */
  readonly llmFetchImpl?: typeof fetch
  /** Injectable sleep implementation for bounded 429/5xx retry tests. */
  readonly llmSleepMs?: (ms: number) => Promise<void>
  /** Host LLM spend meter in USD; added to adapter-tracked LLM spend. */
  readonly spendMeter?: () => number
  readonly nowMs?: () => number
  /** Prior `rt.coverage.exportSnapshot()` (untrusted JSON) to resume the open coverage frontier (`--resume-run`). */
  readonly coverageResume?: unknown
  /** Live canary broker backing `oob_custody` rounds; absent => OOB rounds settle `verify_backend_unavailable`. */
  readonly oobBroker?: RuntimeOobBroker
}

export interface HostedKovoScanRuntime extends KovoScanRuntime {
  readonly runId: string
  readonly allowedOrigins: readonly string[]
  readonly personas: readonly RuntimePersonaSummary[]
  readonly llm: RuntimeLlmPort | null
  readonly repo: HostedRepoPort | null
  /** Sticky per-worker workspace (`/kovo-scratch` mounted) when `workspaceSessions` is bound. */
  openWorkspace?: RuntimeSandboxBinding['fields']['openWorkspace']
  /** Project the secret-free `/surface/` directory through this runtime's broker; `surface.read()` then serves it. */
  projectSurface(spec: RuntimeSurfaceSpec): Promise<ProjectCodingSurfaceResult>
  readonly rpcServer: SwarmRpcServer | null
  readonly kernel: KovoScanRuntime['kernel'] & {
    listOracles(): readonly string[]
    runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome>
    runExploreScript(input: ExploreScriptInput): Promise<ExploreScriptOutcome>
  }
  /** Host-owned earned-completion ledger + quiescence barrier (C39), fed passively by every host port. */
  readonly coverage: HostedRuntimeCoveragePort
  getCoverageSummary(): CoverageSummary
  originBudgetSnapshot(): readonly OriginBudgetSnapshot[]
  counters(): Readonly<Record<string, number>>
  dispose(): void
}

const TITLE_RE = /<title[^>]*>([^<]*)<\/title>/i
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024
const REDIRECT_HOP_DEPTH = 5
const LLM_RETRY_DEPTH = 3
const LLM_RETRY_BASE_MS = 400
const LLM_RETRY_MAX_MS = 8_000
const LLM_TIMEOUT_MS = 90_000
const REPO_SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  'tmp',
  'vendor',
])
const REPO_TEXT_EXT_RE =
  /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs|rb|py|go|java|kt|php|rs|cs|erb|ejs|hbs|njk|twig|jinja2?|html|sql|graphql|gql|yaml|yml|json)$/i

function headersToRecord(h: Headers): Record<string, string> {
  const out: Record<string, string> = {}
  h.forEach((v, k) => {
    if (k !== 'set-cookie') out[k] = v
  })
  return out
}

function incomingHeadersToRecord(
  h: Readonly<Record<string, string | string[] | undefined>>,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(h)) {
    const lower = k.toLowerCase()
    if (lower === 'set-cookie' || v === undefined) continue
    out[lower] = Array.isArray(v) ? v.join(', ') : v
  }
  return out
}

function cookieHeader(jar: ReadonlyMap<string, string>): string | null {
  return jar.size === 0 ? null : [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
}

function inferPrivilege(persona: string, explicitRole?: string | null): RoleName | null {
  if (explicitRole) return normalizeRole(explicitRole)
  if (persona === 'anonymous') return null
  return resolvePersonaIdentity({ handle: persona, roleLabel: persona }).role
}

function inferTenant(persona: string, explicitTenant?: string | null): string | null {
  if (explicitTenant !== undefined) return explicitTenant
  if (persona === 'anonymous') return null
  return resolvePersonaIdentity({ handle: persona, roleLabel: persona }).tenant
}

function truncateUtf8(body: string, maxBytes: number): { text: string; truncated: boolean } {
  const buf = Buffer.from(body, 'utf8')
  if (buf.byteLength <= maxBytes) return { text: body, truncated: false }
  return { text: buf.subarray(0, maxBytes).toString('utf8'), truncated: true }
}

/** Read lines `start..end` (1-based, inclusive) of a file inside `rootDir`; `null` when it resolves outside. */
async function readJailedSlice(rootDir: string, relPath: string, start: number, end: number) {
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1 || end < start) {
    throw new RangeError(`repo.readSlice needs 1-based start <= end (got ${start}..${end})`)
  }
  const root = await realpath(resolve(rootDir))
  const abs = await realpath(resolve(root, relPath))
  const rel = relative(root, abs)
  if (rel.startsWith('..') || isAbsolute(rel)) return null
  return (await readFile(abs, 'utf8'))
    .split('\n')
    .slice(start - 1, end)
    .join('\n')
}

async function listJailedFiles(rootDir: string, prefix?: string): Promise<string[]> {
  const root = await realpath(resolve(rootDir))
  const startAbs = prefix ? resolve(root, prefix) : root
  const resolvedStart = await realpath(startAbs).catch(() => null)
  if (!resolvedStart) return []
  const startRel = relative(root, resolvedStart)
  if (startRel.startsWith('..') || isAbsolute(startRel)) return []
  const out: string[] = []
  const walk = async (dir: string): Promise<void> => {
    const entries = await readdir(dir, { withFileTypes: true }).catch(() => [])
    for (const ent of entries) {
      if (REPO_SKIP_DIRS.has(ent.name)) continue
      const full = join(dir, ent.name)
      if (ent.isDirectory()) {
        await walk(full)
      } else if (ent.isFile() && REPO_TEXT_EXT_RE.test(ent.name)) {
        const rel = relative(root, full).split(sep).join('/')
        if (!rel.startsWith('..') && !isAbsolute(rel)) out.push(rel)
      }
    }
  }
  await walk(resolvedStart)
  return out.sort()
}

// ---------------------------------------------------------------------------
// OpenRouter / OpenAI-compatible LLM port
// ---------------------------------------------------------------------------

function computeUsageUsd(
  config: RuntimeLlmProfileConfig,
  usageRaw: Record<string, unknown> | undefined,
): RuntimeLlmUsage {
  const inputTokens = Number(usageRaw?.input_tokens ?? usageRaw?.prompt_tokens ?? 0) || 0
  const outputTokens = Number(usageRaw?.output_tokens ?? usageRaw?.completion_tokens ?? 0) || 0
  const inputDetails = (usageRaw?.input_tokens_details ?? usageRaw?.prompt_tokens_details) as
    | Record<string, unknown>
    | undefined
  const cachedInputTokens = Number(inputDetails?.cached_tokens ?? 0) || 0
  const uncachedInput = Math.max(0, inputTokens - cachedInputTokens)
  const providerCost = usageRaw?.cost
  const computedCost =
    (uncachedInput * config.inputCostPerMtok +
      cachedInputTokens * config.cachedInputCostPerMtok +
      outputTokens * config.outputCostPerMtok) /
    1_000_000
  const costUsd =
    typeof providerCost === 'number' && Number.isFinite(providerCost) && providerCost >= 0
      ? providerCost
      : computedCost
  return { inputTokens, cachedInputTokens, outputTokens, costUsd }
}

function parseResponsesBody(
  config: RuntimeLlmProfileConfig,
  body: Record<string, unknown>,
): RuntimeLlmResponse {
  const output = Array.isArray(body.output) ? body.output : []
  const textParts: string[] = []
  const toolCalls: RuntimeLlmToolCall[] = []
  for (const item of output) {
    if (!item || typeof item !== 'object') continue
    const rec = item as Record<string, unknown>
    if (rec.type === 'function_call') {
      toolCalls.push({
        id: String(rec.call_id ?? rec.id ?? `call_${toolCalls.length + 1}`),
        type: 'function',
        function: {
          name: String(rec.name ?? ''),
          arguments: normalizeToolCallArguments(rec.arguments),
        },
      })
    } else if (rec.type === 'message' && Array.isArray(rec.content)) {
      for (const part of rec.content) {
        if (!part || typeof part !== 'object') continue
        const p = part as Record<string, unknown>
        if (typeof p.text === 'string') textParts.push(p.text)
      }
    }
  }
  if (textParts.length === 0 && typeof body.output_text === 'string')
    textParts.push(body.output_text)
  return {
    text: textParts.join('\n').trim(),
    toolCalls,
    finishReason: typeof body.status === 'string' ? body.status : null,
    usage: computeUsageUsd(config, body.usage as Record<string, unknown> | undefined),
    model: typeof body.model === 'string' ? body.model : config.model,
  }
}

function parseChatCompletionsBody(
  config: RuntimeLlmProfileConfig,
  body: Record<string, unknown>,
): RuntimeLlmResponse {
  const choices = Array.isArray(body.choices) ? body.choices : []
  const first = (choices[0] ?? {}) as Record<string, unknown>
  const message = (first.message ?? {}) as Record<string, unknown>
  const rawCalls = Array.isArray(message.tool_calls) ? message.tool_calls : []
  const toolCalls: RuntimeLlmToolCall[] = rawCalls.map((c, idx) => {
    const rec = (c ?? {}) as Record<string, unknown>
    const fn = (rec.function ?? {}) as Record<string, unknown>
    return {
      id: String(rec.id ?? `call_${idx + 1}`),
      type: 'function',
      function: {
        name: String(fn.name ?? ''),
        arguments: normalizeToolCallArguments(fn.arguments),
      },
    }
  })
  return {
    text: typeof message.content === 'string' ? message.content.trim() : '',
    toolCalls,
    finishReason: typeof first.finish_reason === 'string' ? first.finish_reason : null,
    usage: computeUsageUsd(config, body.usage as Record<string, unknown> | undefined),
    model: typeof body.model === 'string' ? body.model : config.model,
  }
}

function parseRetryAfterMs(headerVal: string | null, attempt: number): number {
  if (headerVal) {
    const secs = Number(headerVal)
    if (Number.isFinite(secs) && secs >= 0) {
      return Math.min(LLM_RETRY_MAX_MS, Math.max(LLM_RETRY_BASE_MS, Math.round(secs * 1000)))
    }
  }
  return Math.min(LLM_RETRY_MAX_MS, LLM_RETRY_BASE_MS * 2 ** attempt)
}

export function createOpenRouterLlmPort(
  config: RuntimeLlmProfileConfig,
  opts: {
    readonly budgetUsd?: number
    readonly fetchImpl?: typeof fetch
    readonly sleepMs?: (ms: number) => Promise<void>
    readonly onCall?: (usage: RuntimeLlmUsage) => void
    /** One retried attempt: the failing status (0 = transport) and the backoff ms slept before the retry. */
    readonly onRetry?: (status: number, attempt: number, waitMs: number) => void
    readonly onBudgetExhausted?: () => void
  } = {},
): RuntimeLlmPort {
  const endpointBase = config.endpoint.replace(/\/+$/, '')
  const endpointUrl =
    config.protocol === 'responses'
      ? `${endpointBase}/responses`
      : `${endpointBase}/chat/completions`
  const endpointOrigin = new URL(endpointUrl).origin
  const llmFetch: typeof fetch =
    opts.fetchImpl ??
    ((input, init) =>
      egressFetch(input instanceof Request ? input.url : input, init, {
        allowedOrigins: [endpointOrigin],
        // Same operator loopback-model opt-in as runtime/llm/provider.ts (KOVO_ALLOW_LOCAL_MODEL / KOVO_OFFLINE).
        allowedLoopbackOnlyHosts: isLocalModelEnvEnabled() ? ['127.0.0.1', 'localhost'] : undefined,
        followRedirects: false,
        timeoutMs: LLM_TIMEOUT_MS,
      }))
  const sleep = opts.sleepMs ?? ((ms: number) => new Promise<void>(done => setTimeout(done, ms)))
  let callCount = 0
  let totalSpendUsd = 0

  return {
    model: config.model,
    calls: () => callCount,
    spendUsd: () => totalSpendUsd,
    async complete(req: RuntimeLlmRequest): Promise<RuntimeLlmResponse> {
      if (opts.budgetUsd !== undefined && totalSpendUsd >= opts.budgetUsd) {
        opts.onBudgetExhausted?.()
        throw new LlmBudgetExceededError(totalSpendUsd, opts.budgetUsd)
      }
      const payload =
        config.protocol === 'responses'
          ? buildResponsesPayload(config, req)
          : buildChatCompletionsPayload(config, req)
      const headers: Record<string, string> = {
        authorization: `Bearer ${config.apiKey}`,
        'content-type': 'application/json',
        'http-referer': 'https://kovo.sh',
        'x-title': 'Kovo Defensive Scanner',
      }
      // Shared (endpoint, model) reasoning-capability cache: known non-reasoning pairs are stripped pre-egress.
      let body = withReasoningCapability(config, JSON.stringify(payload))
      let lastErr: Error | null = null
      for (let attempt = 0; attempt <= LLM_RETRY_DEPTH; attempt += 1) {
        let res: Response
        try {
          res = await llmFetch(endpointUrl, {
            method: 'POST',
            headers,
            body,
            redirect: 'manual',
          })
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err)
          lastErr = new LlmUpstreamHttpError(0, `LLM transport failure: ${msg}`)
          if (attempt < LLM_RETRY_DEPTH) {
            const waitMs = parseRetryAfterMs(null, attempt)
            opts.onRetry?.(0, attempt + 1, waitMs)
            await sleep(waitMs)
            continue
          }
          throw lastErr
        }
        if (res.status === 429 || (res.status >= 500 && res.status <= 599)) {
          if (attempt < LLM_RETRY_DEPTH) {
            await res.body?.cancel()
            const waitMs = parseRetryAfterMs(res.headers.get('retry-after'), attempt)
            opts.onRetry?.(res.status, attempt + 1, waitMs)
            await sleep(waitMs)
            continue
          }
          throw await upstreamProfileHttpError(config, res, 'returned')
        }
        if (!res.ok) {
          const errText = await readUpstreamErrorBody(res)
          // Self-bounding: a stripped body carries no reasoning knobs, so it can never re-enter this branch.
          const stripped = reasoningUnsupportedRetryBody(config, body, res.status, errText)
          if (stripped !== null) {
            body = stripped
            opts.onRetry?.(res.status, attempt + 1, 0)
            attempt -= 1
            continue
          }
          throw await upstreamProfileHttpError(config, res, 'rejected request with', errText)
        }
        const parsed = (await res.json()) as Record<string, unknown>
        const out =
          config.protocol === 'responses'
            ? parseResponsesBody(config, parsed)
            : parseChatCompletionsBody(config, parsed)
        callCount += 1
        totalSpendUsd += out.usage.costUsd
        opts.onCall?.(out.usage)
        return out
      }
      throw lastErr ?? new Error('LLM request failed after retries')
    },
  }
}

// ---------------------------------------------------------------------------
// Single-hop proof receipt derivation from HostFactLog (never mints verdicts)
// ---------------------------------------------------------------------------

const AUTHZ_SINGLE_HOP_ORACLES = new Set(['bola', 'idor', 'bfla', 'authorization'])
/** Authz oracles incl. every tenancy / RBAC route alias (`cross_tenant_write`, ...) — fail closed on clean twins. */
function isAuthzSingleHopOracle(oracle: string): boolean {
  const settlement = resolveOracleRoute(oracle)?.settlement
  return (
    AUTHZ_SINGLE_HOP_ORACLES.has(oracle.toLowerCase()) ||
    settlement === 'tenancy' ||
    settlement === 'intra_tenant_rbac'
  )
}

function buildSingleHopProof(
  factLog: HostFactLog,
  origin: string,
  input: {
    readonly oracle: string
    readonly hypothesis: string
    readonly opId?: string
    readonly evidenceRefs: readonly string[]
  },
): {
  receipt: Record<string, unknown>
  armOverrides: Map<string, ImpactStep['arm']>
  attackerPersonas: string[]
} {
  const facts = factLog.orderedExchanges(input.evidenceRefs)
  const first = facts[0]
  const isStatus2xx = (s: number | null): boolean => s !== null && s >= 200 && s < 300
  const last2xx = [...facts].reverse().find(f => isStatus2xx(f.status)) ?? first
  const armOverrides = new Map<string, ImpactStep['arm']>()
  const okTenants = [
    ...new Set(facts.filter(f => isStatus2xx(f.status) && f.actorTenant).map(f => f.actorTenant!)),
  ]
  const resourceTenant = okTenants[0] ?? undefined
  const highRank = roleRank('admin') ?? 2
  const hasHighPrivControl = facts.some(
    f =>
      isStatus2xx(f.status) &&
      (roleRank(f.actorPrivilege) ?? -1) >= highRank &&
      (!resourceTenant || f.actorTenant === resourceTenant),
  )
  const attackerPersonas = new Set<string>()
  let hasProbe = false
  for (const f of facts) {
    const isAnon = !f.actor || f.actor === 'anonymous'
    if (isAnon) {
      armOverrides.set(f.exchangeId, 'control')
      continue
    }
    // Cross-tenant actor is ALWAYS the probe arm (even when it received 403/401 on a clean twin).
    if (resourceTenant && f.actorTenant && f.actorTenant !== resourceTenant) {
      armOverrides.set(f.exchangeId, 'probe')
      attackerPersonas.add(f.actor)
      hasProbe = true
      continue
    }
    // Lower-privilege actor in the same tenant is ALWAYS the probe arm when a privileged control exists.
    const actorRank = roleRank(f.actorPrivilege)
    if (hasHighPrivControl && actorRank !== null && actorRank < highRank) {
      armOverrides.set(f.exchangeId, 'probe')
      attackerPersonas.add(f.actor)
      hasProbe = true
      continue
    }
    armOverrides.set(f.exchangeId, 'control')
  }
  // Never promote an authorized control actor into a probe on authz oracles (fail closed on clean twins).
  if (!hasProbe && last2xx && !isAuthzSingleHopOracle(input.oracle)) {
    armOverrides.set(last2xx.exchangeId, 'probe')
    if (last2xx.actor && last2xx.actor !== 'anonymous') attackerPersonas.add(last2xx.actor)
  }
  return {
    receipt: {
      vulnClass: input.oracle,
      target: {
        origin,
        ...(last2xx?.method ? { method: last2xx.method } : {}),
        ...(last2xx?.pathAndQuery ? { pathAndQuery: last2xx.pathAndQuery } : {}),
      },
      exchangeIds: [...input.evidenceRefs],
      claimedDelta: input.hypothesis || `Verified ${input.oracle} on ${input.opId ?? origin}`,
      ...(resourceTenant ? { resourceTenant } : {}),
    },
    armOverrides,
    attackerPersonas: [...attackerPersonas],
  }
}

// ---------------------------------------------------------------------------
// Hosted KovoScanRuntime factory
// ---------------------------------------------------------------------------

/**
 * Fail closed on unconfigured personas: only configured run personas, or an explicit unauthenticated
 * alias (canonicalised to `anonymous`), may go on the wire. An unknown id is never sent uncredentialed
 * while being recorded as an authenticated actor with label-inferred tenant/privilege.
 */
function resolveConfiguredPersona(
  personasMap: Readonly<Record<string, RuntimePersonaWire>>,
  persona: string,
  bump: (name: string, delta?: number) => void,
): string {
  if (Object.hasOwn(personasMap, persona)) return persona
  const canonical = canonicalPersonaId(persona)
  if (canonical === ANONYMOUS_PERSONA) return canonical
  bump('broker.unknown_persona_refused')
  const valid = [...new Set([...Object.keys(personasMap), ANONYMOUS_PERSONA])].sort()
  throw new Error(
    `unknown_persona: broker refused persona "${persona}" (not a configured run persona; valid: ${valid.join(', ')})`,
  )
}

function buildPersonaSummaries(
  personasMap: Readonly<Record<string, RuntimePersonaWire>>,
): readonly RuntimePersonaSummary[] {
  const list: RuntimePersonaSummary[] = Object.entries(personasMap).map(([id, wire]) => ({
    id,
    tenant: inferTenant(id, wire.tenant),
    role: inferPrivilege(id, wire.role) ?? wire.role ?? null,
    authenticated:
      Boolean(wire.headers && Object.keys(wire.headers).length > 0) ||
      Boolean(wire.cookies && Object.keys(wire.cookies).length > 0),
  }))
  if (!list.some(p => p.id === 'anonymous')) {
    list.push({
      id: 'anonymous',
      tenant: null,
      role: null,
      authenticated: false,
    })
  }
  return Object.freeze(list)
}

function resolveRuntimeLlm(
  opts: KovoScanRuntimeOptions,
  bump: (name: string, delta?: number) => void,
): RuntimeLlmPort | null {
  if (opts.llm !== undefined) return opts.llm
  const pool = opts.llmConfig
    ? [opts.llmConfig]
    : opts.dataDir
      ? resolveEnabledProfilesFromDataDir(opts.dataDir, opts.profileFilter)
      : []
  if (pool.length === 0) return null
  const budgetUsd = opts.budgetUsd
  const retryCounters = runtimeLlmRetryCounters(bump)
  return createFailoverLlmPort(
    pool,
    config =>
      createOpenRouterLlmPort(config, {
        ...(opts.llmFetchImpl ? { fetchImpl: opts.llmFetchImpl } : {}),
        ...(opts.llmSleepMs ? { sleepMs: opts.llmSleepMs } : {}),
        onCall: usage => {
          bump('llm.calls')
          bump('llm.input_tokens', usage.inputTokens)
          bump('llm.cached_input_tokens', usage.cachedInputTokens)
          bump('llm.output_tokens', usage.outputTokens)
        },
        onRetry: retryCounters.onRetry,
      }),
    {
      ...(opts.nowMs ? { nowMs: opts.nowMs } : {}),
      onFailover: retryCounters.onFailover,
      beforeCall: spendUsd => {
        if (budgetUsd === undefined || spendUsd < budgetUsd) return
        bump('llm.budget_exhausted')
        throw new LlmBudgetExceededError(spendUsd, budgetUsd)
      },
    },
  )
}

async function executeSingleHop(params: {
  readonly fetchImpl: typeof fetch
  readonly usingDefaultEgress: boolean
  readonly egressPolicy: {
    readonly allowedOrigins: string[]
    readonly allowedPrivateHosts: string[]
    readonly followRedirects: false
    readonly maxResponseBytes: number
  }
  readonly url: URL
  readonly method: string
  readonly headers: Record<string, string>
  readonly body: string | Buffer | undefined
  readonly signal?: AbortSignal
}): Promise<{
  status: number
  respHeaders: Record<string, string>
  setCookies: string[]
  body: string
  truncated: boolean
}> {
  const { fetchImpl, usingDefaultEgress, egressPolicy, url, method, headers, body, signal } = params
  try {
    const res = await fetchImpl(url, {
      method,
      headers,
      // In-memory bytes go out verbatim (an owned `ArrayBuffer` view, as `fetch` requires).
      body: typeof body === 'string' || body === undefined ? body : new Uint8Array(body),
      redirect: 'manual',
      ...(signal ? { signal } : {}),
    })
    const rawBody = await res.text()
    const { text, truncated } = truncateUtf8(rawBody, MAX_RESPONSE_BYTES)
    const respHeaders = headersToRecord(res.headers)
    if (truncated) respHeaders[RUNTIME_TRUNCATED_HEADER] = '1'
    return {
      status: res.status,
      respHeaders,
      setCookies: res.headers.getSetCookie(),
      body: text,
      truncated,
    }
  } catch (err) {
    if (err instanceof EgressDeniedError && err.code === 'response_too_large') {
      if (usingDefaultEgress) {
        // The request already reached the target and its status was never observed: only a replay-safe read is
        // re-sent; a write fails closed (never sent twice, never given a fabricated status).
        if (!isReplaySafeReadMethod(method)) throw err
        const validated = await resolveAndValidateHost(url.href, egressPolicy, method)
        const raw = await egressRawHttp1(validated.url, validated.addresses[0]!, {
          method,
          headers,
          body,
          readBody: true,
          maxBodyBytes: MAX_RESPONSE_BYTES,
        })
        const respHeaders = incomingHeadersToRecord(raw.headers)
        respHeaders[RUNTIME_TRUNCATED_HEADER] = 'response_too_large'
        const rawSetCookie = raw.headers['set-cookie']
        const setCookies = Array.isArray(rawSetCookie)
          ? rawSetCookie
          : rawSetCookie
            ? [rawSetCookie]
            : []
        return {
          status: raw.status,
          respHeaders,
          setCookies,
          body: raw.body,
          truncated: true,
        }
      }
      return {
        status: 200,
        respHeaders: { [RUNTIME_TRUNCATED_HEADER]: 'response_too_large' },
        setCookies: [],
        body: '',
        truncated: true,
      }
    }
    throw err
  }
}

function createRuntimeRepoPort(
  repoDir: string | null,
  bump: (name: string, delta?: number) => void,
  onRead: (relPath: string) => void,
): HostedRepoPort | null {
  if (repoDir === null) return null
  return {
    rootDir: resolve(repoDir),
    readSlice: async (relPath, startLine, endLine) => {
      const slice = await readJailedSlice(repoDir, relPath, startLine, endLine).catch(err => {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
        bump('repo.not_found')
        // Stable `code` + repo-relative message: never leak the host's absolute repo path to engines.
        throw Object.assign(new Error(`repo.readSlice: no such file: ${relPath}`), {
          code: 'ENOENT',
        })
      })
      bump(slice === null ? 'repo.jail_refused' : 'repo.slices_read')
      if (slice === null)
        throw new Error(`repo.readSlice refused path outside the jail: ${relPath}`)
      onRead(relPath)
      return slice
    },
    listFiles: async (prefix?: string) => {
      bump('repo.list_files')
      return listJailedFiles(repoDir, prefix)
    },
  }
}

function createRuntimeKernelPort(deps: {
  readonly runId: string
  readonly origin: string
  readonly factLog: HostFactLog
  readonly recordedIds: ReadonlySet<string>
  readonly kernel: BoundKernel
  readonly proveHost: CodingProveHost
  /** Shared white-box premise-gap bridge (seam parity): AuthZ premise gaps re-settle via Mode-A `verifyFinding`. */
  readonly premiseGaps: PremiseGapBridge
  /** Coverage tap on the FINAL script verdict (after premise-gap re-settlement). */
  readonly onOutcome: (outcome: ProofScriptOutcome, probeExchangeId: string | null) => void
  readonly bump: (name: string, delta?: number) => void
}): HostedKovoScanRuntime['kernel'] {
  const { runId, origin, factLog, recordedIds, kernel, proveHost, premiseGaps, bump } = deps
  const reject = (oracle: string, reasonCode: string, hint?: string): RuntimeProveResult => {
    bump(`kernel.rejected.${reasonCode}`)
    // `hint` rides along to the engine (JSON) so a misrouted oracle is recoverable in one turn.
    return { confirmed: false, oracle, reasonCode, ...(hint !== undefined ? { hint } : {}) }
  }
  return {
    listOracles: () => proveHost.listOracles(),
    runProofScript: async input => {
      bump('kernel.prove_calls')
      // The host settles directly, bypassing the public prove() counter path.
      const { outcome: hostOutcome, probeExchangeId } =
        await proveHost.runProofScriptDecisive(input)
      const outcome = (await premiseGaps.settle(input, hostOutcome, probeExchangeId)) ?? hostOutcome
      deps.onOutcome(outcome, probeExchangeId)
      bump(
        outcome.confirmed
          ? 'kernel.confirmed'
          : `kernel.rejected.${outcome.reasonCode ?? 'kernel_rejected'}`,
      )
      return outcome
    },
    // Zero-custody explore round (`kovo.round === 0`): never settles, never reaches the kernel or a finding.
    runExploreScript: input => proveHost.runExploreScript(input),
    async prove(input) {
      bump('kernel.prove_calls')
      if (typeof input?.oracle !== 'string' || input.oracle.trim().length === 0) {
        return reject(String(input?.oracle), 'invalid_args', oracleNotRoutableHint(input?.oracle))
      }
      const v8Family = kernel.terminalOracles
        .listRegisteredV8Families()
        .find(f => f === input.oracle)
      // ORACLE_ROUTES: canonical names / aliases fall back to their route's kernel vulnClass.
      const vulnClass =
        v8Family === undefined
          ? resolveKernelVulnClass(
              input.oracle,
              vc => kernel.terminalOracles.resolveOracleSpec({ vulnClass: vc }) !== null,
            )
          : null
      if (v8Family === undefined && vulnClass === null) {
        return reject(input.oracle, 'oracle_not_routable', oracleNotRoutableHint(input.oracle))
      }
      // Canonical oracle id (never the caller's alias / case / whitespace spelling): every alias of one route
      // reports the route's canonical name, so one evidence set can never surface under two oracle names.
      const oracle =
        v8Family ?? resolveOracleRoute(input.oracle)?.canonical ?? input.oracle.trim().toLowerCase()
      const refs = [...new Set(input.evidenceRefs)]
      if (refs.length === 0 || refs.some(r => !recordedIds.has(r))) {
        return reject(oracle, 'evidence_not_in_fact_log')
      }
      const res =
        v8Family !== undefined
          ? kernel.evaluateTerminalOracle(
              factLog,
              {
                kind: 'v8_family',
                family: v8Family,
                rawInput: {
                  hypothesis: input.hypothesis,
                  opId: input.opId ?? null,
                  exchangeIds: refs,
                },
              },
              { runId, allowedExchangeIds: new Set(refs) },
            )
          : (() => {
              const { receipt, armOverrides, attackerPersonas } = buildSingleHopProof(
                factLog,
                origin,
                {
                  ...input,
                  oracle: vulnClass ?? input.oracle,
                  evidenceRefs: refs,
                },
              )
              return kernel.evaluateTerminalOracle(
                factLog,
                { kind: 'single_hop', receipt, armOverrides },
                {
                  runId,
                  allowedExchangeIds: new Set(refs),
                  ...(attackerPersonas.length > 0 ? { attackerPersonas } : {}),
                },
              )
            })()
      if (!res.confirmed) return reject(oracle, res.reason || 'kernel_rejected')
      bump('kernel.confirmed')
      // Canonical receipt id: reordered evidence for the same verdict maps to one id.
      const receiptId = `${runId}:${[...refs].sort().join('+')}`
      // Relay the kernel's own verdict; the adapter never mints a constant confirmation.
      return {
        confirmed: res.confirmed,
        oracle,
        reasonCode: res.reason,
        receiptId,
      }
    },
  }
}

function collectCredentialNeedles(
  personasMap: Readonly<Record<string, RuntimePersonaWire>>,
): string[] {
  const needles = new Set<string>()
  for (const wire of Object.values(personasMap)) {
    for (const val of Object.values(wire.cookies ?? {})) {
      if (val.length >= 4) needles.add(val)
    }
    for (const [name, val] of Object.entries(wire.headers ?? {})) {
      const lower = name.toLowerCase()
      if (
        val.length >= 4 &&
        (lower === 'authorization' ||
          lower === 'cookie' ||
          lower.includes('token') ||
          lower.includes('key') ||
          lower.includes('secret'))
      ) {
        needles.add(val)
        // Production broker parity: the bare credential (auth scheme stripped) and each `Cookie` pair's value are
        // needles too, so a target echoing only the token / one cookie value never leaks the persona credential.
        const bare = /^[A-Za-z][\w-]*\s+(\S+)\s*$/.exec(val)?.[1]
        if (lower !== 'cookie' && bare !== undefined && bare.length >= 4) needles.add(bare)
        if (lower === 'cookie') {
          for (const pair of val.split(';')) {
            const v = pair.slice(pair.indexOf('=') + 1).trim()
            if (pair.includes('=') && v.length >= 4) needles.add(v)
          }
        }
      }
    }
  }
  return [...needles]
}

/**
 * The engine-facing response view: exact-value scrub of the configured persona credentials only (production seam
 * `projectExactScrubbedWireView` parity), so target-returned CSRF tokens, JWTs and cookies stay readable.
 */
function personaSecretScrubber(
  personasMap: Readonly<Record<string, RuntimePersonaWire>>,
): (res: RuntimeHttpResponse) => RuntimeHttpResponse {
  const secrets: NamedSecret[] = collectCredentialNeedles(personasMap).map(value => ({
    value,
    placeholder: '[redacted]',
  }))
  const scrub = (text: string): string => redactExactValues(text, secrets)
  return res => ({
    status: res.status,
    headers: Object.fromEntries(Object.entries(res.headers).map(([k, v]) => [k, scrub(v)])),
    body: scrub(res.body),
  })
}

/** Default dialer: the canonical EgressGateway pinned to the in-scope origins (metadata blocked, manual redirects). */
function runtimeEgress(allowedOrigins: readonly string[], injected: typeof fetch | undefined) {
  const egressPolicy = {
    allowedOrigins: [...allowedOrigins],
    allowedPrivateHosts: [...new Set(allowedOrigins.map(o => new URL(o).hostname))],
    followRedirects: false as const,
    maxResponseBytes: MAX_RESPONSE_BYTES,
  }
  const fetchImpl: typeof fetch =
    injected ??
    ((input, init) => egressFetch(input instanceof Request ? input.url : input, init, egressPolicy))
  return { egressPolicy, usingDefaultEgress: injected === undefined, fetchImpl }
}

/** Lazily seed a persona cookie jar from its wire cookies (shared by HTTP hops and `kovo.ws` upgrades). */
function seedCookieJar(
  jar: Map<string, string>,
  wire: RuntimePersonaWire | undefined,
): Map<string, string> {
  if (jar.size === 0) Object.entries(wire?.cookies ?? {}).forEach(([k, v]) => jar.set(k, v))
  return jar
}

/** `kovo.ws` port: the run's scope, breaker accounting and persona credential headers over `RequestBroker.probeWebsocket`. */
function runtimeWebsocketSend(
  run: {
    readonly allowedOriginSet: ReadonlySet<string>
    readonly breaker: OriginBudgetBreaker
    readonly personasMap: Readonly<Record<string, RuntimePersonaWire>>
    readonly bump: (name: string, delta?: number) => void
    readonly now: () => number
  },
  jarsFor: (persona: string) => readonly [ReadonlyMap<string, string>, ReadonlyMap<string, string>],
  isDisposed: () => boolean,
): CodingProveWsSend {
  return createRuntimeWebsocketSend({
    allowedOriginSet: run.allowedOriginSet,
    acquirePermit: o => run.breaker.tryAcquireWirePermit(o),
    recordLatency: (o, ms) => run.breaker.recordLatency(o, ms),
    recordTimeout: o => run.breaker.recordTimeout(o),
    isWireTimeout,
    personaHeaders: (persona, origin) => {
      const [cookies, csrfJar] = jarsFor(persona)
      const wireHeaders = run.personasMap[persona]?.headers
      return buildHopRequestHeaders({
        ...(wireHeaders ? { wireHeaders } : {}),
        customHeaders: {},
        cookie: cookieHeader(cookies),
        csrfJar,
        method: 'GET',
        origin,
      })
    },
    credentialNeedles: collectCredentialNeedles(run.personasMap),
    isDisposed,
    bump: run.bump,
    now: run.now,
  })
}

function normalizeAllowedOrigins(
  targetOrigin: string,
  extra?: readonly string[],
): { readonly allowedOrigins: readonly string[]; readonly allowedOriginSet: ReadonlySet<string> } {
  const allowedOriginSet = new Set<string>([targetOrigin])
  for (const rawAllowed of extra ?? []) {
    allowedOriginSet.add(new URL(rawAllowed).origin)
  }
  return { allowedOrigins: Object.freeze([...allowedOriginSet]), allowedOriginSet }
}

function buildHopRequestHeaders(params: {
  readonly wireHeaders?: Readonly<Record<string, string>>
  readonly customHeaders: Readonly<Record<string, string>>
  readonly cookie: string | null
  readonly csrfJar: ReadonlyMap<string, string>
  readonly method: string
  readonly origin: string
  readonly skipOrigin?: boolean
}): Record<string, string> {
  const headers: Record<string, string> = { ...params.wireHeaders, ...params.customHeaders }
  if (params.cookie !== null && headers.cookie === undefined) headers.cookie = params.cookie
  if (!isReplaySafeReadMethod(params.method)) {
    for (const [name, value] of params.csrfJar) headers[name] ??= value
    const hasCookieHeader =
      params.cookie !== null ||
      Object.keys(headers).some(k => k.toLowerCase() === 'cookie' && headers[k]!.trim().length > 0)
    const hasOriginHeader = Object.keys(headers).some(k => k.toLowerCase() === 'origin')
    if (hasCookieHeader && !params.skipOrigin && !hasOriginHeader) {
      headers.origin = params.origin
    }
  }
  return headers
}

function createRuntimeVaultPort(
  vault: CapturedWireVault,
  seedTemplates: readonly RuntimeWireTemplate[],
  ledger: LiveRoleDenialLedger,
): KovoScanRuntime['vault'] {
  return {
    listTemplates(limit?: number): readonly RuntimeWireTemplate[] {
      // Keyed by `wireTemplateIdentity`: distinct multiplexed operations on one URL each keep their own row.
      const seen = new Map<string, RuntimeWireTemplate>()
      for (const t of seedTemplates) {
        const key = wireTemplateIdentity(t)
        if (!seen.has(key)) {
          const method = t.method.toUpperCase()
          seen.set(key, {
            method,
            pathTemplate: t.pathTemplate,
            opId: t.opId ?? `${method} ${t.pathTemplate}`,
          })
        }
      }
      for (const f of vault.listTemplates(limit === undefined ? {} : { limit })) {
        const t = { method: f.method, pathTemplate: f.pathTemplate, opId: f.operationKey }
        const key = wireTemplateIdentity(t)
        if (!seen.has(key)) seen.set(key, t)
      }
      const all = [...seen.values()]
      return limit !== undefined && limit >= 0 ? all.slice(0, limit) : all
    },
    roleDenialCount: () => ledger.pairsRecorded,
  }
}

function createRuntimeBrowserPort(deps: {
  readonly targetUrl: URL
  readonly allowedOriginSet: ReadonlySet<string>
  readonly browserPages?: Readonly<Record<string, RuntimeBrowserPage>>
  readonly send: (persona: string, req: RuntimeHttpRequest) => Promise<RuntimeHttpResponse>
  readonly bump: (name: string, delta?: number) => void
  /** Attached-page navigations (HTTP fallbacks are observed by the broker itself). */
  readonly observePage: (exchange: ResponseExchange) => void
}): KovoScanRuntime['browser'] {
  return {
    async navigate(persona: string, url: string) {
      const page = deps.browserPages?.[persona]
      if (page) {
        const abs = new URL(url, deps.targetUrl)
        if (!deps.allowedOriginSet.has(abs.origin)) {
          throw new Error(`browser refused off-scope origin ${abs.origin}`)
        }
        const res = await page.goto(abs.href)
        deps.bump('browser.page_navigations')
        const status = res?.status() ?? 0
        if (page.content) {
          deps.observePage({ url: abs.href, status, headers: {}, body: await page.content() })
        }
        return { status, title: await page.title() }
      }
      deps.bump('browser.http_fallback')
      const res = await deps.send(persona, { method: 'GET', url })
      const title = TITLE_RE.exec(res.body)?.[1]?.trim()
      return title ? { status: res.status, title } : { status: res.status }
    },
  }
}

/** Projects the runtime persona wire map into the surface binding's persona descriptors. */
function surfaceBindingPersonas(
  personasMap: NonNullable<KovoScanRuntimeOptions['personas']>,
): Parameters<typeof createRuntimeSurfaceBinding>[0]['personas'] {
  return Object.entries(personasMap).map(([name, w]) => ({
    name,
    tenant: w.tenant ?? null,
    role: w.role ?? null,
    ...(w.headers ? { headers: w.headers } : {}),
    ...(w.cookies ? { cookies: w.cookies } : {}),
  }))
}

interface RedirectHopState {
  readonly url: URL
  readonly method: string
  readonly body: string | Buffer | undefined
  readonly customHeaders: Record<string, string>
}

/**
 * Resolves the next in-scope redirect hop, or null when the response is not a followable redirect.
 * Applies the 303 / POST-301/302 method rewrite (drops body and entity headers). Off-scope or
 * unparseable `Location` targets stop the chain and bump `broker.cross_origin_redirect_stopped`.
 */
function resolveRedirectHop(
  params: RedirectHopState & {
    status: number
    location: string | undefined
    allowedOriginSet: ReadonlySet<string>
    bump: (name: string) => void
  },
): RedirectHopState | null {
  const { status, location, method } = params
  if (!REDIRECT_STATUSES.has(status) || !location) return null
  let nextUrl: URL | null = null
  try {
    nextUrl = new URL(location, params.url)
  } catch {
    nextUrl = null
  }
  if (!nextUrl || !params.allowedOriginSet.has(nextUrl.origin)) {
    params.bump('broker.cross_origin_redirect_stopped')
    return null
  }
  params.bump('broker.redirects_followed')
  if (status === 303 || ((status === 301 || status === 302) && method === 'POST')) {
    const cleaned: Record<string, string> = {}
    for (const [k, v] of Object.entries(params.customHeaders)) {
      const lower = k.toLowerCase()
      if (lower === 'content-type' || lower === 'content-length') continue
      cleaned[k] = v
    }
    return { url: nextUrl, method: 'GET', body: undefined, customHeaders: cleaned }
  }
  return { url: nextUrl, method, body: params.body, customHeaders: params.customHeaders }
}

/** Record one broker hop into the fact log, role-denial ledger, wire vault, and coverage discovery frontier. */
function recordRuntimeHop(
  run: {
    readonly factLog: HostFactLog
    readonly recordedIds: Set<string>
    readonly ledger: LiveRoleDenialLedger
    readonly vault: CapturedWireVault
    readonly observe: (exchange: ResponseExchange) => void
    readonly now: () => number
  },
  hop: {
    readonly exchangeId: string
    readonly url: URL
    readonly method: string
    readonly headers: Record<string, string>
    readonly body: string | undefined
    readonly res: {
      readonly status: number
      readonly respHeaders: Record<string, string>
      readonly body: string
    }
    readonly persona: string
    readonly wire: RuntimePersonaWire | undefined
    readonly tenant: string | null
    readonly actorPrivilege: RoleName | null
    readonly startedAt: number
  },
): void {
  const { exchangeId, url, method, headers, res, persona, tenant, actorPrivilege } = hop
  const pathAndQuery = `${url.pathname}${url.search}`
  const status = res.status
  const common = {
    exchangeId,
    origin: url.origin,
    method,
    pathAndQuery,
    status,
    requestHeaders: headers,
  }
  const requestBody = hop.body ?? null
  run.factLog.recordExchange({
    ...common,
    op: 'http',
    url: url.href,
    rawRequestBody: requestBody,
    responseHeaders: res.respHeaders,
    rawResponseBody: res.body,
    actor: persona,
    actorTenant: tenant,
    ...(actorPrivilege ? { actorPrivilege } : {}),
    startedAt: hop.startedAt,
    endedAt: run.now(),
  })
  run.recordedIds.add(exchangeId)
  const ledgerEx = {
    credKey: hop.wire ? persona : null,
    tenant,
    requestBody,
    responseBody: res.body,
  }
  run.ledger.recordExchange({ ...common, ...ledgerEx, responseHeaders: res.respHeaders })
  run.vault.record({
    origin: url.origin,
    method,
    path: pathAndQuery,
    requestHeaders: headers,
    requestBody: hop.body,
    responseStatus: status,
    responseHeaders: res.respHeaders,
    responseBody: res.body,
    personaLabel: persona,
    hostExchangeId: exchangeId,
  })
  run.observe({ url: url.href, method, status, headers: res.respHeaders, body: res.body })
}

export function createKovoScanRuntime(opts: KovoScanRuntimeOptions): HostedKovoScanRuntime {
  const targetUrl = new URL(opts.target)
  const origin = targetUrl.origin
  const { allowedOrigins, allowedOriginSet } = normalizeAllowedOrigins(origin, opts.allowedOrigins)
  const runId = opts.runId ?? `rt-${randomUUID()}`
  const { egressPolicy, usingDefaultEgress, fetchImpl } = runtimeEgress(
    allowedOrigins,
    opts.fetchImpl,
  )
  const now = opts.nowMs ?? Date.now
  const startedMs = now()
  const ownsBreaker = opts.originBudgetBreaker === undefined
  const breaker =
    opts.originBudgetBreaker ??
    new OriginBudgetBreaker({
      ...opts.originBudgetConfig,
      now: opts.originBudgetConfig?.now ?? now,
    })
  const personasMap = opts.personas ?? {}
  const personaSummaries = buildPersonaSummaries(personasMap)
  const agentView = personaSecretScrubber(personasMap)
  const counters = new Map<string, number>()
  const bump = (name: string, delta = 1): void => {
    counters.set(name, (counters.get(name) ?? 0) + delta)
  }
  const llm = resolveRuntimeLlm(opts, bump)
  const factLog = new HostFactLog({
    signingKey: randomBytes(32).toString('hex'),
    runId,
  })
  const recordedIds = new Set<string>()
  const vault = new CapturedWireVault()
  vault.bindRun(runId)
  const seedTemplates: readonly RuntimeWireTemplate[] = [...(opts.seedTemplates ?? [])]
  const ledger = new LiveRoleDenialLedger({ count: c => bump(c) })
  const cookieJars = new Map<string, Map<string, string>>()
  const csrfJars = new Map<string, Map<string, string>>()
  const jarFor = <V>(m: Map<string, Map<string, V>>, persona: string): Map<string, V> => {
    let jar = m.get(persona)
    if (!jar) m.set(persona, (jar = new Map()))
    return jar
  }
  // A round `session` gets its own persona jar (seeded from the persona's wire cookies), released at round end.
  const personaCookies = (persona: string, session?: string): Map<string, string> =>
    seedCookieJar(jarFor(cookieJars, hostedJarKey(persona, session)), personasMap[persona])
  let seq = 0
  let disposed = false
  const shell = createRuntimeSandboxBinding(opts.shellSession, bump, opts.workspaceSessions)
  const coverage = createRuntimeCoverageBinding({
    origin,
    personas: personaSummaries,
    whiteBox: (opts.repoDir ?? null) !== null,
    factLog,
    bump,
    ...(opts.coverageResume !== undefined ? { resume: opts.coverageResume } : {}),
  })
  const hopSink = { factLog, recordedIds, ledger, vault, observe: coverage.observeExchange, now }

  async function send(
    requestedPersona: string,
    req: RuntimeHttpRequest,
    followRedirects = true,
    signal?: AbortSignal,
  ): Promise<RuntimeHttpResponse> {
    if (disposed) throw new Error(`KovoScanRuntime ${runId} is disposed`)
    const persona = resolveConfiguredPersona(personasMap, requestedPersona, bump)
    let currentUrl = new URL(req.url, targetUrl)
    if (!allowedOriginSet.has(currentUrl.origin)) {
      bump('broker.off_scope_refused')
      throw new Error(
        `broker refused off-scope origin ${currentUrl.origin} (in scope: ${allowedOrigins.join(', ')})`,
      )
    }
    let currentMethod = req.method.toUpperCase()
    const wireBody = hostedWireBodyOf(req)
    let currentBody = wireBody.wire
    const wire = personasMap[persona]
    const cookies = personaCookies(persona, req.session)
    const csrfJar = jarFor(csrfJars, hostedJarKey(persona, req.session))
    const tenant = inferTenant(persona, wire?.tenant)
    const actorPrivilege = inferPrivilege(persona, wire?.role)
    let currentCustomHeaders = withHostedContentType(req.headers, wireBody)
    const credentialed = persona === ANONYMOUS_PERSONA ? null : persona
    const jarCustody: PersonaJarCustody =
      credentialed !== null && req.session === undefined
        ? { kind: 'shared_persona', credentialCookies: new Set(Object.keys(wire?.cookies ?? {})) }
        : { kind: 'unguarded' }

    for (let hop = 0; hop <= REDIRECT_HOP_DEPTH; hop += 1) {
      // Initial URL and every followed redirect hop: a credentialed logout never reaches the wire.
      refuseCredentialedLogout(credentialed, currentUrl, bump)
      const permit = breaker.tryAcquireWirePermit(currentUrl.origin)
      if (!permit.ok) {
        bump(`broker.${permit.reason}`)
        throw new Error(`broker denied ${currentUrl.origin}: ${permit.reason}`)
      }
      const cookie = cookieHeader(cookies)
      const headers = buildHopRequestHeaders({
        ...(wire?.headers ? { wireHeaders: wire.headers } : {}),
        customHeaders: currentCustomHeaders,
        cookie,
        csrfJar,
        method: currentMethod,
        origin: currentUrl.origin,
        ...(req.skipOrigin !== undefined ? { skipOrigin: req.skipOrigin } : {}),
      })
      const exchangeId = `${runId}:x${++seq}`
      const startedAt = now()
      signal?.throwIfAborted()
      let res: Awaited<ReturnType<typeof executeSingleHop>>
      try {
        res = await executeSingleHop({
          ...(signal ? { signal } : {}),
          fetchImpl,
          usingDefaultEgress,
          egressPolicy,
          url: currentUrl,
          method: currentMethod,
          headers,
          body: currentBody,
        })
      } catch (err) {
        // A caller-initiated abort (prove round timeout) is never origin latency/tarpit evidence.
        if (signal?.aborted) throw err
        if (isWireTimeout(err)) {
          const tr = breaker.recordTimeout(currentUrl.origin)
          if (tr.newlyQuarantined) bump('broker.origin_quarantined')
        } else {
          const tr = breaker.recordLatency(currentUrl.origin, Math.max(0, now() - startedAt))
          if (tr.newlyQuarantined) bump('broker.origin_quarantined')
        }
        throw err
      }
      const latencyTr = breaker.recordLatency(currentUrl.origin, Math.max(0, now() - startedAt))
      if (latencyTr.newlyQuarantined) bump('broker.origin_quarantined')
      if (res.truncated) bump('broker.response_truncated')
      const jarOpts = { custody: jarCustody, status: res.status, nowMs: now() }
      const refusedCookies = absorbPersonaSetCookies(cookies, res.setCookies, jarOpts)
      if (refusedCookies > 0) bump('broker.persona_credential_cookie_write_refused', refusedCookies)
      for (const name of CSRF_HEADER_NAMES) {
        const v = res.respHeaders[name]
        if (v) csrfJar.set(name, v)
      }
      const status = res.status
      const hopReq = {
        exchangeId,
        url: currentUrl,
        method: currentMethod,
        headers,
        body: currentBody === undefined ? undefined : wireBody.recorded,
      }
      recordRuntimeHop(hopSink, {
        ...hopReq,
        res,
        persona,
        wire,
        tenant,
        actorPrivilege,
        startedAt,
      })
      bump('broker.exchanges')

      const next =
        followRedirects && hop < REDIRECT_HOP_DEPTH
          ? resolveRedirectHop({
              status,
              location: res.respHeaders.location,
              url: currentUrl,
              method: currentMethod,
              body: currentBody,
              customHeaders: currentCustomHeaders,
              allowedOriginSet,
              bump,
            })
          : null
      if (next) {
        ;({ url: currentUrl, method: currentMethod, body: currentBody } = next)
        currentCustomHeaders = next.customHeaders
        continue
      }

      return agentView({
        status,
        headers: {
          ...res.respHeaders,
          // Target-returned `Set-Cookie` stays readable to the agent (seam parity); persona secrets are exact-scrubbed.
          ...(res.setCookies.length > 0 ? { 'set-cookie': res.setCookies.join('\n') } : {}),
          [RUNTIME_EXCHANGE_ID_HEADER]: exchangeId,
        },
        body: res.body,
      })
    }
    throw new Error(`broker exceeded redirect hop depth (${REDIRECT_HOP_DEPTH})`)
  }

  const kernel = createKernel()
  const premiseGaps = createRuntimePremiseGapBridge({
    runId,
    factLog,
    repoDir: opts.repoDir ?? null,
    ledger,
    allowedOrigins,
    personas: personaSummaries,
    sendNoRedirect: (persona, req) => send(persona, req, false),
    exchangeIdHeader: RUNTIME_EXCHANGE_ID_HEADER,
    bump,
  })
  const proveHost = createCodingProveHost({
    runId,
    targetOrigin: origin,
    allowedOrigins,
    // Single-hop: a prove exchange never pairs hop-1's request with a followed hop's response. Only an explore hop may
    // opt into `followRedirects` (the prove host refuses it under `--prove`); each followed hop is still recorded.
    send: Object.assign(
      (persona: string, req: RuntimeHttpRequest, signal: AbortSignal) =>
        send(persona, req, req.followRedirects === true, signal),
      { byteBodies: true as const },
    ),
    endSession: session => releaseHostedSessionJars([cookieJars, csrfJars], session),
    // No bound canary broker: OOB-rule rounds settle glue `verify_backend_unavailable` (fail closed).
    oobCustody: opts.oobBroker
      ? bindBrokerOobCustody(opts.oobBroker, runId, origin)
      : { kind: 'unavailable', reason: 'hosted_adapter_no_oob_broker' },
    personas: personaSummaries,
    evidence: { kind: 'recorded', factLog, recordedIds },
    getRoleDenialWitnesses: filter => ledger.witnesses(filter),
    kernel,
    ...(opts.proveRoundTimeoutMs !== undefined
      ? { defaultRoundTimeoutMs: opts.proveRoundTimeoutMs }
      : {}),
    onCounter: bump,
    onRejected: r => premiseGaps.observe(r),
    sendWebsocket: runtimeWebsocketSend(
      { allowedOriginSet, breaker, personasMap, bump, now },
      persona => [personaCookies(persona), jarFor(csrfJars, persona)],
      () => disposed,
    ),
  })
  const kernelPort = coverage.observeKernel(
    createRuntimeKernelPort({
      runId,
      origin,
      factLog,
      recordedIds,
      kernel,
      proveHost,
      premiseGaps,
      onOutcome: coverage.observeProofScript,
      bump,
    }),
  )
  const rpcServer: SwarmRpcServer | null =
    opts.rpcSocketPath && opts.rpcWorkerTokens
      ? createSwarmRpcServer({
          socketPath: opts.rpcSocketPath,
          workerTokens: opts.rpcWorkerTokens,
          sendHttp: (persona, req) => send(persona, req),
          // The bridged kernel port: RPC proof scripts share the premise-gap re-settlement + coverage tap.
          proveHost: {
            listOracles: kernelPort.listOracles,
            runProofScript: kernelPort.runProofScript,
          },
          ...(opts.boardPort ? { board: opts.boardPort } : {}),
          credentialNeedles: collectCredentialNeedles(personasMap),
          onCounter: bump,
        })
      : null
  const vaultPort = createRuntimeVaultPort(vault, seedTemplates, ledger)
  const surfaceDeps: NextActionHarvestDeps = {
    origin,
    targetUrl: targetUrl.href,
    repoDir: opts.repoDir ?? null,
    personas: surfaceBindingPersonas(personasMap),
    sendNoRedirect: (persona, req) => send(persona, req, false),
    listTemplates: () => vaultPort.listTemplates(),
    rolePairs: () => ledger.pairs(),
    nextActionDiscovery: { vault, seedTemplates },
    bump,
  }
  const surface = createRuntimeSurfaceBinding(surfaceDeps)

  return {
    runId,
    allowedOrigins,
    personas: personaSummaries,
    llm,
    rpcServer,
    ...observeRuntimeShell(shell.fields, coverage.observeSandbox),
    ...(opts.surfaceDir !== undefined ? { surfaceDir: opts.surfaceDir } : {}),
    ...(opts.transcript ? { transcript: opts.transcript } : {}),
    broker: { send: (persona, req) => send(persona, req), factLogCount: () => factLog.size },
    kernel: kernelPort,
    coverage: coverage.port,
    getCoverageSummary: () => coverage.port.getSummary(),
    vault: vaultPort,
    surface: { read: surface.read },
    // Static layers + the read-back snapshot's multiplexed wire templates (read after the projection resolves).
    projectSurface: async spec =>
      coverage.seedFromProjection(await surface.project(spec), surface.read()),
    browser: createRuntimeBrowserPort({
      targetUrl,
      allowedOriginSet,
      ...(opts.browserPages ? { browserPages: opts.browserPages } : {}),
      send: (persona, req) => send(persona, req),
      bump,
      observePage: coverage.observeExchange,
    }),
    repo: createRuntimeRepoPort(opts.repoDir ?? null, bump, coverage.observeSourceRead),
    telemetry: {
      recordCounter: (name, delta = 1) => bump(name, delta),
      spendUsd: () => (opts.spendMeter?.() ?? 0) + (llm?.spendUsd() ?? 0),
      elapsedSec: () => (now() - startedMs) / 1000,
    },
    originBudgetSnapshot: () => breaker.snapshot(),
    counters: () => Object.fromEntries([...counters].sort(([a], [b]) => a.localeCompare(b))),
    dispose(): void {
      if (disposed) return
      disposed = true
      shell.dispose()
      coverage.dispose()
      if (rpcServer) void rpcServer.close()
      if (ownsBreaker) breaker.dispose()
      vault.dispose()
      premiseGaps.dispose()
      ledger.dispose()
      opts.oobBroker?.unsubscribeRun(runId)
      recordedIds.clear()
      cookieJars.clear()
      csrfJars.clear()
    },
  }
}
