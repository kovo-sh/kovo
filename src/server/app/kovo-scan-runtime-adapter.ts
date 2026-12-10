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
 *   - browser   — `navigate`: an injected Playwright-style page when attached, else an HTTP GET through the broker;
 *                 `visitPage` / `runSession` + the prove host's `kovo.browser`: ONE `ScopedBrowser` riding `send`;
 *   - repo      — read-only, realpath-jailed slice reader + file lister (`null` in black-box runs);
 *   - llm       — real OpenRouter / OpenAI-compatible client (`responses` & `chat-completions`) backed by
 *                 `$KOVO_DATA_DIR` credentials, tracking exact `spendUsd`, enforcing `budgetUsd`, defaulting
 *                 `reasoning.effort` to `'medium'` (per-call overridable), omitting `max_output_tokens` /
 *                 `max_tokens` unless explicitly passed by the caller, bounded `429/5xx` retries, and
 *                 strictly single-stringified `tool_calls` arguments on turn 2+;
 *   - personas  — secret-free metadata for all configured authenticated personas plus `anonymous`;
 *   - telemetry — counter map, spend meter (including LLM spend), elapsed seconds.
 *   - oob       — `oobBroker` (a live `CanaryBroker`) binds real `oob_custody` prove custody, else fails closed.
 *   - quiesce   — every wire hop (broker, browser, prove) enters the run's ONE `OriginQuiesceBarrier` under an explicit
 *                 per-hop `leaseToken` (C47-MWPI W1-S2b), so no hosted cell bypasses origin quiescence.
 * The host owns disposal: `dispose()` clears every per-run store.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import type {
  ExploreScriptInput,
  ExploreScriptOutcome,
  KovoScanRuntime,
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeTranscriptPort,
  RuntimeWireTemplate,
} from '../core/ports/kovo-scan-runtime.ts'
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
import {
  createRuntimeSurfaceBinding,
  type RuntimeSurfaceDeps,
  type RuntimeSurfaceSpec,
} from './kovo-scan-runtime-surface.ts'
import { HostFactLog } from '../host-fact-log.ts'
import { createKernel } from '../kernel/index.ts'
import { LlmBudgetExceededError } from '../core/ports/kovo-scan-runtime.ts'
import { barrierQuiescePort, createCodingProveHost } from '../verify/coding-prove/index.ts'
import { camGuardAnchorPortOf } from '../discovery/audit/cam-guard-anchor-verifier.ts'
import { ANONYMOUS_PERSONA } from '../verify/coding-prove/persona-aliases.ts'
import type { ProveFsSentinelPort } from '../verify/coding-prove/prove-host-ports.ts'
import {
  bindBrokerOobCustody,
  type ProveOobBroker,
} from '../verify/coding-prove/prove-oob-custody.ts'
import {
  hostedWireBodyOf,
  releaseHostedSessionJars,
  withHostedContentType,
} from './kovo-scan-runtime-wire-body.ts'
import {
  absorbPersonaSetCookies,
  refuseCredentialedLogout,
  type PersonaJarCustody,
} from './kovo-scan-runtime-session-custody.ts'
import {
  REDIRECT_HOP_DEPTH,
  RUNTIME_EXCHANGE_ID_HEADER,
  buildHopRequestHeaders,
  cookieHeader,
  executeSingleHop,
  normalizeAllowedOrigins,
  recordRuntimeHop,
  resolveRedirectHop,
  runtimeEgress,
  hostedPersonaJars,
} from './kovo-scan-runtime-broker-hop.ts'
import {
  buildPersonaSummaries,
  inferPrivilege,
  inferTenant,
  personaSecretScrubber,
  resolveConfiguredPersona,
  runtimePersonaCustodyIdentifiers,
  runtimeWebsocketSend,
  surfaceBindingPersonas,
} from './kovo-scan-runtime-personas.ts'
import {
  createRuntimeBrowserPort,
  createRuntimeRepoPort,
  createRuntimeVaultPort,
} from './kovo-scan-runtime-ports.ts'
import { createRuntimeKernelPort } from './kovo-scan-runtime-kernel-port.ts'
import {
  createRuntimeBrowserBinding,
  runtimeBrowserBindingState,
  type RuntimeBrowserBindingState,
  type RuntimeBrowserMode,
} from './kovo-scan-runtime-browser.ts'
import { resolveRuntimeLlm } from './kovo-scan-runtime-openrouter.ts'
import {
  OriginQuiesceBarrierRegistry,
  releaseHopLease,
  type OriginQuiesceBarrier,
} from '../boundary/transport/origin-quiesce-barrier.ts'

export {
  RUNTIME_EXCHANGE_ID_HEADER,
  RUNTIME_TRUNCATED_HEADER,
} from './kovo-scan-runtime-broker-hop.ts'
export { createOpenRouterLlmPort } from './kovo-scan-runtime-openrouter.ts'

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
  /** Rendered browser (default `scoped_browser`); `unavailable` only on hermetic hosts without Chromium. */
  readonly browserMode?: RuntimeBrowserMode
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
  /** Optional wire templates loaded from `--templates-json` to seed `vault.listTemplates()`. */
  readonly seedTemplates?: readonly RuntimeWireTemplate[]
  /** Hard USD budget enforced by the LLM port (optional). */
  readonly budgetUsd?: number
  /** Direct LLM port override (primarily for hermetic tests). */
  readonly llm?: RuntimeLlmPort | null
  /** Explicit LLM profile configuration (endpoint, model, protocol, API key, pricing). */
  readonly llmConfig?: RuntimeLlmProfileConfig | null
  /** Ordered profile pool preloaded by the caller (e.g. once from a data-dir snapshot); wins over `dataDir`. */
  readonly llmPool?: readonly RuntimeLlmProfileConfig[]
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
  /**
   * Where `kovo.mint('fsSentinel')` plants (`labFsSentinelPortOf(mount)` for a containerized lab target); absent => the
   * target is host-colocated (`host_local_tmp`: in-process / loopback fixture sharing the host filesystem).
   */
  readonly fsSentinel?: ProveFsSentinelPort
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
  /** Whether `rt.browser.visitPage` / `runSession` and the prove host's `kovo.browser` are bound. */
  readonly browserBinding: RuntimeBrowserBindingState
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

/** Hosted egress lane; doubles as the barrier `workerId` (per-lane quiesce telemetry buckets). */
type HostedHopLane = 'hosted:broker' | 'hosted:browser' | 'hosted:prove'

const PASSIVE_HOP_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

/**
 * C47-MWPI W1-S2b: admit one hosted wire hop at the run's shared origin quiesce barrier under an explicit lease token
 * (reads are shared; mutations bump the origin mutation epoch and wait out a foreign exclusive prove hold). Refusals
 * (`wait_timeout` / `aborted` / `barrier_disposed`) fail the hop closed before any byte leaves. A proof hop carrying
 * its round's `leaseToken` (W1-S3a) re-enters that `EXCLUSIVE_PROVE` hold; the round, not the hop, releases the lease.
 */
async function admitHostedHop(
  barrier: OriginQuiesceBarrier,
  hop: {
    origin: string
    method: string
    lane: HostedHopLane
    signal: AbortSignal | undefined
    leaseToken: string | undefined
  },
  bump: (name: string) => void,
): Promise<{ release(): void }> {
  const workerId = hop.lane
  const mutating = !PASSIVE_HOP_METHODS.has(hop.method)
  const signal = hop.signal ?? null
  if (hop.leaseToken !== undefined) {
    const base = { origin: hop.origin, leaseToken: hop.leaseToken, workerId, signal }
    const entered = await barrier
      .enterHop({ ...base, mode: 'EXCLUSIVE_PROVE', mutating })
      .catch((err: unknown) => {
        bump('broker.quiesce.hosted_refused')
        throw err
      })
    bump('broker.quiesce.hosted_round_reentered')
    return { release: () => entered.release() }
  }
  const leaseToken = barrier.openLease({ origin: hop.origin, workerId })
  const mode = mutating ? 'EXPLORE_MUTATION' : 'PASSIVE_READ'
  try {
    const entered = await barrier.enterHop({
      origin: hop.origin,
      leaseToken,
      workerId,
      signal,
      mode,
    })
    bump('broker.quiesce.hosted_admitted')
    return { release: () => (entered.release(), releaseHopLease(barrier, leaseToken)) }
  } catch (err) {
    releaseHopLease(barrier, leaseToken)
    bump('broker.quiesce.hosted_refused')
    throw err
  }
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
  const ledger = new LiveRoleDenialLedger({
    count: c => bump(c),
    // C50: the run personas' credentials are the ledger's one custody source, as in `run-session.ts`.
    custodyOf: credKey => runtimePersonaCustodyIdentifiers(personasMap[credKey]),
  })
  const cookieJars = new Map<string, Map<string, string>>()
  const csrfJars = new Map<string, Map<string, string>>()
  // A round `session` gets its own persona jar pair (snapshot of the persona's live run jars), released at round end.
  const personaJars = (persona: string, session?: string) =>
    hostedPersonaJars(
      { cookies: cookieJars, csrf: csrfJars },
      persona,
      session,
      personasMap[persona],
    )
  const personaCookies = (persona: string, session?: string): Map<string, string> =>
    personaJars(persona, session).cookies
  let seq = 0
  let disposed = false
  const shell = createRuntimeSandboxBinding(
    opts.shellSession,
    bump,
    sharedDir => surface.seedSharedPlane(sharedDir), // `/kovo-shared` topology + static-lead JSONL (prod parity)
    opts.workspaceSessions,
  )
  const coverage = createRuntimeCoverageBinding({
    origin,
    personas: personaSummaries,
    whiteBox: (opts.repoDir ?? null) !== null,
    factLog,
    bump,
    ...(opts.coverageResume !== undefined ? { resume: opts.coverageResume } : {}),
  })
  const hopSink = { factLog, recordedIds, ledger, vault, observe: coverage.observeExchange, now }
  // The run's ONE origin quiesce barrier: every lane below shares its FIFO lane per origin; disposed with the run.
  const quiesceRegistry = new OriginQuiesceBarrierRegistry()
  const quiesce = quiesceRegistry.forRun(runId)

  async function send(
    lane: HostedHopLane,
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
    const { cookies, csrf: csrfJar } = personaJars(persona, req.session)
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
      const hopOrigin = currentUrl.origin
      const gate = await admitHostedHop(
        quiesce,
        { origin: hopOrigin, method: currentMethod, lane, signal, leaseToken: req.leaseToken },
        bump,
      )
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
      } finally {
        gate.release()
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

  // ONE grant-bound `ScopedBrowser` riding `send`: backs `rt.browser` visit/session and the prove host's `kovo.browser`.
  const browser = createRuntimeBrowserBinding(opts.browserMode ?? { kind: 'scoped_browser' }, {
    allowedOrigins,
    personas: personasMap,
    send: (persona, req, followRedirects, signal) =>
      send('hosted:browser', persona, req, followRedirects, signal),
    personaJar: personaCookies,
    bump,
    now,
  })
  const kernel = createKernel()
  const proveHost = createCodingProveHost({
    runId,
    targetOrigin: origin,
    allowedOrigins,
    // Single-hop: a prove exchange never pairs hop-1's request with a followed hop's response. Only an explore hop may
    // opt into `followRedirects` (the prove host refuses it under `--prove`); each followed hop is still recorded.
    send: Object.assign(
      (persona: string, req: RuntimeHttpRequest, signal: AbortSignal) =>
        send('hosted:prove', persona, req, req.followRedirects === true, signal),
      { byteBodies: true as const },
    ),
    endSession: session => releaseHostedSessionJars([cookieJars, csrfJars], session),
    // Proof rounds hold an exclusive lease on the run's ONE barrier; their hops re-enter it on the `hosted:prove` lane.
    originQuiesce: barrierQuiescePort(quiesce, 'hosted:prove' satisfies HostedHopLane),
    fsSentinels: opts.fsSentinel ?? {
      kind: 'host_local_tmp',
      reason: 'hosted_runtime_colocated_target',
    },
    // No bound canary broker: OOB-rule rounds settle glue `verify_backend_unavailable` (fail closed).
    oobCustody: opts.oobBroker
      ? bindBrokerOobCustody(opts.oobBroker, runId, origin)
      : { kind: 'unavailable', reason: 'hosted_adapter_no_oob_broker' },
    personas: personaSummaries,
    evidence: { kind: 'recorded', factLog, recordedIds },
    getRoleDenialWitnesses: { kind: 'bound', witnesses: filter => ledger.witnesses(filter) },
    guardAnchors: camGuardAnchorPortOf(opts.repoDir ?? null, c => bump(c)),
    // The hosted runtime owns no run store: no Kernel-Input Snapshots (and no review-lead tap) to feed.
    kernelSnapshots: { kind: 'unavailable', reason: 'hosted_runtime_no_kis_store' },
    kernel,
    ...(opts.proveRoundTimeoutMs !== undefined
      ? { defaultRoundTimeoutMs: opts.proveRoundTimeoutMs }
      : {}),
    onCounter: bump,
    browserPort:
      browser.kind === 'bound'
        ? { kind: 'bound', port: browser.port }
        : { kind: 'unavailable', reason: browser.reason },
    sendWebsocket: {
      kind: 'bound',
      send: runtimeWebsocketSend(
        { allowedOriginSet, breaker, personasMap, bump, now },
        persona => {
          const jars = personaJars(persona)
          return [jars.cookies, jars.csrf]
        },
        () => disposed,
      ),
    },
  })
  const kernelPort = coverage.observeKernel(
    createRuntimeKernelPort({
      runId,
      origin,
      factLog,
      recordedIds,
      kernel,
      proveHost,
      onOutcome: coverage.observeProofScript,
      bump,
    }),
  )
  const vaultPort = createRuntimeVaultPort(vault, seedTemplates, ledger)
  const surfaceDeps: RuntimeSurfaceDeps = {
    origin,
    targetUrl: targetUrl.href,
    repoDir: opts.repoDir ?? null,
    personas: surfaceBindingPersonas(personasMap),
    listTemplates: () => vaultPort.listTemplates(),
    rolePairs: () => ledger.pairs(),
    bump,
  }
  const surface = createRuntimeSurfaceBinding(surfaceDeps)

  return {
    runId,
    allowedOrigins,
    personas: personaSummaries,
    llm,
    browserBinding: runtimeBrowserBindingState(browser),
    ...observeRuntimeShell(shell.fields, coverage.observeSandbox),
    ...(opts.surfaceDir !== undefined ? { surfaceDir: opts.surfaceDir } : {}),
    ...(opts.transcript ? { transcript: opts.transcript } : {}),
    broker: {
      send: (persona, req) => send('hosted:broker', persona, req),
      factLogCount: () => factLog.size,
    },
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
      send: (persona, req) => send('hosted:browser', persona, req),
      bump,
      scoped: browser,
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
      if (ownsBreaker) breaker.dispose()
      vault.dispose()
      void browser.dispose().catch(() => bump('browser.dispose_failed'))
      ledger.dispose()
      quiesceRegistry.disposeRun(runId)
      opts.oobBroker?.unsubscribeRun(runId)
      recordedIds.clear()
      cookieJars.clear()
      csrfJars.clear()
    },
  }
}
