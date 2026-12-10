/**
 * Layer-3 verification RPC bridge (v6 Phase 3 MVP).
 *
 * Workers run untrusted verification scripts inside a `--network none` sandbox. Those scripts
 * never speak to the target directly and never hold persona credentials. Instead every
 * `http` / `http2` / `browser` / `oob` call crosses a Unix-domain socket into this server, which
 * owns the Layer-1 grant:
 *
 *   - scope is the exact `Grant.canRead` predicate used by the broker,
 *   - credentials are injected host-side (`buildPersonaHeader`) and redacted before a response
 *     leaves this process,
 *   - every exchange is appended to a tamper-evident, HMAC-signed transcript.
 *
 * The script may only return *claims* that reference transcript exchange ids. The transcript
 * oracle re-evaluates those claims against the recorded exchanges, so a fabricated stdout line
 * or a hand-written "passed: true" can never confirm a finding. `verifyScript()` additionally
 * re-runs the candidate once in a fresh session with a fresh nonce and requires both oracles to
 * pass and both transcripts to agree on the causal artifact.
 *
 * This module intentionally does not import replay-verifier, execution, store or broker internals
 * beyond the public `RequestBroker` / `Grant` seam. Impact semantics are shared with the replay
 * path through the pure `oracle-invariants` module, so both paths dismiss the same over-claims.
 *
 * Layout: `VerifyRpcServer` is the most-derived class of a base-first chain, one layer per module:
 * `verify-rpc-session.ts` (state, socket lifecycle, framing, scrubbing) -> `verify-rpc-exchange.ts`
 * (broker-routed http/http2/race) -> `verify-rpc-browser-oob.ts` (browser, OOB / tenancy canaries) ->
 * `verify-rpc-crypto.ts` (hmac/hash/jwt derivations) -> `verify-rpc-transcript.ts` (host-signed
 * transcript, verdict relays, prove host) -> `verify-rpc-async-poll.ts` (async result polling) ->
 * `verify-rpc-capability.ts` (capability args, inline resolution, persona packaging, seal custody) ->
 * `verify-rpc-request.ts` (request parsing, capability injection) -> this facade (op dispatch,
 * exchange views, tracked broker gateway, seal / async-poll / composite argument validation).
 * Shared types live in `verify-rpc-types.ts`.
 */
import type { BrokerExchangeResult, BrokerHttpRequest, Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import { buildPersonaSecretNeedles } from '../../boundary/custody/vault.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { normalizeDerivedSecretKind } from '../../boundary/egress/sanitizer.ts'
import { SEAL_REGEX_RETIRED_ERROR, consumeRunCompositeVerifyBudget, formatDerivedHandle } from '../../boundary/custody/derived.ts'
import type { AsyncPollProfile } from '../../boundary/custody/derived.ts'
import { compileAsyncMatchPredicate, consumeRunAsyncPollCallBudget } from '../script/verify-support.ts'
import { asRecord } from '../../verify-claims.ts'
import type { VerifyTranscriptRecord } from '../../verify-claims.ts'
import type { ProveHttpExchangeResult } from '../../verify-prove-handlers.ts'
import { buildLocalAttemptFactory } from '../script/verify-runner.ts'
import { boundReceiptExchangeIds } from '../receipt-exchange-ids.ts'
import type { LocalAttemptFactoryBaseOptions } from '../script/verify-runner.ts'
import type { VerifyRpcSessionOptions, RpcPayload } from './verify-rpc-types.ts'
import { VERIFY_RPC_SDK_VERSION } from './verify-rpc-session.ts'
import { VerifyRpcRequestBase } from './verify-rpc-request.ts'
import { handlePromoteCapability, handleUniversalProve } from './universal-prove-handlers.ts'
import { handleProveHighImpact, routesToHighImpactProve } from './prove-high-impact-handlers.ts'
import { DUAL_BINDING_PROVE_OP, handleProveDualBinding } from './prove-dual-binding-handlers.ts'
import { ARTIFACT_REPLAY_PROVE_OP, handleProveArtifactReplay } from './prove-artifact-replay-handlers.ts'

export { VERIFY_RPC_SDK_VERSION, VERIFY_SDK_HEADER } from './verify-rpc-session.ts'
export {
  VERIFY_RPC_CONTAINER_DIR,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_TOKEN_ENV,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_NONCE_ENV,
  VERIFY_RESULT_ENV,
  VERIFY_RPC_HEADER,
  VERIFY_NONCE_HEADER,
  VERIFY_RESULT_MARKER,
  TranscriptStore,
  normalizeDynamic,
  parseVerifyScriptResult,
  mannWhitneyU,
  describeMissingEvidence,
  causalFingerprints,
} from '../../verify-claims.ts'
export type {
  VerifyExchangeOp,
  VerifyTranscriptRequest,
  VerifyTranscriptResponse,
  VerifyTranscriptArtifact,
  VerifyTranscriptRecord,
  TranscriptSummary,
  TranscriptCompositeVerification,
  VerifyClaim,
  VerifyScriptResult,
  VerifyClaimCheck,
  VerifyOracleResult,
  VerifyClaimContext,
  VerifyCanaryCheck,
  VerifyOobSubscriptionView,
  VerifyOobAwaitView,
  VerifyOobPromotionView,
  VerifyCanaryBroker,
  MannWhitneyResult,
  CausalFingerprint,
} from '../../verify-claims.ts'
export {
  KOVO_VERIFY_STDERR_PREVIEW_MAX_CHARS,
  KOVO_VERIFY_USAGE_HINT,
  redactStderrPreview,
  prepareVerifyScript,
  verifyScript,
  runCandidateLocally,
} from '../script/verify-runner.ts'
export type {
  VerificationCandidate,
  AttemptExecution,
  VerifyAttemptSession,
  VerifyReason,
  VerifyAttemptReport,
  VerifyVerdict,
  VerifyScriptOptions,
  RunCandidateLocallyOptions,
} from '../script/verify-runner.ts'

export type { VerifyBrowserRequest, VerifyBrowserResult, VerifyBrowserDriver, VerifyRpcSessionOptions } from './verify-rpc-types.ts'

const SAFE_RPC_OP_RE = /^[a-z0-9._-]{1,40}$/i

/** Whole-body JSON → `[doc]`; otherwise SSE (`text/event-stream`, or empty mediaType with `data:` lines) → bounded JSON `data:` frames in order (non-SSE content-types rejected; comments/event/id/retry/`[DONE]` ignored). */
function parseJsonOrSseFrames(body: string, mediaType: string): unknown[] {
  const c = body.replace(/^\uFEFF/, ''), mt = mediaType.split(';', 1)[0]?.trim() ?? '', out: unknown[] = []
  try { return [JSON.parse(c)] } catch { if (!/^text\/event-stream$/i.test(mt) && (mt || !/^data:/m.test(c))) return [] }
  for (const block of c.slice(0, 524_288).split(/(?:\r?\n){2,}/).slice(0, 2048)) { if (out.length >= 512) break; const data = block.split(/\r?\n/).filter(l => l.startsWith('data:')).map(l => l.slice(5).replace(/^ /, '')).join('\n').trim(); if (data && data !== '[DONE]' && data.length <= 65_536) try { out.push(JSON.parse(data)) } catch { /* non-JSON frame */ } }
  return out
}

// ---------------------------------------------------------------------------
// RPC server
// ---------------------------------------------------------------------------

export class VerifyRpcServer extends VerifyRpcRequestBase {
  constructor(options: VerifyRpcSessionOptions) {
    const getKernelSecrets = (): NamedSecret[] => {
      const out: NamedSecret[] = []
      if (options.grant.personas) {
        out.push(...buildPersonaSecretNeedles(options.grant.personas, {
          placeholderFor: persona => `[redacted:${persona.handle}]`,
        }))
      }
      if (options.grant.secrets) out.push(...options.grant.secrets)
      if (typeof options.broker.getRegisteredSecrets === 'function') out.push(...options.broker.getRegisteredSecrets())
      return out
    }
    super(options, getKernelSecrets)
  }

  protected async dispatch(payload: RpcPayload, nonce: string): Promise<unknown> {
    const op = payload.op
    const rawArgs = asRecord(payload.args) ?? {}
    // Strip any worker-supplied `rawWirePath` key; raw wire paths are host-only (symbol-stamped).
    const args = Object.hasOwn(rawArgs, 'rawWirePath')
      ? Object.fromEntries(Object.entries(rawArgs).filter(([k]) => k !== 'rawWirePath'))
      : rawArgs
    if (op === 'hello') {
      const clientSdk = typeof args.sdkVersion === 'string' ? args.sdkVersion.trim() : ''
      if (clientSdk !== VERIFY_RPC_SDK_VERSION) throw new Error(`Verification SDK version mismatch: expected ${VERIFY_RPC_SDK_VERSION}, got ${clientSdk || '<missing>'}.`)
      return { sdkVersion: VERIFY_RPC_SDK_VERSION, nonce, runId: this.options.runId }
    }
    if (op === 'transcript') return this.handleTranscript(args)
    if (op === 'http' || op === 'http.send') return this.handleHttp(args, nonce, 'http')
    if (op === 'http2') return this.handleHttp2(args, nonce)
    if (op === 'browser') return this.handleBrowser(args, nonce)
    if (op === 'oob') return this.handleOob(args); if (op === 'mint_tenancy_canary') return this.handleMintTenancyCanary(args)
    if (op === 'race' || op === 'race.burst') return this.handleRace(args, nonce)
    if (op === 'capability.seal') return this.handleCapabilitySeal(args, nonce)
    if (op === 'crypto.hmacSign') return this.handleCryptoHmacSign(args, nonce); if (op === 'crypto.hash' || op === 'crypto.digest') return this.handleCryptoHash(args, nonce)
    if (op === 'crypto.jwtSign') return this.handleCryptoJwtSign(args, nonce)
    if (op === 'async.awaitResult') return this.handleAsyncAwaitResult(args, nonce)
    if (op === 'composite.verify') return this.handleCompositeVerify(args)
    // High-impact proofs (file boundary, auth takeover, 2-step stored injection) settle through their own kernel oracles.
    if (op && routesToHighImpactProve(op, args)) return handleProveHighImpact(this.universalProveHost(), op, args, nonce)
    if (op === DUAL_BINDING_PROVE_OP) return handleProveDualBinding(this.universalProveHost(), args, nonce)
    if (op === ARTIFACT_REPLAY_PROVE_OP) return handleProveArtifactReplay(this.universalProveHost(), args, nonce)
    // ALL 10 `ctx.prove.*` methods (+ `isolation` / `mutation` aliases): ONE dispatch through `handleUniversalProve`, which
    // forks every `{ captureId }` arm spec from the run's captured wire store before any executor runs.
    if (op === 'prove.accessBoundary' || op === 'prove.isolation' || op === 'prove.persistedMutation' || op === 'prove.mutation'
      || op === 'prove.headerContract' || op === 'prove.revocation' || op === 'prove.conservation' || op === 'prove.differential'
      || op === 'prove.oob' || op === 'prove.race' || op === 'prove.injection' || op === 'prove.signedUrlMint') {
      return handleUniversalProve(this.universalProveHost(), op, args, nonce)
    }
    if (op === 'promoteCapability' || op === 'capability.promote') return handlePromoteCapability(this.universalProveHost(), args)
    const safeOp = typeof op === 'string' && SAFE_RPC_OP_RE.test(op) ? op : '<invalid>'
    throw new Error(`Unsupported verification RPC operation: ${safeOp}`)
  }

  protected exchangeView(record: VerifyTranscriptRecord, result: BrokerExchangeResult, extra?: {
    consumedCapabilityId?: string | null
    consumedCapabilities?: string[]
    derivedFromCapabilityIds?: string[]
    protocol?: 'h2'
  }) {
    // R2-H-4 / R3-H-2 / R4-H-4: Always redact FULL raw body before slicing, and hash ONLY the worker-visible scrubbed body.
    const { scrubbedBody: scrubbedFullBody, bodySha256: workerBodySha256, bodyBytes: workerBodyBytes } = this.workerBodyDigest(result.body)
    const previewLimit = Math.min(Math.max(result.bodyPreview.length || 512, 0), 4096)
    return this.scrubRecord({
      exchangeId: record.exchangeId,
      status: result.status,
      method: result.method,
      pathAndQuery: this.scrub(result.pathAndQuery),
      finalPathAndQuery: result.finalPathAndQuery ? this.scrub(result.finalPathAndQuery) : result.finalPathAndQuery,
      redirectOrigins: result.redirectOrigins,
      mediaType: result.mediaType,
      headers: this.egress.sanitizeHttpHeaders(result.respHeaders, 'worker_rpc'),
      body: scrubbedFullBody.slice(0, 512 * 1024),
      bodyPreview: result.body ? scrubbedFullBody.slice(0, previewLimit) : redact(this.scrub(result.bodyPreview)),
      bodyBytes: workerBodyBytes,
      bodySha256: workerBodySha256,
      durationMs: result.durationMs,
      personaHandle: record.request?.personaHandle ?? null,
      ...(extra?.protocol ? { protocol: extra.protocol } : {}),
      ...(extra?.consumedCapabilityId ? { consumedCapabilityId: extra.consumedCapabilityId } : {}),
      ...(extra?.consumedCapabilities?.length ? { consumedCapabilities: extra.consumedCapabilities } : {}),
      ...(extra?.derivedFromCapabilityIds?.length ? { derivedFromCapabilityIds: extra.derivedFromCapabilityIds } : {}),
    })
  }

  protected exchangeViewFromTranscript(exchangeId: string): ProveHttpExchangeResult | null {
    const rec = this.transcript.get(exchangeId)
    if (!rec?.request) return null
    const rawBody = this.rawBodies.get(exchangeId) ?? this.transcript.body(exchangeId) ?? ''
    const { scrubbedBody, bodyBytes, bodySha256 } = this.workerBodyDigest(rawBody)
    const rawHeaders = this.rawResponseHeaders.get(exchangeId) ?? rec.response?.headers ?? {}
    return this.scrubPlane2View(this.scrubRecord({
      exchangeId: rec.exchangeId, status: rec.response?.status ?? 0, method: rec.request.method,
      pathAndQuery: this.scrub(rec.request.pathAndQuery), headers: this.egress.sanitizeHttpHeaders(rawHeaders, 'worker_rpc'),
      body: scrubbedBody.slice(0, 512 * 1024), bodyPreview: scrubbedBody.slice(0, 512),
      bodyBytes, bodySha256, durationMs: rec.durationMs, personaHandle: rec.request.personaHandle ?? null,
    }))
  }

  /** Single tracked broker gateway: every broker.execute* call routes here so in-flight & transcript recording cannot be bypassed. */
  protected async executeTrackedBroker<T>(
    entries: ReadonlyArray<{ method: string; pathAndQuery?: string; origin?: string; startedAt: number }>,
    spec: { kind: 'http' | 'http2'; req: BrokerHttpRequest; grant: Grant; signal: AbortSignal } | { kind: 'race'; reqs: BrokerHttpRequest[]; grant: Grant; signal: AbortSignal },
    onSuccess: (res: BrokerExchangeResult | Awaited<ReturnType<RequestBroker['executeRaceBurst']>>) => T,
    onError: (error: unknown) => never,
  ): Promise<T> {
    if (this.sessionAbort.signal.aborted) throw new Error('Verification RPC session closed.')
    const sig = AbortSignal.any([this.sessionAbort.signal, spec.signal]), ids = entries.map(e => this.transcript.beginInFlight(e))
    try {
      const res = spec.kind === 'race' ? await this.options.broker.executeRaceBurst(spec.reqs, spec.grant, sig)
        : spec.kind === 'http2' ? await this.options.broker.executeHttp2Exchange(spec.req, spec.grant, sig)
          : await this.options.broker.executeHttp(spec.req, spec.grant, sig)
      return onSuccess(res)
    } catch (error) { return onError(error) } finally { for (const id of ids) this.transcript.endInFlight(id) }
  }

  /** SSE/JSON frame parsing for `capability.seal` jsonPath selectors (bounded parse caps live here). */
  protected parseSealFrames(body: string, mediaType: string): unknown[] {
    return parseJsonOrSseFrames(body, mediaType)
  }

  protected handleCapabilitySeal(args: Record<string, unknown>, nonce: string): unknown {
    const exchangeId = typeof args.exchangeId === 'string' ? args.exchangeId.trim() : ''
    if (!exchangeId) throw new Error('capability.seal requires exchangeId referencing a host-recorded exchange.')
    const sourceRecord = this.transcript.get(exchangeId)
    if (!sourceRecord) throw new Error(`Unknown exchangeId "${exchangeId}" for capability.seal.`)

    // Validate arguments BEFORE consuming run/endpoint/exchange budget so malformed/retired calls never drain budget.
    const requestedSlot = typeof args.slot === 'string' ? args.slot.trim() : ''
    if (!requestedSlot) throw new Error('capability.seal requires a non-empty slot name.')
    const hopReceiptId = typeof args.hopReceiptId === 'string' && args.hopReceiptId.trim() ? args.hopReceiptId.trim() : typeof args.hopId === 'string' && args.hopId.trim() ? args.hopId.trim() : exchangeId
    const slot = this.resolveImmutableSlot(hopReceiptId, requestedSlot)
    formatDerivedHandle(hopReceiptId, slot)
    const kind = normalizeDerivedSecretKind(args.kind)
    const ttlMs = args.ttlMs === null ? null : typeof args.ttlMs === 'number' ? args.ttlMs : undefined
    if (ttlMs !== undefined && ttlMs !== null && (!Number.isFinite(ttlMs) || ttlMs < 0)) throw new Error('capability.seal ttlMs must be a non-negative finite number or null.')
    const allowedOrigins = Array.isArray(args.allowedOrigins) ? args.allowedOrigins.filter((v): v is string => typeof v === 'string' && v.trim().length > 0) : undefined
    if (args.regex !== undefined) throw new Error(SEAL_REGEX_RETIRED_ERROR)
    const hasStr = (v: unknown) => typeof v === 'string' && v.trim().length > 0
    const hasVal = (typeof args.value === 'string' && args.value.length > 0) || (typeof args.rawValue === 'string' && args.rawValue.length > 0)
    if (!hasStr(args.jsonPath) && !hasStr(args.header) && !hasStr(args.cookie) && !hasStr(args.setCookie) && !hasStr(args.locationQuery) && !hasStr(args.queryParam) && !hasVal) {
      throw new Error('capability.seal requires a selector: jsonPath, header, setCookie (or cookie), locationQuery (or queryParam), or value.')
    }
    return this.sealCapabilityFromExchange({
      args, nonce, exchangeId, sourceRecord, requestedSlot, hopReceiptId, slot, kind, ttlMs, allowedOrigins,
    })
  }

  private async handleAsyncAwaitResult(args: Record<string, unknown>, nonce: string): Promise<unknown> {
    const pollReqArgs = asRecord(args.pollRequest ?? args.request)
    if (!pollReqArgs) throw new Error('async.awaitResult requires a pollRequest object.')
    const matchPredicate = args.matchPredicate !== undefined ? asRecord(args.matchPredicate)
      : args.match !== undefined ? asRecord(args.match) : null
    // R3-H-2: Validate & compile regex predicates via safe-regex BEFORE consuming budget or issuing traffic.
    const compiledPredicate = compileAsyncMatchPredicate(matchPredicate)
    const profile: AsyncPollProfile | undefined = args.profile === 'fast_lab' || args.profile === 'wan' ? args.profile : undefined
    const timeoutMs = typeof args.timeoutMs === 'number' ? args.timeoutMs : undefined
    const intervalMs = typeof args.intervalMs === 'number' ? args.intervalMs : undefined
    const maxAttempts = typeof args.maxAttempts === 'number' ? args.maxAttempts : undefined

    const triggerExchangeId = typeof args.triggerExchangeId === 'string' && args.triggerExchangeId.trim()
      ? args.triggerExchangeId.trim()
      : undefined
    let tTriggerMs: number | undefined
    if (triggerExchangeId) {
      const triggerRec = this.transcript.get(triggerExchangeId)
      if (!triggerRec) throw new Error(`Unknown triggerExchangeId "${triggerExchangeId}" for async.awaitResult.`)
      tTriggerMs = triggerRec.startedAt
    } else if (typeof args.tTriggerMs === 'number' && Number.isFinite(args.tTriggerMs)) {
      tTriggerMs = args.tTriggerMs
    }

    const parsedPoll = this.parseHttpArgs(pollReqArgs), capArg = this.parseCapArg(pollReqArgs) ?? parsedPoll.liftedCap
    consumeRunAsyncPollCallBudget(this.options.runId, this.options.maxAsyncPollCallsPerRun)
    const mergedPollArgs = { ...pollReqArgs, ...(args.entityId !== undefined ? { entityId: args.entityId } : {}), ...(args.correlationId !== undefined ? { correlationId: args.correlationId } : {}), ...(args.correlationIds !== undefined ? { correlationIds: args.correlationIds } : {}) }
    return this.runAsyncAwaitPoll({
      args, nonce, pollReqArgs, compiledPredicate, profile, timeoutMs, intervalMs, maxAttempts, triggerExchangeId, tTriggerMs,
      parsedPoll, capArg, mergedPollArgs,
    })
  }

  private handleCompositeVerify(args: Record<string, unknown>): unknown {
    const rawReceipt = args.receipt !== undefined ? args.receipt : args
    const rawObj = asRecord(rawReceipt)
    if (!rawObj || !Array.isArray(rawObj.hops) || rawObj.hops.length === 0) {
      throw new Error('composite.verify requires a receipt object with a non-empty hops array.')
    }
    consumeRunCompositeVerifyBudget(this.options.runId, this.options.maxCompositeVerifiesPerRun ?? this.options.safetyBudgets?.maxCompositeVerifiesPerRun)
    // Security invariant: RPC callers can never weaken host-configured attackerPersonas, forbiddenShortcutPersonas, benchmarkMode, requireCleanSessionFlag, or signingKey.
    const verdict = this.verifyComposite(rawReceipt)
    const hops = rawObj.hops, ti = asRecord(rawObj.terminalImpact)
    const terminalHopId = typeof ti?.terminalHopId === 'string' ? ti.terminalHopId : ''
    const termHopObj = asRecord(hops.find(h => asRecord(h)?.hopId === terminalHopId) ?? hops[hops.length - 1])
    const termTarget = asRecord(termHopObj?.target)
    const rawRoute = typeof termTarget?.pathAndQuery === 'string' && termTarget.pathAndQuery.trim() ? termTarget.pathAndQuery.trim() : null
    const route = rawRoute ?? verdict.terminalEndpoint ?? null
    const strIds = (v: unknown): string[] => Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.length > 0) : []
    const termExIds = strIds(termHopObj?.exchangeIds)
    const terminalId = typeof ti?.terminalExchangeId === 'string' && ti.terminalExchangeId.trim()
      ? ti.terminalExchangeId.trim() : (termExIds.at(-1) ?? null)
    const exchangeIds = boundReceiptExchangeIds([...hops.flatMap(h => strIds(asRecord(h)?.exchangeIds)),
      ...strIds(ti?.preChainControlExchangeIds), ...strIds(ti?.postChainReadbackExchangeIds),
      ...strIds(ti?.textExportCorroborationExchangeIds)], terminalId, 'verify_rpc_composite_verify')
    return this.relayCompositeVerification({ verdict, rawObj, ti, hops, route, exchangeIds, termExIds })
  }
}

export interface LocalAttemptFactoryOptions extends LocalAttemptFactoryBaseOptions {
  createRpcOptions: (nonce: string, attempt: 1 | 2) => Omit<VerifyRpcSessionOptions, 'nonce'>
}

export function createLocalAttemptFactory(options: LocalAttemptFactoryOptions) {
  return buildLocalAttemptFactory(
    options,
    (nonce, attempt) => new VerifyRpcServer({ ...options.createRpcOptions(nonce, attempt), nonce }),
  )
}
