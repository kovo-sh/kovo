/**
 * `oob-custody` oracle (pure, sync, fail-closed) for `ssrf` / `xxe` / `blind_oob`. Confirms only an HTTP(S)
 * collector callback carrying the probe token whose HMAC binding (run, exchange, origin) the kernel re-verifies
 * (and the collector attested), received in [probe sent, ended + grace], plus a silent inert-carrier control twin
 * (own signed token, same origin/method/route/slot) watched at least as long as the probe callback took.
 * DNS-only hits never confirm; a fetched inert control means a generic prefetcher. A callback alone only proves
 * the target fetched an external URL — exactly what a by-design "test webhook" does — so confirmation also needs a
 * boundary tier: Tier A (`response_secret_readback`, the probe response echoes the broker's per-token secret, a
 * full-read fetch, or an async 2-step `afterRead` echo served before that readback closed; the secret may be the
 * internal sentinel's, attested by its `internal_hit` and admitted by the Tier B address-class / writer gate) or
 * Tier B: `internal_imds_boundary` (a host-attested `imds_hit` on the air-gapped internal IMDS sentinel) or
 * `internal_service_boundary` (a blind any-method `internal_hit` on the per-probe internal sentinel, ONLY under
 * host-attested address-class disjointness (public external, private internal base; co-hosted is the by-design
 * webhook shape) and a host-attested NON-privileged carrier writer) or
 * `internal_redirect_boundary` (the broker answered the probe's own HTTP callback with an attested 3xx to a per-probe
 * private sentinel the requester never sent, the target followed it, and a refused direct-internal twin proves the
 * private target otherwise filtered). Blind external-only custody, an unfollowed redirect included, fails closed as
 * `oob_external_blind_webhook_only`. Stored-trigger windows, control silence, the closed address class, direct-internal
 * refusal and per-probe sentinel attribution live in `oob-custody-trigger.ts`.
 */
import { bindEvidence } from '../support/evidence-binding.ts'
import { custodyWitness } from '../support/custody-token.ts'
import { planesWitnessAbsence } from '../support/plane-decode.ts'
import { verifySignedOobCustodyToken, type OobCustodyCode } from './flow-canary.ts'
import {
  ADDRESS_CLASS_REASONS,
  type AddressClassReject,
  admittedTier,
  atOrBefore,
  attestOobAddressClass,
  CONFIRMING_PROTOCOLS,
  CONTROL_WINDOW_REASONS,
  heldSecretIn,
  inClosedWindow,
  isHttpProtocol,
  type OobAddressClass,
  type OobCarrierWriter,
  type OobDirectInternalEvidence,
  type OobProbeWindow,
  plainObject,
  type OobTriggerEvidence,
  probeExclusiveSentinel,
  sha256Hex,
  verifyControlTriggerWindow,
  verifyStoredTriggerWindow,
} from '../support/oob-custody-trigger.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { internalGate, type InternalGate } from '../support/oob-internal-address-gate.ts'
import { normalizeHttpOrigin } from './sca-corroborated-cve.ts'

export type { OobAddressClass, OobTriggerEvidence } from '../support/oob-custody-trigger.ts'

export type OobCustodyVulnClass = 'ssrf' | 'xxe' | 'blind_oob'

/** One host collector receipt attributed to an arm's token. */
export interface OobCollectorHit {
  readonly token: string
  readonly tokenRunId: string
  /** Collector listener protocol (`http`, `https`, `tcp`, `dns`, ...); only `http` / `https` / `tcp` can confirm. */
  readonly protocol: string
  /** Host collector's own HMAC check; the kernel re-verifies independently and both must agree. */
  readonly hmacVerified: boolean
  readonly receivedAtMs: number
}

/** One request arm that carried a host-minted OOB token in `carrierSlot`. */
export interface OobCarrierArm extends OobCarrierWriter {
  readonly exchangeId: string
  /** `live` = fetchable carrier (probe); `inert` = non-fetching carrier of the same slot (control twin). */
  readonly carrierRole: 'live' | 'inert'
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly carrierSlot: string
  readonly token: string
  readonly startedAtMs: number
  readonly endedAtMs: number
  /** Collector watch for this arm's token closed at this time (all hits up to it are in `oobHits`). */
  readonly observedUntilMs: number
  readonly oobHits: readonly OobCollectorHit[]
}

/** Host canary-broker receipt for an SSRF companion canary (`readback_served` / `internal_hit` / `imds_hit`). */
export interface OobBoundaryReceipt {
  readonly token: string
  readonly tokenRunId: string
  readonly receiptKind: string
  readonly protocol: string
  readonly receivedAtMs: number
  /** Broker-attested sha256 hex of the served secret (`responseSecretSha256` / `imdsCanaryTokenSha256`). */
  readonly servedSecretSha256: string
}

/** Boundary-tier evidence: host transcript planes of probe / control plus broker receipts. */
export interface OobBoundaryEvidence extends OobDirectInternalEvidence {
  /** Tier A: host-held 128-bit hex `responseSecret` + broker `readback_served` / internal-sentinel `internal_hit`. */
  readonly readback?: {
    readonly responseSecret: string
    readonly receipt: OobBoundaryReceipt
  } | null
  /** Tier B: `imds_hit` / `internal_hit` on probe sentinel token(s), + probe-token 3xx `redirect_served` receipts. */
  readonly imdsReceipts?: readonly OobBoundaryReceipt[]
  /** Raw host address-class facts, classified by the kernel's closed `attestOobAddressClass` (`null` = unknown). */
  readonly addressClass?: OobAddressClass | null
  /** Every request plane of the probe (line, headers, body) as host-recorded. */
  readonly probeRequestText: string
  readonly probeResponseBody: string
  readonly controlRequestText: string
  readonly controlResponseBody: string
  /** Tier A async 2-step: the probe's `afterRead` readback exchange(s), started at/after the probe was sent. */
  readonly probeReadback?: OobProbeReadback | null
}

/** Host span (earliest start .. latest end) and planes of the probe's 2-step readback; body not in the probe plane. */
export interface OobProbeReadback {
  readonly startedAtMs: number
  readonly endedAtMs: number
  readonly requestText: string
  readonly responseText: string
}

export interface OobCustodyInput {
  readonly vulnClass: string
  readonly runId: string
  readonly hmacKey: string | Uint8Array
  readonly graceMs?: number
  readonly probe: OobCarrierArm
  readonly inertControl?: OobCarrierArm | null
  /** Tokens already spent as proof by earlier verdicts (replay guard). */
  readonly consumedTokens?: ReadonlySet<string>
  /** Tier A / Tier B evidence; absent = blind external callback (never confirms). */
  readonly boundary?: OobBoundaryEvidence | null
  /** Stored (create -> trigger) lineage; absent = first order (the narrow create-anchored window). */
  readonly trigger?: OobTriggerEvidence | null
}

/**
 * Legacy copy of the canonical causal `OobBoundaryTier` (`causal/effects/oob-blind-exec-effect.ts`), which callers
 * import. A type edge from here to that module closes a kernel file SCC, so 2B-5 deletes this copy; until then the
 * producer's two-way tier assignments (`prove-causal-oob-producer.ts`) pin both unions equal at compile time.
 */
export type OobBoundaryTier =
  | 'response_secret_readback'
  | 'internal_imds_boundary'
  | 'internal_service_boundary'
  | 'internal_redirect_boundary'

export type OobCustodyReasonCode =
  | 'confirmed'
  | 'oob_unsupported_class'
  | 'oob_malformed_input'
  | 'oob_no_hit'
  | 'oob_token_mismatch'
  | 'oob_dns_only'
  | 'oob_run_mismatch'
  | 'oob_hmac_unverified'
  | 'oob_bad_signature'
  | 'oob_replayed'
  | 'oob_token_minted_after_send'
  | 'oob_out_of_window'
  | 'oob_missing_inert_control'
  | 'oob_control_not_structural_twin'
  | 'oob_control_not_independent'
  | 'oob_control_token_unverified'
  | 'oob_control_window_too_short'
  | 'oob_inert_control_fetched'
  | 'oob_external_blind_webhook_only'
  | 'oob_readback_unattested'
  | 'oob_readback_echo_not_isolated'
  | 'oob_imds_unattested'
  | 'oob_imds_control_overlap'
  | 'oob_internal_unattested'
  | 'oob_internal_control_overlap'
  | AddressClassReject
  | 'oob_control_trigger_missing'

export interface OobCustodyVerdict {
  readonly oracle: 'oob_custody'
  readonly confirmed: boolean
  readonly reasonCode: OobCustodyReasonCode
  readonly reason: string
  readonly probeExchangeId: string | null
  readonly controlExchangeId: string | null
  readonly hitReceivedAtMs: number | null
  readonly boundaryTier: OobBoundaryTier | null
}

const SUPPORTED_CLASSES: ReadonlySet<string> = new Set(['ssrf', 'xxe', 'blind_oob'])
// Kernel-local `run-safety-budgets.ts` grace mirrors (pinned by `tests/kernel-plane-decode-polarity.test.ts`).
// kovo-cap: physical:OOB_CUSTODY_GRACE_MAX_MS — mirrors registered `OOB_CUSTODY_GRACE_MAX_MS`.
const OOB_CUSTODY_GRACE_MAX_MS = 60_000
// kovo-cap: physical:OOB_CUSTODY_GRACE_DEFAULT_MS — mirrors registered `OOB_CUSTODY_GRACE_DEFAULT_MS`.
const OOB_CUSTODY_GRACE_DEFAULT_MS = 15_000
/** Kernel-side cap mirrored from `verifySignedOobCustodyToken` (token age at receipt). */
const TOKEN_AGE_CAP_MS = 600_000
const MAX_HITS_PER_ARM = 64
const MAX_FIELD_CHARS = 2048
// kovo-cap: physical:OOB_PLANE_CHARS — one raw plane (decoded views are bounded by `plane-decode.ts`).
const MAX_PLANE_CHARS = 1_048_576
const MAX_BOUNDARY_RECEIPTS = 64
const RESPONSE_SECRET_RE = /^[0-9a-f]{32}$/
const SHA256_HEX_RE = /^[0-9a-f]{64}$/

/** Hit-stage ordering: the furthest stage any hit reached decides the rejection reason. */
const HIT_STAGES: readonly OobCustodyReasonCode[] = Object.freeze([
  'oob_token_mismatch',
  'oob_dns_only',
  'oob_run_mismatch',
  'oob_hmac_unverified',
  'oob_bad_signature',
  'oob_replayed',
  'oob_token_minted_after_send',
  'oob_out_of_window',
  'confirmed',
])

/** The settle grace past the probe's end (validated in `evaluateOobCustody`). */
const graceMs = (input: OobCustodyInput): number => input.graceMs ?? OOB_CUSTODY_GRACE_DEFAULT_MS

function verdict(
  reasonCode: OobCustodyReasonCode,
  reason: string,
  probeExchangeId: string | null = null,
  controlExchangeId: string | null = null,
  hitReceivedAtMs: number | null = null,
  boundaryTier: OobBoundaryTier | null = null,
): OobCustodyVerdict {
  return Object.freeze({
    oracle: 'oob_custody' as const,
    confirmed: reasonCode === 'confirmed',
    reasonCode,
    reason,
    probeExchangeId,
    controlExchangeId,
    hitReceivedAtMs,
    boundaryTier: reasonCode === 'confirmed' ? boundaryTier : null,
  })
}

const okText = (v: unknown): v is string =>
  typeof v === 'string' && v.length > 0 && v.length <= MAX_FIELD_CHARS
const okMs = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0

/** `kovo-oob1.<issuedAtMs>.<sig>` issued-at, or null (format itself is re-checked by the signature verifier). */
function tokenIssuedAtMs(token: string): number | null {
  const parts = token.split('.')
  if (parts.length !== 3) return null
  const n = Number(parts[1])
  return Number.isSafeInteger(n) && n > 0 ? n : null
}

function armShapeOk(a: OobCarrierArm | null | undefined): a is OobCarrierArm {
  if (!a || typeof a !== 'object') return false
  if (!okText(a.exchangeId) || !okText(a.origin) || !okText(a.method) || !okText(a.pathTemplate))
    return false
  if (!okText(a.carrierSlot) || !okText(a.token) || normalizeHttpOrigin(a.origin) === null)
    return false
  if (!okMs(a.startedAtMs) || !okMs(a.endedAtMs) || !okMs(a.observedUntilMs)) return false
  if (a.endedAtMs < a.startedAtMs || a.observedUntilMs < a.endedAtMs) return false
  return Array.isArray(a.oobHits) && a.oobHits.length <= MAX_HITS_PER_ARM
}

function signatureCode(
  token: string,
  arm: OobCarrierArm,
  input: OobCustodyInput,
  atMs: number,
): OobCustodyCode {
  return verifySignedOobCustodyToken(token, {
    runNonce: input.runId,
    probeExchangeId: arm.exchangeId,
    targetOrigin: arm.origin,
    hmacKey: input.hmacKey,
    receivedAtMs: atMs,
    windowMs: TOKEN_AGE_CAP_MS,
    // A non-`Set` replay ledger reaches the verifier as-is and fails closed (never silently emptied).
    consumedTokens: (input.consumedTokens ?? new Set<string>()) as Set<string>,
  }).reasonCode
}

/** Furthest stage one probe hit reaches; `confirmed` = HTTP(S) / TCP, run-bound, doubly HMAC-verified, in window. */
function hitStage(
  hit: OobCollectorHit,
  input: OobCustodyInput,
  w: OobProbeWindow,
): OobCustodyReasonCode {
  const probe = input.probe
  if (!hit || typeof hit !== 'object' || hit.token !== probe.token || !okMs(hit.receivedAtMs))
    return 'oob_token_mismatch'
  if (typeof hit.protocol !== 'string' || !CONFIRMING_PROTOCOLS.has(hit.protocol.toLowerCase()))
    return 'oob_dns_only'
  if (hit.tokenRunId !== input.runId) return 'oob_run_mismatch'
  if (hit.hmacVerified !== true) return 'oob_hmac_unverified'
  const sig = signatureCode(hit.token, probe, input, hit.receivedAtMs)
  if (sig === 'oob_replayed') return 'oob_replayed'
  if (sig === 'oob_out_of_window') return 'oob_out_of_window'
  if (sig !== 'ok') return 'oob_bad_signature'
  const issuedAt = tokenIssuedAtMs(hit.token)
  if (issuedAt === null || issuedAt > probe.startedAtMs) return 'oob_token_minted_after_send'
  // 1ms host clock: a same-millisecond loopback callback lands exactly at the window open (the token predates the send).
  if (!inClosedWindow(hit.receivedAtMs, w.openMs, w.endMs + graceMs(input)))
    return 'oob_out_of_window'
  return 'confirmed'
}

const HIT_REASONS: Readonly<Record<string, string>> = Object.freeze({
  oob_token_mismatch: 'no collector hit carries the probe token',
  oob_dns_only:
    'only non-HTTP (DNS) callbacks observed; resolver or prefetch noise cannot prove a server-side fetch',
  oob_run_mismatch: 'collector hit is bound to a different run',
  oob_hmac_unverified: 'host collector did not verify the token HMAC',
  oob_bad_signature: 'kernel HMAC re-verification of the probe token failed',
  oob_replayed: 'probe token was already spent as proof',
  oob_token_minted_after_send: 'probe token was issued after the probe request was sent',
  oob_out_of_window: 'callback arrived outside [probe sent, probe ended + grace]',
})

/** Pure synchronous OOB custody verdict over a probe arm and its inert-carrier control twin. */
export function evaluateOobCustody(input: OobCustodyInput): OobCustodyVerdict {
  if (!input || typeof input !== 'object' || !SUPPORTED_CLASSES.has(String(input.vulnClass))) {
    return verdict('oob_unsupported_class', 'oob-custody covers ssrf, xxe and blind_oob only')
  }
  const grace = graceMs(input)
  const probe = input.probe
  if (
    !okText(input.runId) ||
    !Number.isSafeInteger(grace) ||
    grace < 0 ||
    grace > OOB_CUSTODY_GRACE_MAX_MS
  ) {
    return verdict('oob_malformed_input', 'runId or graceMs is missing or out of bounds')
  }
  if (!armShapeOk(probe) || probe.carrierRole !== 'live') {
    return verdict('oob_malformed_input', 'probe arm is malformed or is not the live carrier')
  }
  if (probe.oobHits.length === 0)
    return verdict('oob_no_hit', 'collector observed no callback for the probe', probe.exchangeId)
  const win = verifyStoredTriggerWindow(input.trigger, probe)
  if (win.code !== 'ok') return verdict(win.code, win.reason, probe.exchangeId)
  const w = win.window
  let best = -1
  let hitAt: number | null = null
  let httpHitAt: number | null = null
  for (const hit of probe.oobHits) {
    const code = hitStage(hit, input, w)
    best = Math.max(best, HIT_STAGES.indexOf(code))
    // Earliest confirming callback = the probe's observed latency (bounds the control's required watch).
    if (code === 'confirmed') {
      const at = hit.receivedAtMs
      hitAt = hitAt === null ? at : Math.min(hitAt, at)
      if (isHttpProtocol(hit.protocol.toLowerCase()))
        httpHitAt = httpHitAt === null ? at : Math.min(httpHitAt, at)
    }
  }
  const probeCode = HIT_STAGES[best] ?? 'oob_token_mismatch'
  if (probeCode !== 'confirmed' || hitAt === null) {
    return verdict(probeCode, HIT_REASONS[probeCode] ?? 'probe callback rejected', probe.exchangeId)
  }

  const ctrl = input.inertControl
  if (ctrl === null || ctrl === undefined) {
    return verdict(
      'oob_missing_inert_control',
      'no inert-carrier control twin; generic URL prefetch cannot be excluded',
      probe.exchangeId,
    )
  }
  if (!armShapeOk(ctrl) || ctrl.carrierRole !== 'inert') {
    return verdict(
      'oob_malformed_input',
      'inert control arm is malformed or is not an inert carrier',
      probe.exchangeId,
    )
  }
  const cid = ctrl.exchangeId
  if (!sameShape(ctrl, probe)) {
    return verdict(
      'oob_control_not_structural_twin',
      'control differs from the probe in origin, method, route or carrier slot',
      probe.exchangeId,
      cid,
    )
  }
  if (cid === probe.exchangeId || ctrl.token === probe.token) {
    return verdict(
      'oob_control_not_independent',
      'control reuses the probe exchange or token',
      probe.exchangeId,
      cid,
    )
  }
  const ctrlIssued = tokenIssuedAtMs(ctrl.token)
  if (
    signatureCode(ctrl.token, ctrl, input, ctrl.observedUntilMs) !== 'ok' ||
    ctrlIssued === null ||
    ctrlIssued > ctrl.startedAtMs
  ) {
    return verdict(
      'oob_control_token_unverified',
      'control token is not a host-minted run/exchange-bound token',
      probe.exchangeId,
      cid,
    )
  }
  const watch = verifyControlTriggerWindow(w, ctrl, probe, grace, hitAt)
  if (watch !== 'ok') return verdict(watch, CONTROL_WINDOW_REASONS[watch], probe.exchangeId, cid)
  if (ctrl.oobHits.length !== 0) {
    return verdict(
      'oob_inert_control_fetched',
      'inert-carrier control also triggered a callback (generic prefetch/crawl)',
      probe.exchangeId,
      cid,
    )
  }
  const tier = boundaryTier(input, ctrl, httpHitAt, w)
  if (tier.code === 'oob_malformed_input') {
    return verdict(tier.code, 'boundary evidence planes are malformed', probe.exchangeId, cid)
  }
  if (tier.code !== 'ok')
    return verdict(tier.code, BOUNDARY_REASONS[tier.code], probe.exchangeId, cid)
  const httpTier =
    tier.tier === 'internal_imds_boundary' || tier.tier === 'internal_redirect_boundary'
  const httpWatch =
    httpHitAt === null
      ? 'oob_control_window_too_short'
      : verifyControlTriggerWindow(w, ctrl, probe, grace, httpHitAt)
  if (httpTier && httpWatch !== 'ok')
    return verdict(httpWatch, CONTROL_WINDOW_REASONS[httpWatch], probe.exchangeId, cid)
  const confirmedAt = httpTier ? httpHitAt : hitAt
  const why =
    tier.tier === 'response_secret_readback'
      ? 'probe response read back the broker secret'
      : tier.tier === 'internal_imds_boundary'
        ? 'target reached the internal IMDS sentinel'
        : tier.tier === 'internal_redirect_boundary'
          ? 'target followed a broker-attested 3xx into a private sentinel it was never sent'
          : 'target reached the internal service sentinel across a host-attested public/private address boundary'
  const msg = `HTTP callback with kernel-verified run-bound token, silent inert twin; ${why}`
  return verdict('confirmed', msg, probe.exchangeId, cid, confirmedAt, tier.tier)
}

type BoundaryCode =
  | 'oob_external_blind_webhook_only'
  | 'oob_readback_unattested'
  | 'oob_readback_echo_not_isolated'
  | 'oob_imds_unattested'
  | 'oob_imds_control_overlap'
  | 'oob_internal_unattested'
  | 'oob_internal_control_overlap'
  | AddressClassReject
type TierResult =
  | { readonly code: 'ok'; readonly tier: OobBoundaryTier }
  | { readonly code: BoundaryCode | 'oob_malformed_input' }

const BOUNDARY_REASONS: Readonly<Record<BoundaryCode, string>> = Object.freeze({
  oob_external_blind_webhook_only:
    'blind external callback only (by-design webhook shape); no secret readback or internal boundary hit',
  oob_readback_unattested:
    'responseSecret readback is not bound to a broker-attested readback_served receipt in the probe (or afterRead) window',
  oob_readback_echo_not_isolated:
    'responseSecret appears in a request plane or in the inert control response (echo, not a fetch)',
  oob_imds_unattested:
    'IMDS receipt is not a run-bound, broker-attested HTTP imds_hit in the probe window',
  oob_imds_control_overlap:
    'an IMDS receipt falls inside the inert control watch, so it cannot be attributed to the probe',
  oob_internal_unattested:
    'internal sentinel receipt is not a run-bound, broker-attested HTTP internal_hit in the probe window',
  oob_internal_control_overlap:
    'an internal sentinel receipt falls inside the inert control watch, so it cannot be attributed to the probe',
  ...ADDRESS_CLASS_REASONS,
})

const okPlane = (v: unknown): v is string => typeof v === 'string' && v.length <= MAX_PLANE_CHARS
/** Evidence-bound probe twin (origin, method, route, slot) of the inert and direct-internal control arms. */
type TwinShape = Pick<OobCarrierArm, 'origin' | 'method' | 'pathTemplate' | 'carrierSlot'>
const sameShape = (a: TwinShape, probe: TwinShape): boolean =>
  bindEvidence([{ dimension: 'origin', claim: probe.origin, citation: a.origin }]).bound &&
  a.method.toUpperCase() === probe.method.toUpperCase() &&
  a.pathTemplate === probe.pathTemplate &&
  a.carrierSlot === probe.carrierSlot
const DIRECT_PORTS = { sameShape, fold: foldStatus }

/** Run-bound HTTP(S) / TCP broker receipt of one of `kinds`, attested by a sha256 digest, not the control's token. */
function receiptOk(
  r: OobBoundaryReceipt | null | undefined,
  kinds: ReadonlySet<string> | 'redirect_served',
  input: OobCustodyInput,
  ctrl: OobCarrierArm,
): boolean {
  if (
    !r ||
    typeof r !== 'object' ||
    !(typeof kinds === 'string' ? r.receiptKind === kinds : kinds.has(r.receiptKind)) ||
    !okText(r.token) ||
    r.token === ctrl.token
  )
    return false
  if (r.tokenRunId !== input.runId || !okMs(r.receivedAtMs)) return false
  if (typeof r.protocol !== 'string') return false
  const proto = r.protocol.toLowerCase()
  // IMDS endpoints and 3xx hops are strictly HTTP(S); raw TCP cannot witness `imds_hit` / `redirect_served`.
  const httpOnly = r.receiptKind === 'imds_hit' || r.receiptKind === 'redirect_served'
  if (httpOnly ? !isHttpProtocol(proto) : !CONFIRMING_PROTOCOLS.has(proto)) return false
  return typeof r.servedSecretSha256 === 'string' && SHA256_HEX_RE.test(r.servedSecretSha256)
}

/** Tier A: the receipt-attested broker secret echoed by the probe response or its 2-step `afterRead` readback. */
function readbackTier(
  b: OobBoundaryEvidence,
  input: OobCustodyInput,
  ctrl: OobCarrierArm,
  w: OobProbeWindow,
  gate: InternalGate,
): TierResult | null {
  const rb = b.readback
  if (rb === null || rb === undefined) return null
  const p = input.probe
  const secret = typeof rb === 'object' ? rb.responseSecret : undefined
  if (
    typeof secret !== 'string' ||
    !RESPONSE_SECRET_RE.test(secret) ||
    !receiptOk(rb.receipt, READBACK_KINDS, input, ctrl)
  ) {
    return { code: 'oob_readback_unattested' }
  }
  const after = b.probeReadback ?? null
  const at = rb.receipt.receivedAtMs
  // Never past the probe callback window (served by the same fetch), however late the afterRead closed.
  const endMs = Math.min(
    after ? Math.max(w.endMs, after.endedAtMs) : w.endMs,
    w.endMs + graceMs(input),
  )
  if (rb.receipt.servedSecretSha256 !== sha256Hex(secret) || !inClosedWindow(at, w.openMs, endMs)) {
    return { code: 'oob_readback_unattested' }
  }
  const planes = [
    b.probeRequestText,
    b.controlRequestText,
    b.controlResponseBody,
    after?.requestText ?? '',
  ]
  // C84-W3: the one custody matcher (text, raw-byte hex / UTF-8 / base64, every decode depth); exhausted = held.
  if (!custodyWitness(planes, secret, 'absence')) return { code: 'oob_readback_echo_not_isolated' }
  // After the isolation veto: an unbound / spent token never lifts the internal_hit veto over Tier B.
  if (!readbackTokenBound(rb.receipt, input)) return { code: 'oob_readback_unattested' }
  const echoes = (body: string): boolean => body.toLowerCase().includes(secret)
  const echoed =
    (atOrBefore(at, p.endedAtMs) && echoes(b.probeResponseBody)) ||
    (after !== null && atOrBefore(at, after.endedAtMs) && echoes(after.responseText))
  if (!echoed) return null
  const tier = rb.receipt.receiptKind === 'internal_hit' ? gate([rb.receipt]) : 'ok'
  return tier === 'ok' || admittedTier(tier)
    ? { code: 'ok', tier: 'response_secret_readback' }
    : { code: tier }
}

/** Unspent readback token: an unsigned companion, or the probe's own (HMAC + age at receipt, minted pre-send). */
function readbackTokenBound(r: OobBoundaryReceipt, input: OobCustodyInput): boolean {
  const spent = input.consumedTokens ?? new Set<string>()
  if (!(spent instanceof Set) || spent.has(r.token)) return false
  if (r.token !== input.probe.token) return !r.token.startsWith('kovo-oob1.')
  const issued = tokenIssuedAtMs(r.token) ?? Infinity
  return (
    issued <= input.probe.startedAtMs &&
    signatureCode(r.token, input.probe, input, r.receivedAtMs) === 'ok'
  )
}

/** A present `probeReadback` is a well-formed span that opened at/after the probe was sent. */
function probeReadbackOk(r: OobProbeReadback | null | undefined, probe: OobCarrierArm): boolean {
  if (r === null || r === undefined) return true
  if (typeof r !== 'object' || !okPlane(r.requestText) || !okPlane(r.responseText)) return false
  return (
    okMs(r.startedAtMs) &&
    okMs(r.endedAtMs) &&
    r.startedAtMs >= probe.startedAtMs &&
    r.endedAtMs >= r.startedAtMs
  )
}

/** Tier A readback receipts: the external readback secret, or the internal sentinel's secret it served. */
const READBACK_KINDS: ReadonlySet<string> = new Set(['readback_served', 'internal_hit'])
const IMDS_KINDS: ReadonlySet<string> = new Set(['imds_hit'])
const INTERNAL_KINDS: ReadonlySet<string> = new Set(['internal_hit'])

/** A present `readback` is a plain object: hex `responseSecret` + plain-object receipt of an exact Tier A kind. */
function readbackShapeOk(rb: unknown): boolean {
  if (!plainObject(rb) || typeof rb.responseSecret !== 'string') return false
  const r = rb.receipt
  return (
    RESPONSE_SECRET_RE.test(rb.responseSecret) &&
    plainObject(r) &&
    typeof r.receiptKind === 'string' &&
    READBACK_KINDS.has(r.receiptKind) &&
    okText(r.token) &&
    typeof r.tokenRunId === 'string' &&
    typeof r.protocol === 'string' &&
    okMs(r.receivedAtMs) &&
    typeof r.servedSecretSha256 === 'string' &&
    SHA256_HEX_RE.test(r.servedSecretSha256)
  )
}

/**
 * Tier B: every internal sentinel receipt (run-shared IMDS sentinel: stray hits void attribution) lies in the probe
 * window (1ms host clock: a same-millisecond loopback hit lands at its open), on a token distinct from the probe and
 * control carriers (dual-token), and none in the control watch unless `probeExclusiveSentinel` attributes it to the
 * probe alone. Any blind `internal_hit` further needs the closed address class to admit it (else a co-hosted webhook
 * could mint it), and its served secret absent from every request / control plane (a shared cached fetch is not
 * probe-attributable).
 */
function internalTier(
  b: OobBoundaryEvidence,
  input: OobCustodyInput,
  ctrl: OobCarrierArm,
  httpHitAt: number | null,
  w: OobProbeWindow,
  gate: InternalGate,
): TierResult | null {
  const rs = b.imdsReceipts
  if (rs === undefined || (Array.isArray(rs) && rs.length === 0)) return null
  if (!Array.isArray(rs) || rs.length > MAX_BOUNDARY_RECEIPTS)
    return { code: 'oob_imds_unattested' }
  const p = input.probe
  const end = w.endMs + graceMs(input)
  const ctrlPlanes = [b.controlRequestText, b.controlResponseBody]
  const watch = { openMs: ctrl.startedAtMs, closeMs: ctrl.observedUntilMs }
  const hops = rs.filter(
    d => Boolean(d) && d.token === p.token && receiptOk(d, 'redirect_served', input, ctrl),
  )
  let internal = false
  let imds = false
  for (const r of rs) {
    const kind = Boolean(r) && typeof r === 'object' ? r.receiptKind : undefined
    // A 3xx hop is a receipt on the probe's own callback; it is attributed with the internal sentinel it names.
    const isRedirect = kind === 'redirect_served'
    const isInternal = kind === 'internal_hit' || isRedirect
    const unattested = isInternal ? 'oob_internal_unattested' : 'oob_imds_unattested'
    const kinds = isRedirect ? 'redirect_served' : isInternal ? INTERNAL_KINDS : IMDS_KINDS
    if (!receiptOk(r, kinds, input, ctrl) || (r.token === p.token) !== isRedirect)
      return { code: unattested }
    if (
      inClosedWindow(r.receivedAtMs, watch.openMs, watch.closeMs) &&
      !probeExclusiveSentinel(r, hops, p.token, watch, ctrlPlanes, httpHitAt, w.stored !== null)
    )
      return { code: isInternal ? 'oob_internal_control_overlap' : 'oob_imds_control_overlap' }
    if (!inClosedWindow(r.receivedAtMs, w.openMs, end)) return { code: unattested }
    internal ||= kind === 'internal_hit'
    imds ||= !isInternal
  }
  // A redirect the target never followed is exactly the by-design webhook shape.
  if (!internal && !imds) return { code: 'oob_external_blind_webhook_only' }
  if (!internal)
    return httpHitAt !== null
      ? { code: 'ok', tier: 'internal_imds_boundary' }
      : { code: 'oob_imds_unattested' }
  const hits = rs.filter(r => r.receiptKind === 'internal_hit')
  const digests = new Set(hits.map(r => r.servedSecretSha256))
  const iso = [
    b.probeRequestText,
    b.controlRequestText,
    b.controlResponseBody,
    b.probeReadback?.requestText ?? '',
  ]
  if (!planesWitnessAbsence(iso, heldSecretIn(digests)))
    return { code: 'oob_readback_echo_not_isolated' }
  const tier = gate(hits)
  return admittedTier(tier) ? { code: 'ok', tier } : { code: tier }
}

/** First proven tier (A before B); otherwise the most specific tier failure, else the blind-webhook veto. */
function boundaryTier(
  input: OobCustodyInput,
  ctrl: OobCarrierArm,
  httpHitAt: number | null,
  w: OobProbeWindow,
): TierResult {
  const b = input.boundary
  const blind: TierResult = { code: 'oob_external_blind_webhook_only' }
  if (b === null || b === undefined) return blind
  if (typeof b !== 'object') return { code: 'oob_malformed_input' }
  const planes = [
    b.probeRequestText,
    b.probeResponseBody,
    b.controlRequestText,
    b.controlResponseBody,
  ]
  if (!planes.every(okPlane) || !probeReadbackOk(b.probeReadback, input.probe))
    return { code: 'oob_malformed_input' }
  // A present readback that is malformed or of a lookalike kind fails closed; it is never re-read as Tier B.
  if (b.readback !== null && b.readback !== undefined && !readbackShapeOk(b.readback))
    return { code: 'oob_readback_unattested' }
  const redirectOk = (d: OobBoundaryReceipt) => receiptOk(d, 'redirect_served', input, ctrl)
  const ports = { ...DIRECT_PORTS, graceMs: graceMs(input), redirectOk }
  const gate = internalGate(b, input.probe, ctrl, httpHitAt, ports)
  const a = readbackTier(b, input, ctrl, w, gate)
  if (a?.code === 'ok') return a
  // An isolation veto on the internal sentinel's own secret also voids the blind tier over that receipt plane.
  if (
    a?.code === 'oob_readback_echo_not_isolated' &&
    b.readback?.receipt.receiptKind === 'internal_hit'
  )
    return a
  const i = internalTier(b, input, ctrl, httpHitAt, w, gate)
  if (i?.code === 'ok') return i
  return a ?? i ?? blind
}

/** Host-forwarded K4 tier, stamped on a host OOB event ONLY from a confirmed `evaluateOobCustody` verdict. */
export interface OobReceiptCustodyBoundary {
  readonly tier: OobBoundaryTier
  readonly probeExchangeId: string
}

const BOUNDARY_TIERS: ReadonlySet<string> = new Set<OobBoundaryTier>([
  'response_secret_readback',
  'internal_imds_boundary',
  'internal_service_boundary',
  'internal_redirect_boundary',
])

/** K4 receipt parity (`rule === 'oob'`): every cited event carries a tier bound to the unique carrier exchange. */
export function oobReceiptBoundaryCode(
  events: readonly { readonly custodyBoundary?: OobReceiptCustodyBoundary | null }[],
  carrierExchangeId: string,
): 'ok' | 'oob_external_blind_webhook_only' {
  const bound = (b: OobReceiptCustodyBoundary | null | undefined): boolean =>
    Boolean(b) &&
    typeof b === 'object' &&
    BOUNDARY_TIERS.has(b!.tier) &&
    okText(b!.probeExchangeId) &&
    b!.probeExchangeId === carrierExchangeId
  return events.length > 0 && events.every(e => bound(e?.custodyBoundary))
    ? 'ok'
    : 'oob_external_blind_webhook_only'
}
