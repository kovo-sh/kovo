/**
 * `oob-custody` oracle (pure, sync, fail-closed) for `ssrf` / `xxe` / `blind_oob`. Confirms only an HTTP(S)
 * collector callback carrying the probe token whose HMAC binding (run, exchange, origin) the kernel re-verifies
 * (and the collector attested), received in [probe sent, ended + grace], plus a silent inert-carrier control twin
 * (own signed token, same origin/method/route/slot) watched at least as long as the probe callback took.
 * DNS-only hits never confirm; a fetched inert control means a generic prefetcher. A callback alone only proves
 * the target fetched an external URL — exactly what a by-design "test webhook" does — so confirmation also needs a
 * boundary tier: Tier A (`response_secret_readback`, the probe response echoes the broker's per-token secret, a
 * full-read fetch, or an async 2-step `afterRead` echo served before that readback closed; the secret may be the
 * internal sentinel's, attested by its `internal_hit`) or Tier B: `internal_imds_boundary` (a host-attested `imds_hit`
 * on the air-gapped internal IMDS sentinel) or `internal_service_boundary` (a blind any-method `internal_hit` on the
 * per-probe internal sentinel, ONLY under host-attested address-class disjointness: external callback base
 * non-private, internal base private; a co-hosted private external base is the by-design webhook shape). Blind
 * external-only custody fails closed as `oob_external_blind_webhook_only`.
 */
import { hash } from 'node:crypto'
import { bindEvidence } from '../support/evidence-binding.ts'
import { verifySignedOobCustodyToken, type OobCustodyCode } from './flow-canary.ts'
import { normalizeHttpOrigin } from './sca-corroborated-cve.ts'

export type OobCustodyVulnClass = 'ssrf' | 'xxe' | 'blind_oob'

/** One host collector receipt attributed to an arm's token. */
export interface OobCollectorHit {
  readonly token: string
  readonly tokenRunId: string
  /** Collector listener protocol (`http`, `https`, `dns`, ...); only `http` / `https` can confirm. */
  readonly protocol: string
  /** Host collector's own HMAC check; the kernel re-verifies independently and both must agree. */
  readonly hmacVerified: boolean
  readonly receivedAtMs: number
}

/** One request arm that carried a host-minted OOB token in `carrierSlot`. */
export interface OobCarrierArm {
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
export interface OobBoundaryEvidence {
  /** Tier A: host-held 128-bit hex `responseSecret` + broker `readback_served` / internal-sentinel `internal_hit`. */
  readonly readback?: {
    readonly responseSecret: string
    readonly receipt: OobBoundaryReceipt
  } | null
  /** Tier B: every broker receipt (`imds_hit` / `internal_hit`) on the probe's internal sentinel token(s). */
  readonly imdsReceipts?: readonly OobBoundaryReceipt[]
  /** Host-verified raw address class of the external callback / internal sentinel bases (`null` = unknown). */
  readonly addressClass?: OobAddressClass | null
  /** Every request plane of the probe (line, headers, body) as host-recorded. */
  readonly probeRequestText: string
  readonly probeResponseBody: string
  readonly controlRequestText: string
  readonly controlResponseBody: string
  /** Tier A async 2-step: the probe's `afterRead` readback exchange(s), started at/after the probe was sent. */
  readonly probeReadback?: OobProbeReadback | null
}

/** Blind `internal_hit` confirms only when `externalIsPrivate === false && internalIsPrivate === true`. */
export interface OobAddressClass {
  readonly externalIsPrivate: boolean | null
  readonly internalIsPrivate: boolean | null
}

/** Host span (earliest start .. latest end) and planes of the probe's 2-step readback; body not in the probe plane. */
export interface OobProbeReadback {
  readonly startedAtMs: number
  readonly endedAtMs: number
  readonly requestText: string
  readonly responseBody: string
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
}

export type OobBoundaryTier =
  | 'response_secret_readback'
  | 'internal_imds_boundary'
  | 'internal_service_boundary'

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
  | 'oob_internal_address_class_unattested'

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
const CONFIRMING_PROTOCOLS: ReadonlySet<string> = new Set(['http', 'https'])
const MAX_GRACE_MS = 60_000
const FALLBACK_GRACE_MS = 15_000
/** Kernel-side cap mirrored from `verifySignedOobCustodyToken` (token age at receipt). */
const TOKEN_AGE_CAP_MS = 600_000
const MAX_HITS_PER_ARM = 64
const MAX_FIELD_CHARS = 2048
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

/** Furthest stage one probe hit reaches; `confirmed` = HTTP(S), run-bound, doubly HMAC-verified, in window. */
function hitStage(
  hit: OobCollectorHit,
  input: OobCustodyInput,
  windowEndMs: number,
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
  // 1ms host clock: a same-millisecond loopback callback lands exactly at `startedAtMs` (the token predates the send).
  if (!(hit.receivedAtMs >= probe.startedAtMs && hit.receivedAtMs <= windowEndMs))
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
  const grace = input.graceMs ?? FALLBACK_GRACE_MS
  const probe = input.probe
  if (!okText(input.runId) || !Number.isSafeInteger(grace) || grace < 0 || grace > MAX_GRACE_MS) {
    return verdict('oob_malformed_input', 'runId or graceMs is missing or out of bounds')
  }
  if (!armShapeOk(probe) || probe.carrierRole !== 'live') {
    return verdict('oob_malformed_input', 'probe arm is malformed or is not the live carrier')
  }
  if (probe.oobHits.length === 0)
    return verdict('oob_no_hit', 'collector observed no callback for the probe', probe.exchangeId)

  const windowEndMs = probe.endedAtMs + grace
  let best = -1
  let hitAt: number | null = null
  for (const hit of probe.oobHits) {
    const code = hitStage(hit, input, windowEndMs)
    best = Math.max(best, HIT_STAGES.indexOf(code))
    // Earliest confirming callback = the probe's observed latency (bounds the control's required watch).
    if (code === 'confirmed' && (hitAt === null || hit.receivedAtMs < hitAt))
      hitAt = hit.receivedAtMs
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
  const sameShape =
    bindEvidence([{ dimension: 'origin', claim: probe.origin, citation: ctrl.origin }]).bound &&
    ctrl.method.toUpperCase() === probe.method.toUpperCase() &&
    ctrl.pathTemplate === probe.pathTemplate &&
    ctrl.carrierSlot === probe.carrierSlot
  if (!sameShape) {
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
  if (ctrl.observedUntilMs - ctrl.startedAtMs < hitAt - probe.startedAtMs) {
    return verdict(
      'oob_control_window_too_short',
      'control was watched for less time than the probe callback took',
      probe.exchangeId,
      cid,
    )
  }
  if (ctrl.oobHits.length !== 0) {
    return verdict(
      'oob_inert_control_fetched',
      'inert-carrier control also triggered a callback (generic prefetch/crawl)',
      probe.exchangeId,
      cid,
    )
  }
  const tier = boundaryTier(input, ctrl)
  if (tier.code === 'oob_malformed_input') {
    return verdict(tier.code, 'boundary evidence planes are malformed', probe.exchangeId, cid)
  }
  if (tier.code !== 'ok')
    return verdict(tier.code, BOUNDARY_REASONS[tier.code], probe.exchangeId, cid)
  const why =
    tier.tier === 'response_secret_readback'
      ? 'probe response read back the broker secret'
      : tier.tier === 'internal_imds_boundary'
        ? 'target reached the internal IMDS sentinel'
        : 'target reached the internal service sentinel across a host-attested public/private address boundary'
  const msg = `HTTP callback with kernel-verified run-bound token, silent inert twin; ${why}`
  return verdict('confirmed', msg, probe.exchangeId, cid, hitAt, tier.tier)
}

type BoundaryCode =
  | 'oob_external_blind_webhook_only'
  | 'oob_readback_unattested'
  | 'oob_readback_echo_not_isolated'
  | 'oob_imds_unattested'
  | 'oob_imds_control_overlap'
  | 'oob_internal_unattested'
  | 'oob_internal_control_overlap'
  | 'oob_internal_address_class_unattested'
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
  oob_internal_address_class_unattested:
    'blind internal_hit without host-attested address-class disjointness (external non-private, internal private)',
})

const okPlane = (v: unknown): v is string => typeof v === 'string' && v.length <= MAX_PLANE_CHARS
/** Decode layers searched for an encoded secret echo; a plane still decoding past this depth fails closed (echo). */
const MAX_PLANE_DECODE_DEPTH = 4
const PLANE_ESCAPE_RE =
  /%([0-9a-f]{2})|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|&#x([0-9a-f]{1,6});?|&#(\d{1,7});?/gi
/** Shortest base64 run that can carry the 16 raw secret bytes; hex runs carry >= 16 bytes. */
const BASE64_RUN_RE = /[A-Za-z0-9+/_-]{22,}/g
const HEX_RUN_RE = /[0-9a-f]{32,}/gi
/** Line breaks (raw or JSON-escaped) that wrap an encoded run (MIME / PEM style). */
const RUN_BREAK_RE = /\\[nr]|\s+/g

/**
 * One decode layer: character escapes (URL / JSON / C / XML), then every unwrapped base64 / hex run as latin1 bytes at
 * every alignment offset (a run absorbs adjacent `/`, `-`, or hex characters, e.g. a path prefix).
 */
function decodeLayer(s: string): string[] {
  const unescaped = s.replace(PLANE_ESCAPE_RE, (m, ...g: (string | undefined)[]) => {
    const hex = g.slice(0, 4).find(x => x !== undefined)
    const code = hex !== undefined ? parseInt(hex, 16) : Number(g[4])
    return code <= 0x10ffff ? String.fromCodePoint(code) : m
  })
  const unwrapped = s.replace(RUN_BREAK_RE, '')
  const runs = (re: RegExp, enc: 'base64' | 'hex', align: number): string[] =>
    (unwrapped.match(re) ?? []).flatMap(r =>
      Array.from({ length: align }, (_, k) => Buffer.from(r.slice(k), enc).toString('latin1')),
    )
  return [unescaped, ...runs(BASE64_RUN_RE, 'base64', 4), ...runs(HEX_RUN_RE, 'hex', 2)]
}

/** The secret (text or raw bytes) in a plane or any decoded view of it; undecodable within the depth = echo. */
function planeEchoes(plane: string, secret: string): boolean {
  const seen = new Set<string>()
  let frontier = [plane]
  for (let depth = 0; frontier.length > 0; depth++) {
    if (depth > MAX_PLANE_DECODE_DEPTH) return true
    for (const v of frontier) {
      const bytesHex = Buffer.from(v, 'latin1').toString('hex')
      if (v.toLowerCase().includes(secret) || bytesHex.includes(secret)) return true
      seen.add(v)
    }
    frontier = [...new Set(frontier.flatMap(decodeLayer))].filter(v => !seen.has(v))
  }
  return false
}
const sha256Hex = (s: string): string => hash('sha256', s, 'hex')

/** Run-bound HTTP(S) broker receipt of one of `kinds`, attested by a sha256 digest, not the inert control's token. */
function receiptOk(
  r: OobBoundaryReceipt | null | undefined,
  kinds: ReadonlySet<string>,
  input: OobCustodyInput,
  ctrl: OobCarrierArm,
): boolean {
  if (
    !r ||
    typeof r !== 'object' ||
    !kinds.has(r.receiptKind) ||
    !okText(r.token) ||
    r.token === ctrl.token
  )
    return false
  if (r.tokenRunId !== input.runId || !okMs(r.receivedAtMs)) return false
  if (typeof r.protocol !== 'string' || !CONFIRMING_PROTOCOLS.has(r.protocol.toLowerCase()))
    return false
  return typeof r.servedSecretSha256 === 'string' && SHA256_HEX_RE.test(r.servedSecretSha256)
}

/**
 * Tier A: the broker secret whose digest the readback receipt attests is echoed by the probe response (fetch served
 * while that exchange was in flight) or by its 2-step `afterRead` readback (served in [probe sent, readback ended]).
 */
function readbackTier(
  b: OobBoundaryEvidence,
  input: OobCustodyInput,
  ctrl: OobCarrierArm,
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
    after ? Math.max(p.endedAtMs, after.endedAtMs) : p.endedAtMs,
    p.endedAtMs + (input.graceMs ?? FALLBACK_GRACE_MS),
  )
  if (
    rb.receipt.servedSecretSha256 !== sha256Hex(secret) ||
    !(at >= p.startedAtMs && at <= endMs)
  ) {
    return { code: 'oob_readback_unattested' }
  }
  const planes = [
    b.probeRequestText,
    b.controlRequestText,
    b.controlResponseBody,
    after?.requestText ?? '',
  ]
  if (planes.some(x => planeEchoes(x, secret))) return { code: 'oob_readback_echo_not_isolated' }
  const echoes = (body: string): boolean => body.toLowerCase().includes(secret)
  if (at <= p.endedAtMs && echoes(b.probeResponseBody))
    return { code: 'ok', tier: 'response_secret_readback' }
  return after && at <= after.endedAtMs && echoes(after.responseBody)
    ? { code: 'ok', tier: 'response_secret_readback' }
    : null
}

/** A present `probeReadback` is a well-formed span that opened at/after the probe was sent. */
function probeReadbackOk(r: OobProbeReadback | null | undefined, probe: OobCarrierArm): boolean {
  if (r === null || r === undefined) return true
  if (typeof r !== 'object' || !okPlane(r.requestText) || !okPlane(r.responseBody)) return false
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

const plainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' &&
  v !== null &&
  !Array.isArray(v) &&
  [Object.prototype, null].includes(Object.getPrototypeOf(v))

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

/** Strict host attestation that the external callback base is non-private and the internal sentinel base private. */
const addressClassDisjoint = (a: OobAddressClass | null | undefined): boolean =>
  Boolean(a) &&
  typeof a === 'object' &&
  a!.externalIsPrivate === false &&
  a!.internalIsPrivate === true

/** A raw hex window of `plane` hashing to an internal sentinel's served secret: the control / requester held it. */
function holdsSecret(plane: string, digests: ReadonlySet<string>): boolean {
  for (const run of plane.toLowerCase().match(HEX_RUN_RE) ?? [])
    for (let k = 0; k + 32 <= run.length; k++)
      if (digests.has(sha256Hex(run.slice(k, k + 32)))) return true
  return false
}

/**
 * Tier B: every internal sentinel receipt (run-shared IMDS sentinel: stray hits void attribution) lies in
 * [probe sent, probe ended + grace] (1ms host clock: a same-millisecond loopback hit lands at `startedAtMs`), on a
 * token distinct from the probe and control carriers (dual-token), and none in the control watch. Any blind
 * `internal_hit` further needs host-attested address-class disjointness, else a co-hosted webhook could mint it, and
 * its served secret absent from every request / control plane (a shared cached fetch is not probe-attributable).
 */
function internalTier(
  b: OobBoundaryEvidence,
  input: OobCustodyInput,
  ctrl: OobCarrierArm,
): TierResult | null {
  const rs = b.imdsReceipts
  if (rs === undefined || (Array.isArray(rs) && rs.length === 0)) return null
  if (!Array.isArray(rs) || rs.length > MAX_BOUNDARY_RECEIPTS)
    return { code: 'oob_imds_unattested' }
  const p = input.probe
  const end = p.endedAtMs + (input.graceMs ?? FALLBACK_GRACE_MS)
  let internal = false
  for (const r of rs) {
    const isInternal = Boolean(r) && typeof r === 'object' && r.receiptKind === 'internal_hit'
    const unattested = isInternal ? 'oob_internal_unattested' : 'oob_imds_unattested'
    if (!receiptOk(r, isInternal ? INTERNAL_KINDS : IMDS_KINDS, input, ctrl) || r.token === p.token)
      return { code: unattested }
    if (r.receivedAtMs >= ctrl.startedAtMs && r.receivedAtMs <= ctrl.observedUntilMs)
      return { code: isInternal ? 'oob_internal_control_overlap' : 'oob_imds_control_overlap' }
    if (!(r.receivedAtMs >= p.startedAtMs && r.receivedAtMs <= end)) return { code: unattested }
    internal ||= isInternal
  }
  if (!internal) return { code: 'ok', tier: 'internal_imds_boundary' }
  const digests = new Set(
    rs.filter(r => r.receiptKind === 'internal_hit').map(r => r.servedSecretSha256),
  )
  const iso = [
    b.probeRequestText,
    b.controlRequestText,
    b.controlResponseBody,
    b.probeReadback?.requestText ?? '',
  ]
  if (iso.some(x => holdsSecret(x, digests))) return { code: 'oob_readback_echo_not_isolated' }
  return addressClassDisjoint(b.addressClass)
    ? { code: 'ok', tier: 'internal_service_boundary' }
    : { code: 'oob_internal_address_class_unattested' }
}

/** First proven tier (A before B); otherwise the most specific tier failure, else the blind-webhook veto. */
function boundaryTier(input: OobCustodyInput, ctrl: OobCarrierArm): TierResult {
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
  const a = readbackTier(b, input, ctrl)
  if (a?.code === 'ok') return a
  // An isolation veto on the internal sentinel's own secret also voids the blind tier over that receipt plane.
  if (
    a?.code === 'oob_readback_echo_not_isolated' &&
    b.readback?.receipt.receiptKind === 'internal_hit'
  )
    return a
  const i = internalTier(b, input, ctrl)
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
])

/**
 * Receipt-plane parity with K4 (`proof-receipt.ts` `rule === 'oob'`): a delivered callback alone is a by-design
 * webhook shape, so every cited event must carry a K4 boundary tier bound to the receipt's unique carrier exchange.
 */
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
