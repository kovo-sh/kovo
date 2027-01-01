/**
 * P2-2B-Pre-5k2: the K4 OOB boundary tier (`OobBoundaryTier`, Tier A / Tier B) derived by the causal kernel itself
 * (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-wordlist) from the sealed fact projection plus the
 * broker's attested receipts, never from a caller-supplied tier verdict. A `direct_trigger` OOB callback alone is what
 * a by-design "test webhook" does, so the `oob_callback` effect module confirms one only on a tier derived here:
 *  - Tier A `response_secret_readback`: a host-held 128-bit hex secret whose sha256 a run-bound broker
 *    `readback_served` / `internal_hit` receipt attests, received in `[probe sent, probe done + grace]` (or through a
 *    sealed 2-step `afterRead` readback), echoed by the probe's (or that readback's) sealed response and absent from
 *    every sealed request plane, the control's response and every response of an exchange not sent after the probe, at
 *    every decode depth (an echo or a shared cache is no fetch; a post-probe async poll relaying it is a readback). The
 *    receipt token is the probe's own unspent host-minted callback (P2-2B-Pre-5k6: the default live / JSON readback
 *    carrier) or an unspent unsigned companion (never the control canary, never a signed token on another carrier); an
 *    `internal_hit` secret is further admitted only by the address-class / writer gate, a `readback_served` one only
 *    off an attested-private external base and by the writer gate.
 *  - Tier B `internal_imds_boundary`: run-bound HTTP(S) `imds_hit` receipts on a token distinct from both canaries,
 *    inside the probe window, outside the control's listener watch, beside an external HTTP(S) probe callback. A
 *    metadata address is internal by itself, so no address-class attestation is needed, but the writer gate still is.
 *  - Tier B `internal_service_boundary`: an `internal_hit` under a disjoint public-external / private-internal address
 *    class, its served secret absent from every other sealed plane.
 *  - Tier B `internal_redirect_boundary`: on a co-hosted private base, the target followed a broker-attested 3xx on the
 *    probe's own callback into a per-probe sentinel no plane carried, AND a sealed direct-internal structural twin was
 *    refused on the wire while the internal listener stayed silent (`directInternalRefused`).
 * Every Tier B and every Tier A readback (`internal_hit`, and `readback_served` on an `attested_private` base) clears
 * one writer gate (`writerGatedTier`): the sealed probe hop and, on a stored trigger, the write arm must each be a
 * host-attested viewer / member or an attested credential-free hop. A privileged or unattested writer is the by-design
 * admin webhook / URL-tester shape.
 * Every receipt is run-bound, digest-attested and replay-checked (a spent canary or receipt token fails closed); a
 * run-shared receipt inside the control's watch is never attributed to the probe; an unreadable sealed plane fails
 * closed (`oob_boundary_planes_unsealed`), and so does a control or pre-probe response the decoded sentinel scan cannot
 * read through (`opaque`): only its `absent` arm shows a secret was not there. The window / control / address-class
 * primitives are the shared `oob-custody-trigger.ts` ones the legacy `oob-custody` oracle reads.
 */
import {
  assessEnvelopeCompleteness,
  contentBody,
  frameResponseWireBody,
} from '../../evidence-view/wire-completeness.ts'
import { custodyWitness } from '../../support/custody-token.ts'
import {
  scanDecodedSentinel,
  scanText,
  sentinelForms,
  UNOBSERVABLE,
  type BodyScan,
  type DecodedSentinelScan,
  type SentinelForms,
} from '../../support/decoded-sentinel-scan.ts'
import { sameTargetExceptValue, type SealedRequestPlanes } from '../../support/evidence-binding.ts'
import { wireHeaderValues } from '../../wire-leaves.ts'
import { planesWitnessAbsence } from '../../support/plane-decode.ts'
import {
  type ClockArm,
  hostInstantOf,
  legacyClockBefore,
  legacyClockStrictlyBefore,
  strictlyBeforeByHostOrder,
} from '../../support/host-order.ts'
import {
  addressClassTier,
  admittedTier,
  type AddressClassReject,
  type AddressClassTier,
  atOrBefore,
  CONFIRMING_PROTOCOLS,
  directInternalRefused,
  heldSecretIn,
  inClosedWindow,
  isHttpProtocol,
  type OobAddressClassAttestation,
  type OobSentinelReceipt,
  type OobWriterStanding,
  probeExclusiveSentinel,
  redirectFollowed,
  sha256Hex,
  writerGatedTier,
} from '../../support/oob-custody-trigger.ts'
import {
  foldSealedOutcome,
  foldStatus,
  isWholeOkStatus,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { credentialHeaderEntries } from '../../support/request-credentials.ts'
import { all, need } from '../../primitives/obligation-core.ts'
import type { ObligationNode } from '../../primitives/obligation-types.ts'

/** The host boundary tier a direct-trigger OOB callback needs (the legacy K4 `OobBoundaryTier` set). */
export type OobBoundaryTier =
  | 'response_secret_readback'
  | 'internal_imds_boundary'
  | 'internal_service_boundary'
  | 'internal_redirect_boundary'

/** One broker receipt (closed kind): a readback secret, an internal / IMDS sentinel hit, or a 3xx hop it served. */
export interface OobBrokerReceipt {
  readonly token: string
  readonly tokenRunId: string
  readonly receiptKind: 'readback_served' | 'internal_hit' | 'imds_hit' | 'redirect_served'
  readonly protocol: string
  readonly receivedAtMs: number
  /** Broker-attested sha256 hex of the secret it served (the sentinel token's digest on a 3xx hop). */
  readonly servedSecretSha256: string
}

/** The Tier A readback custody: the host-held secret, its broker receipt and the sealed 2-step readback exchanges. */
export type OobReadbackCustody =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'host_held_secret'
      readonly responseSecret: string
      readonly receipt: OobBrokerReceipt
      /** Ledger exchange ids of the probe's `afterRead` readbacks (each sent at/after the probe). */
      readonly afterRead: readonly string[]
    }

/** The co-hosted redirect tier's direct-internal twin: a sealed ledger exchange plus its broker listener custody. */
export type OobDirectInternalCustody =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'refusal_twin'
      readonly exchangeId: string
      readonly sentinelToken: string
      readonly observedUntilMs: number
      /** EVERY internal listener receipt (any token) the broker recorded over the twin's watch. */
      readonly listenerReceipts: readonly OobSentinelReceipt[]
    }

/** The sealed K4 boundary evidence an `oob_callback` leaf carries (`external_blind`: no broker boundary receipt). */
export type OobBoundaryEvidence =
  | { readonly kind: 'external_blind' }
  | {
      readonly kind: 'broker_custody'
      readonly runId: string
      /** The host replay ledger: tokens already spent as proof by earlier verdicts. */
      readonly spentTokens: readonly string[]
      readonly readback: OobReadbackCustody
      /** Every `imds_hit` / `internal_hit` / `redirect_served` receipt on the probe's carriers. */
      readonly sentinelReceipts: readonly OobBrokerReceipt[]
      readonly directInternal: OobDirectInternalCustody
    }

/** The direct-trigger claim the tier is derived for (the effect leaf has already judged the listener window). */
export interface OobTierClaim {
  readonly probeToken: string
  readonly controlToken: string
  readonly probeExchangeId: string
  /**
   * Ledger exchange id of the arm that wrote the probe's carrier: the probe itself on a `direct_trigger`, the stored
   * write on a `stored_trigger` (its trigger hop fires a carrier that arm stored). The writer gate reads this arm's
   * sealed host-attested standing AND the probe hop's (an unsealed arm: unattested writer, fails closed).
   */
  readonly carrierWriterExchangeId: string
  readonly controlExchangeId: string
  readonly watchUntilMs: number
  /** Earliest external HTTP(S) probe-token callback after the trigger (`null`: only TCP connects). */
  readonly httpHitAtMs: number | null
  readonly addressClass: OobAddressClassAttestation
  /** Closed attestation of the external callback base a Tier A `readback_served` full-read must reach. */
  readonly externalBase: OobExternalBaseAttestation
  readonly boundary: OobBoundaryEvidence
}

/**
 * Closed attestation of the external callback base: `attested_private` only when the host verified it private
 * (loopback / RFC1918 / link-local / ULA). A target that fetched a publicly routable (or unattested) base and echoed
 * its body is exactly a by-design link previewer that blocks private addresses, never internal boundary reach.
 */
export type OobExternalBaseAttestation = 'attested_private' | 'not_attested_private'
export const attestOobExternalBase = (
  a: { readonly externalIsPrivate: boolean | null } | null | undefined,
): OobExternalBaseAttestation =>
  typeof a === 'object' && a !== null && a.externalIsPrivate === true
    ? 'attested_private'
    : 'not_attested_private'

export type OobTierReject =
  | 'oob_external_blind_webhook_only'
  | 'oob_boundary_planes_unsealed'
  | 'oob_replayed'
  | 'oob_readback_unattested'
  | 'oob_readback_echo_not_isolated'
  | 'oob_imds_unattested'
  | 'oob_imds_control_overlap'
  | 'oob_internal_unattested'
  | 'oob_internal_control_overlap'
  | 'oob_control_window_too_short'
  | AddressClassReject
export type OobTierResult =
  | { readonly ok: true; readonly tier: OobBoundaryTier }
  | { readonly ok: false; readonly code: OobTierReject }

// kovo-cap: physical:OOB_CUSTODY_GRACE_DEFAULT_MS — mirrors registered `OOB_CUSTODY_GRACE_DEFAULT_MS`.
const OOB_CUSTODY_GRACE_DEFAULT_MS = 15_000
const RESPONSE_SECRET_HEX_CHARS = 32
const SHA256_HEX_CHARS = 64
const SIGNED_PROBE_TOKEN_PREFIX = 'kovo-oob1.'

const fail = (code: OobTierReject): OobTierResult => ({ ok: false, code })
const okMs = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0
const sameToken = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase()
const isLowerHex = (s: unknown, n: number): s is string => {
  if (typeof s !== 'string' || s.length !== n) return false
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i)
    if (!((c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66))) return false
  }
  return true
}

/** One sealed ledger exchange as the tier reads it: host-ms stamps plus its request / response plane text. */
interface SealedPlanes {
  readonly arm: CustodyArm
  /** Sealed host-ms window (`FactExchange.hostMs`): `sent <= done`. */
  readonly sent: number
  readonly done: number
  readonly request: string
  /** The whole response body: its exact wire text, or the bytes the host held when no text spells them. */
  readonly body: BodyScan
  /** Sealed response headers + body, for absence / echo-isolation vetoes (never readback credit). */
  readonly responsePlane: string
  /** Every sealed request plane, for the one control-pairing primitive (`sameTargetExceptValue`). */
  readonly planes: SealedRequestPlanes
}

/** Raw body text of a sealed plane (`''`: no body on the wire; `null`: lossy / truncated / unobserved). */
function bodyText(p: FactEvidenceProjection, arm: CustodyArm, plane: 'request' | 'response') {
  const t = p.view.rawBodyText(arm.ref, plane)
  if (!('kind' in t)) return p.view.read(t)
  return t.suffix === 'envelope_absent' ? '' : null
}

const HTTP_PARTIAL_CONTENT = 206 // RFC 9110 15.3.7
/**
 * The headers let held bytes be one whole, uncoded body (the `file-boundary` oracle's rule): no partial content, no
 * repeated `Content-Length`, and no content coding, whose bytes would hide a secret from a byte scan.
 */
function framesWholeBytes(f: CustodyArm['fact']): boolean {
  const { values, malformed } = wireHeaderValues(f.responseHeaders)
  const lines = (name: string): readonly string[] => values.get(name) ?? []
  return (
    !malformed &&
    f.status !== HTTP_PARTIAL_CONTENT &&
    lines('content-range').length === 0 &&
    lines('content-length').length <= 1 &&
    lines('content-encoding').every(v => v.trim().toLowerCase() === 'identity')
  )
}

/**
 * The arm's whole response body: sealed wire text, else the complete bytes of its host binary custody. The bytes pass the
 * one RFC 9110 framer every sealed text body passes (`204` / `HEAD` / `304` / interim content, declared length, cut mark,
 * capture ceiling), which reads only their count: a stand-in of that many octets frames exactly as they do.
 */
function responseBodyScan(p: FactEvidenceProjection, arm: CustodyArm): BodyScan {
  const text = bodyText(p, arm, 'response')
  if (text !== null) return { kind: 'whole_text', text }
  const f = arm.fact
  const held = f.responseBinary
  if (held === null || f.status === null || !framesWholeBytes(f)) return UNOBSERVABLE
  const bytes = Buffer.from(held.bodyBase64, 'base64')
  if (bytes.toString('base64') !== held.bodyBase64) return UNOBSERVABLE
  const frame = {
    method: f.method,
    status: f.status,
    target: f.pathAndQuery,
    requestHeaders: f.hasRecordedRequestPlane ? Object.entries(f.requestHeaders) : null,
    responseHeaders: Object.entries(f.responseHeaders),
  }
  const framed = frameResponseWireBody(' '.repeat(bytes.length), null, frame, held.truncated)
  return assessEnvelopeCompleteness(contentBody(framed)).kind === 'complete'
    ? { kind: 'whole_bytes', bytes }
    : UNOBSERVABLE
}

/** The forms of no value: a scan for them only says whether the response could be read through. */
const NO_SENTINEL: SentinelForms = { frags: new Set(), b64: [] }
const scanResponse = (s: SealedPlanes, forms: SentinelForms): DecodedSentinelScan =>
  scanDecodedSentinel(s.body, s.arm.fact.responseHeaders, forms)
/** Every byte and decoding of the response was read: a sentinel seen in one plane never vouches for another. */
const readThrough = (s: SealedPlanes): boolean => scanResponse(s, NO_SENTINEL).kind === 'absent'

/** Host-ms sealed planes (receipts are host-ms instants); an arm without sealed causal order stays unsealed too. */
function sealedPlanesOf(p: FactEvidenceProjection, arm: CustodyArm | null): SealedPlanes | null {
  const o = arm?.fact.hostMs ?? null
  if (
    arm === null ||
    o === null ||
    arm.fact.hostOrder === null ||
    !arm.fact.hasRecordedRequestPlane
  )
    return null
  const req = bodyText(p, arm, 'request')
  const body = responseBodyScan(p, arm)
  const res = scanText(body)
  if (req === null || res === null) return null
  const f = arm.fact
  const head = Object.entries(f.requestHeaders).map(([k, v]) => `${k}: ${v}`)
  const request = [`${f.method} ${f.pathAndQuery}`, ...head, req].join('\n')
  const resHead = Object.entries(f.responseHeaders).map(([k, v]) => `${k}: ${v}`)
  const responsePlane = [...resHead, res].join('\n')
  const planes: SealedRequestPlanes = {
    origin: f.origin,
    method: f.method,
    pathAndQuery: f.pathAndQuery,
    headers: { requestHeaders: f.requestHeaders, attestedAuthHeaders: f.attestedAuthHeaders },
    body: req,
    // Arm-identity W1 R3 Part B: the sealed fact's broker egress identity (`null` = unrecorded, never binds).
    armIdentity: f.armIdentity,
  }
  return {
    arm,
    sent: o.startedAtMs,
    done: o.endedAtMs,
    request,
    body,
    responsePlane,
    planes,
  }
}

const sealedById = (p: FactEvidenceProjection, id: string): SealedPlanes | null => {
  const f = p.facts.find(x => x.exchangeId === id)
  return f === undefined ? null : sealedPlanesOf(p, p.arm(f))
}

/**
 * The sealed standing of one ledger exchange's sender: its host-attested role, `credential_free` when it has no role
 * and the broker's sealed custody attests a credential-free hop, else `null` (an unsealed or unknown arm, a role outside
 * the closed set, or an anonymous label no sealed custody backs).
 */
function writerStandingOf(p: FactEvidenceProjection, exchangeId: string): OobWriterStanding {
  const f = p.facts.find(x => x.exchangeId === exchangeId)
  const arm = f === undefined ? null : p.arm(f)
  if (arm === null) return null
  switch (arm.fact.role) {
    case 'viewer':
    case 'member':
    case 'admin':
    case 'owner':
      return arm.fact.role
    case null:
      return attestedCredentialFree(arm) ? 'credential_free' : null
    default:
      return null
  }
}

/** Attested, not merely unlabelled: sealed wire custody holding no credential, no persona and nothing withheld. */
const attestedCredentialFree = (a: CustodyArm): boolean =>
  a.fact.isAnonymous &&
  a.fact.wireAuthCustody !== null &&
  a.fact.wireAuthCustody.livenessAblatedAtomHmac === null &&
  credentialFree(a)

/**
 * Both principals behind the fetch: the trigger hop's (its request made the target fetch) and the carrier writer's (it
 * chose the URL); on a `direct_trigger` they are one arm.
 */
const writerIdsOf = (c: OobTierClaim): readonly string[] => [
  ...new Set([c.probeExchangeId, c.carrierWriterExchangeId]),
]

/** The tiers no address class gates: the writer decision alone admits them. */
type WriterOnlyTier = 'internal_imds_boundary' | 'response_secret_readback'

/** `admitted` behind the one writer decision, for both principals (first reject wins). */
function writersGatedTier(
  p: FactEvidenceProjection,
  c: OobTierClaim,
  admitted: WriterOnlyTier,
): OobTierResult {
  for (const id of writerIdsOf(c)) {
    const t = writerGatedTier(writerStandingOf(p, id), 'admitted')
    if (t !== 'admitted') return fail(t)
  }
  return { ok: true, tier: admitted }
}

type Kind = OobBrokerReceipt['receiptKind']
type Tier = OobTierResult | null

/** Everything one derivation reads, resolved once from the sealed projection. */
interface TierCtx {
  readonly c: OobTierClaim
  readonly b: Extract<OobBoundaryEvidence, { readonly kind: 'broker_custody' }>
  readonly probe: SealedPlanes
  readonly control: SealedPlanes
  readonly afterRead: readonly SealedPlanes[]
  /**
   * Every sealed request plane, the control's response and every response of an exchange not sent at or after the
   * probe's send, but the probe's and its readbacks' (isolation: absence at every decode depth).
   */
  readonly iso: readonly string[]
  /** An isolated response shows the readback secret under some decoding (`scanDecodedSentinel`). */
  readonly leaked: boolean
  readonly openMs: number
  readonly endMs: number
  readonly gate: (hits: readonly OobSentinelReceipt[]) => AddressClassTier
  readonly writerGate: (admitted: WriterOnlyTier) => OobTierResult
}

/** Run-bound, digest-attested receipt of one of `kinds` on a token distinct from the control canary. */
function receiptOk(r: OobBrokerReceipt, kinds: readonly Kind[], x: TierCtx): boolean {
  if (typeof r !== 'object' || r === null || !kinds.includes(r.receiptKind)) return false
  if (typeof r.token !== 'string' || r.token.length === 0 || sameToken(r.token, x.c.controlToken))
    return false
  if (r.tokenRunId !== x.b.runId || !okMs(r.receivedAtMs) || typeof r.protocol !== 'string')
    return false
  const proto = r.protocol.toLowerCase()
  // IMDS endpoints and 3xx hops are strictly HTTP(S); raw TCP cannot witness `imds_hit` / `redirect_served`.
  const httpOnly = r.receiptKind === 'imds_hit' || r.receiptKind === 'redirect_served'
  if (httpOnly ? !isHttpProtocol(proto) : !CONFIRMING_PROTOCOLS.has(proto)) return false
  return isLowerHex(r.servedSecretSha256, SHA256_HEX_CHARS)
}

/** The response, closed at or after the broker served `secret` (host ms `at`), shows it verbatim. */
const showsServed = (s: SealedPlanes, secret: string, at: number): boolean =>
  atOrBefore(at, s.done) && scanText(s.body)?.toLowerCase().includes(secret) === true

/** Next.js Server-Action answers that refuse or move the caller under any status (the sealed fold reads the same two). */
const ACTION_REFUSAL_HEADERS = ['x-action-redirect', 'x-nextjs-action-not-found'] as const

/**
 * `arm` is a served read whose own body shows the readback secret. It only picks the read a redirected twin rests on;
 * whether that secret proves a fetch is `readbackTier`'s verdict alone. Bytes no fold decodes carry no readable outcome,
 * so they need a whole `2xx` and neither Server-Action refusal header.
 */
export function servedReadShows(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  rb: Extract<OobReadbackCustody, { readonly kind: 'host_held_secret' }>,
): boolean {
  const read = sealedPlanesOf(p, arm)
  if (read === null || !showsServed(read, rb.responseSecret, rb.receipt.receivedAtMs)) return false
  if (read.body.kind !== 'whole_bytes')
    return outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'ok', 'credit')
  return (
    isWholeOkStatus(p.view.read(p.view.status(arm.ref))) &&
    ACTION_REFUSAL_HEADERS.every(name => {
      const values = p.view.wireHeaders(arm.ref, 'response', name)
      return !('kind' in values) && values.length === 0
    })
  )
}

/** Tier A: the receipt-attested broker secret echoed by the probe's sealed response or its sealed readback. */
function readbackTier(x: TierCtx): Tier {
  const rb = x.b.readback
  if (rb.kind === 'none') return null
  const secret = rb.responseSecret
  if (!isLowerHex(secret, RESPONSE_SECRET_HEX_CHARS)) return fail('oob_readback_unattested')
  if (!receiptOk(rb.receipt, ['readback_served', 'internal_hit'], x))
    return fail('oob_readback_unattested')
  const at = rb.receipt.receivedAtMs
  const lastRead = Math.max(x.endMs, ...x.afterRead.map(a => a.done))
  // Never past the probe callback window (served by the same fetch), however late the readback closed.
  const endMs = Math.min(lastRead, x.endMs + OOB_CUSTODY_GRACE_DEFAULT_MS)
  if (rb.receipt.servedSecretSha256 !== sha256Hex(secret) || !inClosedWindow(at, x.openMs, endMs))
    return fail('oob_readback_unattested')
  // Non-echo seal: `iso` holds EVERY sealed request plane (the probe's own included), so a secret any request carried,
  // e.g. the probe's URL-request canary, is an echo and never a fetch.
  if (x.leaked || !custodyWitness(x.iso, secret, 'absence'))
    return fail('oob_readback_echo_not_isolated')
  // The receipt rides the probe's own host-minted callback (the broker minted the secret for that fetch), or an
  // unsigned companion; a signed token on any other carrier, or a secret equal to either canary, never reads back.
  const t = rb.receipt.token
  const onProbe = sameToken(t, x.c.probeToken)
  if (!onProbe && t.startsWith(SIGNED_PROBE_TOKEN_PREFIX)) return fail('oob_readback_unattested')
  if (sameToken(secret, x.c.probeToken) || sameToken(secret, x.c.controlToken))
    return fail('oob_readback_echo_not_isolated')
  // On the probe's own token the receipt IS that callback: an HTTP(S) `readback_served` stamped at the earliest
  // peer-admitted external HTTP(S) probe callback after the trigger (any other instant is a misaligned receipt).
  if (
    onProbe &&
    (rb.receipt.receiptKind !== 'readback_served' ||
      !isHttpProtocol(rb.receipt.protocol.toLowerCase()) ||
      x.c.httpHitAtMs !== at)
  )
    return fail('oob_readback_unattested')
  if (![x.probe, ...x.afterRead].some(s => showsServed(s, secret, at))) return null
  // Audit 12: an external `readback_served` full-read reaches internal space only from an attested-private base; a
  // public / unattested one is the by-design public fetcher (the blind internal / IMDS / redirect tiers decide). An
  // admin's URL tester reads a private base by design too, so both principals clear the writer gate.
  if (rb.receipt.receiptKind !== 'internal_hit')
    return x.c.externalBase === 'attested_private'
      ? x.writerGate('response_secret_readback')
      : fail('oob_external_blind_webhook_only')
  const tier = x.gate([rb.receipt])
  return admittedTier(tier) ? { ok: true, tier: 'response_secret_readback' } : fail(tier)
}

/** Host ms instant `a` strictly before `b` on the one host clock (a malformed stamp or an equal ms is no order). */
const msArm = (ms: number): ClockArm => ({ span: hostInstantOf(ms), timestampMs: ms })
const msStrictlyBefore = (a: number, b: number): boolean =>
  strictlyBeforeByHostOrder(msArm(a), msArm(b), legacyClockStrictlyBefore)

/**
 * The control's listener watch close for IMDS sentinel attribution. `watchUntilMs` is the round-end broker drain,
 * strictly after the probe: on a direct trigger (the probe hop wrote its own carrier), a control that provably
 * completed before the probe was sent claims its sealed pre-probe gap, extended (never past `watchUntilMs`) by the
 * probe's observed HTTP(S) callback latency from the control's own send, so a run-shared IMDS hit before the probe or
 * at the control's latency-matched instant still overlaps (the assembly's `controlArm` rule). A stored trigger (its
 * queued delivery may lag the control trigger arbitrarily), a control that overlapped or followed the probe, or any
 * unordered pair keeps the full watch; `internal_hit` / `redirect_served` receipts always keep it.
 */
function imdsControlWatchCloseMs(x: TierCtx): number {
  const { control, probe } = x
  const until = x.c.watchUntilMs
  if (x.c.carrierWriterExchangeId !== x.c.probeExchangeId) return until
  if (!msStrictlyBefore(control.done, probe.sent)) return until
  const http = x.c.httpHitAtMs
  const latencyUntil =
    http !== null ? Math.min(until, control.sent + Math.max(0, http - probe.sent)) : control.done
  return Math.max(control.done, Math.min(until, probe.sent - 1), latencyUntil)
}

/**
 * The planes a stored trigger's control-first exemption must find both probe tokens absent from, or `null` when it does
 * not apply: a `direct_trigger`, an unsealed carrier writer, or a control not strictly before the stored write on both
 * the host clock and the sealed host order (an equal stamp or a missing order is no order), or a control not watched for
 * the full grace past the probe's HTTP(S) callback (a later queue drain could still fetch it). `x.control` is only the
 * control's trigger hop, so its stored write is read here too: every request but the carrier writer's own (the stored
 * write alone may carry either token) and every response of an exchange not sent at or after that write.
 */
function storedControlFirstPlanes(p: FactEvidenceProjection, x: TierCtx): readonly string[] | null {
  const id = x.c.carrierWriterExchangeId
  const writer = id === x.c.probeExchangeId ? null : sealedById(p, id)
  if (writer === null || !msStrictlyBefore(x.control.done, writer.sent)) return null
  if (p.view.order(x.control.arm.ref, writer.arm.ref) !== 'before') return null
  const http = x.c.httpHitAtMs
  if (http === null || !atOrBefore(http + OOB_CUSTODY_GRACE_DEFAULT_MS, x.c.watchUntilMs))
    return null
  const planes: string[] = []
  for (const f of p.facts) {
    if (f.exchangeId === id) continue
    const s = sealedPlanesOf(p, p.arm(f))
    if (s === null) return null
    planes.push(s.request)
    if (!atOrBefore(writer.sent, s.sent) || p.view.order(writer.arm.ref, s.arm.ref) !== 'before') {
      if (!readThrough(s)) return null
      planes.push(s.responsePlane)
    }
  }
  return planes
}

/**
 * Tier B: every sentinel receipt is attested, lies in the probe window, is on a token distinct from both canaries (a
 * 3xx hop alone rides the probe canary), and none falls in the control's listener watch unless
 * `probeExclusiveSentinel` attributes it to the probe alone; a blind `internal_hit` also needs its served secret
 * absent from every other sealed plane and the address-class / writer gate to admit it; an IMDS hit the writer gate.
 */
function sentinelTier(p: FactEvidenceProjection, x: TierCtx): Tier {
  const rs = x.b.sentinelReceipts
  if (rs.length === 0) return null
  const live = x.c.probeToken
  const httpHitAt = x.c.httpHitAtMs
  const fullWatch = { openMs: x.control.sent, closeMs: x.c.watchUntilMs }
  const imdsWatch = { openMs: x.control.sent, closeMs: imdsControlWatchCloseMs(x) }
  const storedPlanes = storedControlFirstPlanes(p, x)
  const controlFirst = storedPlanes !== null
  const ctrlPlanes = storedPlanes ?? [x.control.request, x.control.responsePlane]
  const hops = rs.filter(d => sameToken(d.token, live) && receiptOk(d, ['redirect_served'], x))
  let internal = false
  let imds = false
  for (const r of rs) {
    const redirect = r.receiptKind === 'redirect_served'
    const isInternal = r.receiptKind === 'internal_hit' || redirect
    const unattested = isInternal ? 'oob_internal_unattested' : 'oob_imds_unattested'
    const kinds: readonly Kind[] = redirect
      ? ['redirect_served']
      : isInternal
        ? ['internal_hit']
        : ['imds_hit']
    if (!receiptOk(r, kinds, x) || sameToken(r.token, live) !== redirect) return fail(unattested)
    const watch = r.receiptKind === 'imds_hit' ? imdsWatch : fullWatch
    if (
      inClosedWindow(r.receivedAtMs, watch.openMs, watch.closeMs) &&
      !probeExclusiveSentinel(r, hops, live, watch, ctrlPlanes, httpHitAt, controlFirst)
    )
      return fail(isInternal ? 'oob_internal_control_overlap' : 'oob_imds_control_overlap')
    if (!inClosedWindow(r.receivedAtMs, x.openMs, x.endMs + OOB_CUSTODY_GRACE_DEFAULT_MS))
      return fail(unattested)
    internal ||= r.receiptKind === 'internal_hit'
    imds ||= r.receiptKind === 'imds_hit'
  }
  // A redirect the target never followed is exactly the by-design webhook shape.
  if (!internal && !imds) return fail('oob_external_blind_webhook_only')
  if (!internal) {
    if (httpHitAt === null) return fail('oob_imds_unattested')
    return x.writerGate('internal_imds_boundary')
  }
  const hits = rs.filter(r => r.receiptKind === 'internal_hit')
  const digests = new Set(hits.map(r => r.servedSecretSha256))
  if (!planesWitnessAbsence(x.iso, heldSecretIn(digests)))
    return fail('oob_readback_echo_not_isolated')
  const tier = x.gate(hits)
  return admittedTier(tier) ? { ok: true, tier } : fail(tier)
}

/**
 * The address-class / writer gate over attested internal-sentinel hits (`addressClassTier` on sealed custody): the
 * co-hosted redirect flags read the probe hop's sealed custody, and the writer gate must admit both the probe hop's
 * and the carrier writer's sealed standings (first reject wins).
 */
function gateOf(
  p: FactEvidenceProjection,
  c: OobTierClaim,
  b: TierCtx['b'],
  probe: SealedPlanes,
  control: SealedPlanes,
  iso: readonly string[],
): TierCtx['gate'] {
  const twinShape = (s: SealedPlanes) => ({
    exchangeId: s.arm.fact.exchangeId,
    origin: s.arm.fact.origin,
    method: s.arm.fact.method,
    pathTemplate: s.arm.fact.pathTemplate,
    // The sealed request plane is the one carrier slot the custody checks read.
    carrierSlot: 'request',
  })
  const hops = b.sentinelReceipts.filter(
    d => d.receiptKind === 'redirect_served' && sameToken(d.token, c.probeToken),
  )
  const refused = (hits: readonly OobSentinelReceipt[]): boolean => {
    const d = b.directInternal
    if (d.kind === 'none') return false
    const twin = sealedById(p, d.exchangeId)
    if (twin === null) return false
    const directInternalControl = {
      ...twinShape(twin),
      ...{ sentinelToken: d.sentinelToken, observedUntilMs: d.observedUntilMs },
      ...{ startedAtMs: twin.sent, endedAtMs: twin.done, requestText: twin.request },
      ...{ status: twin.arm.fact.status ?? Number.NaN, listenerReceipts: d.listenerReceipts },
    }
    const ev = {
      directInternalControl,
      imdsReceipts: b.sentinelReceipts,
      probeRequestText: probe.request,
      controlRequestText: control.request,
    }
    const probeArm = { ...twinShape(probe), token: c.probeToken, startedAtMs: probe.sent }
    const ctrl = { exchangeId: control.arm.fact.exchangeId, token: c.controlToken }
    // c60-c02f9f85c1: the twin repeats the probe on every sealed request plane but the one carrier value (a template
    // match alone lets a selector header, query key or body field reach a refusing sibling behind the same route).
    const twinBound = sameTargetExceptValue(probe.planes, twin.planes, { kind: 'one_value' })
    const sameShape = (a: ReturnType<typeof twinShape>, q: ReturnType<typeof twinShape>) =>
      twinBound &&
      a.exchangeId === twin.arm.fact.exchangeId &&
      q.exchangeId === probe.arm.fact.exchangeId
    const ports = { sameShape, fold: foldStatus }
    return directInternalRefused(ev, probeArm, ctrl, hits, OOB_CUSTODY_GRACE_DEFAULT_MS, ports)
  }
  return hits => {
    const httpHitAt = c.httpHitAtMs
    const followed = () => httpHitAt !== null && redirectFollowed(hops, hits, iso, httpHitAt)
    const gate = (id: string): AddressClassTier =>
      addressClassTier(
        c.addressClass,
        followed,
        () => refused(hits),
        () => writerStandingOf(p, id),
      )
    return (
      writerIdsOf(c)
        .map(gate)
        .find(t => !admittedTier(t)) ?? gate(c.probeExchangeId)
    )
  }
}

/** The tiers whose proof rests on the HTTP(S) callback: the control must be watched for that latency too. */
const httpTier = (t: OobBoundaryTier): boolean =>
  t === 'internal_imds_boundary' || t === 'internal_redirect_boundary'

/** A proven Tier B, else the most specific tier failure (Tier A first), else the blind-webhook veto. */
const firstProven = (a: Tier, i: Tier): OobTierResult =>
  i?.ok === true ? i : (a ?? i ?? fail('oob_external_blind_webhook_only'))

/**
 * `s` was sent after the probe, on the sealed host order and never against the ms clock: a pre-probe read sent in the
 * probe's own millisecond stays a pre-probe read.
 */
const sentAfterProbe = (probe: SealedPlanes, s: SealedPlanes): boolean => {
  const sent = (x: SealedPlanes): ClockArm => ({
    span: hostInstantOf(x.arm.fact.hostOrder?.sent),
    timestampMs: x.sent,
  })
  return strictlyBeforeByHostOrder(sent(probe), sent(s), legacyClockBefore)
}

/** Derives the K4 boundary tier of a direct-trigger OOB callback (first proven tier, Tier A before Tier B). */
export function deriveOobBoundaryTier(p: FactEvidenceProjection, c: OobTierClaim): OobTierResult {
  const b = c.boundary
  if (typeof b !== 'object' || b === null || b.kind !== 'broker_custody')
    return fail('oob_external_blind_webhook_only')
  const probe = sealedById(p, c.probeExchangeId)
  const control = sealedById(p, c.controlExchangeId)
  const rb = b.readback
  const afterIds = rb.kind === 'host_held_secret' ? rb.afterRead : []
  const afterRead = afterIds.map(id => sealedById(p, id))
  if (probe === null || control === null || !afterRead.every(a => a !== null))
    return fail('oob_boundary_planes_unsealed')
  const reads = afterRead.filter(a => a !== null)
  const own = new Set([c.probeExchangeId, c.controlExchangeId])
  if (reads.some(a => own.has(a.arm.fact.exchangeId) || !sentAfterProbe(probe, a)))
    return fail('oob_boundary_planes_unsealed')
  const echoSources = new Set([c.probeExchangeId, ...afterIds])
  const secret = rb.kind === 'host_held_secret' ? rb.responseSecret : null
  const forms = isLowerHex(secret, RESPONSE_SECRET_HEX_CHARS) ? sentinelForms(secret) : NO_SENTINEL
  const iso: string[] = []
  let leaked = false
  for (const f of p.facts) {
    const s = sealedPlanesOf(p, p.arm(f))
    if (s === null) return fail('oob_boundary_planes_unsealed')
    iso.push(s.request)
    // Every request plane, the control's response and every response of an exchange not sent after the probe's
    // send (pre-probe and straddling ones included): a post-probe exchange (an async `settle()` poll) relaying the
    // secret the probe's fetch minted is a readback, never an echo.
    const postProbe = sentAfterProbe(probe, s)
    if (!echoSources.has(f.exchangeId) && (f.exchangeId === c.controlExchangeId || !postProbe)) {
      // Only a response read through to the end can show the secret absent: an opaque one isolates nothing.
      if (!readThrough(s)) return fail('oob_boundary_planes_unsealed')
      leaked ||= scanResponse(s, forms).kind === 'present'
      iso.push(s.responsePlane)
    }
  }
  const spent = new Set(b.spentTokens.map(t => t.toLowerCase()))
  const receipts = [...b.sentinelReceipts, ...(rb.kind === 'host_held_secret' ? [rb.receipt] : [])]
  if ([c.probeToken, ...receipts.map(r => r.token)].some(t => spent.has(t.toLowerCase())))
    return fail('oob_replayed')
  const gate = gateOf(p, c, b, probe, control, iso)
  const x: TierCtx = {
    c,
    b,
    probe,
    control,
    afterRead: reads,
    iso,
    leaked,
    openMs: probe.sent,
    endMs: probe.done,
    gate,
    writerGate: admitted => writersGatedTier(p, c, admitted),
  }
  const a = readbackTier(x)
  // An isolation veto on the internal sentinel's own secret also voids the blind tier over that receipt plane.
  const internalEcho =
    a?.ok === false &&
    a.code === 'oob_readback_echo_not_isolated' &&
    rb.kind === 'host_held_secret' &&
    rb.receipt.receiptKind === 'internal_hit'
  const derived = a !== null && (a.ok || internalEcho) ? a : firstProven(a, sentinelTier(p, x))
  if (!derived.ok || !httpTier(derived.tier)) return derived
  // The control was watched at least as long as the HTTP(S) callback took (`latencyCovered` on that hit).
  const http = c.httpHitAtMs
  const covered = http !== null && atOrBefore(control.sent + (http - probe.sent), c.watchUntilMs)
  return covered ? derived : fail('oob_control_window_too_short')
}

/**
 * P2-2B-Pre-5k3: a genuinely credential-free arm: no principal credential header, no attested actor and no attested
 * wire credential atom or persona binding (an unattested custody plane reads the wire headers alone).
 */
function credentialFree(a: CustodyArm): boolean {
  const c = a.fact.wireAuthCustody
  return (
    a.fact.canonicalActor === null &&
    credentialHeaderEntries(a.fact).length === 0 &&
    (c === null || (c.wireCredentialAtoms.length === 0 && c.hostPersonaBinding.kind !== 'persona'))
  )
}

/**
 * P2-2B-Pre-5k / 5k5: the inert control twin's trigger arm, its carrier naming the twin's non-resolvable host-minted
 * URL (`https://<token>.invalid/`, RFC 6761; `namesInert`), is served when the target tried that upstream fetch and
 * answered its failure in a COMPLETE sealed response envelope: a wire `error` (5xx), a wire validation `refused`
 * (400 / 422), or a sealed 2xx whose decoded payload is empty (the relay the failed fetch left blank). Never an auth or
 * route rejection (401 / 403 / 404 / 405), an envelope-decoded denial, a partial `ok`, an unanswered, cut or
 * body-absent answer, nor any arm whose carrier names a routable URL.
 */
export function inertControlFetchFailed(
  p: FactEvidenceProjection,
  trigger: CustodyArm,
  namesInert: boolean,
): boolean {
  if (!namesInert || p.view.envelope(trigger.ref).kind !== 'complete') return false
  const o = foldSealedOutcome(p.view, trigger.ref)
  if (o.kind === 'ok') return o.payload === 'empty' && o.outcome.source === 'wire'
  const t = o.kind === 'other' && o.outcome.source === 'wire' ? o.outcome : null
  return t?.kind === 'error' || (t?.kind === 'refused' && t.refusal === 'validation')
}

/** The control arm repeats its probe counterpart's shape (same origin, operation, principal). */
const TWIN_SHAPE = all(
  need(
    { kind: 'same', a: 'probe', b: 'ctrl', axis: ['origin', 'operation', 'principal'] },
    'control_twin_shape_unbound',
  ),
)
/** Both arms credential-free: no principal exists to bind, so the twin repeats origin and operation only. */
const CREDENTIAL_FREE_TWIN_SHAPE = all(
  need(
    { kind: 'same', a: 'probe', b: 'ctrl', axis: ['origin', 'operation'] },
    'control_twin_shape_unbound',
  ),
)

/**
 * The OOB control twin's shape obligation: a zero-credential probe paired with a zero-credential control twin binds
 * origin and operation (two anonymous sends share no credential atom to contrast); any credentialed side keeps the
 * sealed `principal` axis, so a credentialed probe beside an anonymous or mismatched control fails closed.
 */
export const oobTwinShape = (probe: CustodyArm, ctrl: CustodyArm): ObligationNode =>
  credentialFree(probe) && credentialFree(ctrl) ? CREDENTIAL_FREE_TWIN_SHAPE : TWIN_SHAPE
