/**
 * Invariant 4 — Untrusted Cryptographic / Trust-Boundary Forgery (V9-C1 formal confirmation microkernel).
 *
 * A forged-signature / signed-URL / derived-credential claim confirms only when the forged artifact's provenance is
 * proven inside the host-verified causal DAG; the host's own transcript records are HMAC-integrity bound:
 *
 *   - Host-record integrity: `signHostRecord` / `verifyHostRecordSignature` (HMAC-SHA256 over a canonical encoding,
 *     constant-time comparison) bind every cited transcript record to the host signing key.
 *   - `derived_crypto_binding`: `verifyDerivedCryptoBindingWitness` requires a Layer-1 host attestation deriving the
 *     consumed artifact from an upstream-emitted capability with monotonic `source <= derive <= request` timestamps.
 *   - Signed webhook / signed export / signed URL integrity: `isSignatureCarrierKey` / `hasSignatureCarrier` detect
 *     signature/HMAC carriers (never hardware MAC-address fields), and `evaluateSignatureProvenanceGuard` fails a
 *     1-hop signature-bearing terminal closed unless in-DAG emitter / crypto provenance is verified.
 *   - `evaluateCryptoForgeryInvariant`: the invariant verdict for the composite terminal gate.
 *
 * Strictly pure: no I/O, no clocks/randomness/env, no async, no module-level mutable state, regex literals only.
 */

import type { HostTranscriptEntry } from '../../composite-receipt.ts'
import type {
  CausalEdgeBinding,
  CompositeProofReceipt,
  HopReceipt,
} from '../../core/receipts/receipt-schemas.ts'
import { routeFamily } from '../support/origin-and-body-primitives.ts'
import {
  isMutatingMethod,
  isReadMethod,
  stepMutatesState,
  stepReadsState,
} from '../../oracle-invariants.ts'
import type { HydratableEntry } from '../../v8-oracle-hydrate.ts'
import { originsAgree } from '../support/origin-and-body-primitives.ts'
import {
  entryRefsEntity,
  findEntityCreationExchange,
  findNonErrorBatchRecord,
  isOk,
  normalizeGuardPath,
  readbackStateFingerprint,
} from '../../v8-oracle-families.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import { evaluateObligationTree, need } from '../primitives/index.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { assertNever, wireNumeral } from '../wire-body-dispatch.ts'
import { extractWireLeafSet } from '../wire-leaves.ts'
import { decodeProtocolRequest, type DecodedRequest } from '../../protocol/operation-ir.ts'
import { isProtocolSucceedingEntry } from '../support/protocol-entry-codec.ts'
import { protocolOperationsAgree } from '../support/protocol-operation-agree.ts'
import { nonCredHeadersMatch, type HeaderPlane } from '../support/request-credentials.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'
import { hasDuplicateJsonKeyInRaw } from '../support/v8-family-evidence.ts'
import * as HO from '../support/host-order.ts'
import { partReadings } from '../support/decoded-request-plane.ts'
import { readStepJson } from '../support/json-leaves.ts'
import {
  entryIsPostRedirectGet,
  foldStatus,
  outcomeIsDeniedOrNotFound,
} from '../support/typed-outcome.ts'
import { actorOfEntry } from '../support/hydrate-1.ts'
import { observedOrAbsent, persistedDeltaOf } from '../support/typed-baseline.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { decodeUrlencodedPlane } from '../support/decoded-request-plane.ts'
import { jwsIn, requestSlotJws } from '../support/jwt-wire-carrier.ts'
import { sha256Hex } from '../support/host-record-signature.ts'
export {
  sha256Hex,
  signHostRecord,
  verifyHostRecordSignature,
} from '../support/host-record-signature.ts'
const isFiniteTs = (ts: unknown): ts is number =>
  typeof ts === 'number' && Number.isFinite(ts) && ts >= 0
/** QA-14E6205D7: strict host clock order of an untimed pair (an equal millisecond is no order). */
export const clockStrictlyBefore = (a: HO.ClockArm, b: HO.ClockArm): boolean =>
  HO.legacyClockBefore(a, b) && !HO.legacyClockBefore(b, a)

// --- derived_crypto_binding ---------------------------------------------------------------------------------------

/**
 * An upstream hop output that emitted the binding's source capability. QA-14E6205D7: `span` is its host clock span
 * (absent = `'unstamped'`: orders only against an untimed request, never against a host-spanned one).
 */
export interface DerivedCryptoSource {
  readonly sourceId: string
  readonly timestampMs: number
  readonly span?: HO.HostSpanStamp
}
export type DerivedCryptoBindingWitness =
  | { readonly ok: true; readonly reason: string; readonly evidence: Record<string, unknown> }
  | { readonly ok: false; readonly reason: string }

/**
 * The one destination binder for causal edges (`value_binding`, `derived_crypto_binding`): the toHop's cited execution
 * arms (probe or setup; probe only on the terminal hop), never a control arm or ablation replay, optionally pinned to
 * the edge's declared `targetExchangeId`. A row the terminal probe did not send can never stand in as the edge target.
 */
export const edgeTargetEntries = (
  toHop: Pick<HopReceipt, 'exchangeIds'>,
  byId: ReadonlyMap<string, HostTranscriptEntry>,
  isTermTo: boolean,
  targetId?: string,
): HostTranscriptEntry[] =>
  toHop.exchangeIds
    .filter(id => !targetId || id === targetId)
    .map(id => byId.get(id)!)
    .filter(
      e =>
        (e.step.arm === 'probe' || (!isTermTo && e.step.arm === 'setup')) &&
        e.replayAttempt !== 'ablation_control',
    )

/**
 * S1-RK1 shape only: a `POST` / `PUT` / `PATCH` / `DELETE` write answered by a Post-Redirect-Get (`302` / `303`,
 * `entryIsPostRedirectGet`: same origin, never a login sink or path canonicalization) or a `500`: it may have committed
 * without serving a 2xx. It credits nothing alone: `state-witness.ts` admits it as a terminal only through its strict
 * readback (`nonzero` delta, pre-write baselines, sole writer), and composite-receipt-6 requires that readback.
 */
export const isCommittedNonSuccessShape = (e: HydratableEntry): boolean =>
  isMutatingMethod(e.step.method) &&
  stepMutatesState(e.step) && // credit: an `unknown` effect (unread / truncated `POST`) is no committed write
  (e.step.status === 500 || entryIsPostRedirectGet(e))
/**
 * The composite confirmation context's terminal exchange, the one authoritative resolver: the declared
 * `terminalExchangeId`, else the terminal hop's last protocol-succeeding probe (2xx semantic denials never qualify).
 * S1-RK1: the fallback never resolves a committed non-success write (`isCommittedNonSuccessShape`): only a declared
 * one, inside its terminal hop and with the strict readback, is admitted (composite-receipt-6).
 */
export const receiptTerminalExchange = (
  ti: Pick<CompositeProofReceipt['terminalImpact'], 'terminalExchangeId'>,
  termHop: Pick<HopReceipt, 'exchangeIds'>,
  byId: ReadonlyMap<string, HostTranscriptEntry>,
): HostTranscriptEntry | undefined =>
  ti.terminalExchangeId
    ? byId.get(ti.terminalExchangeId)
    : [...termHop.exchangeIds]
        .reverse()
        .map(id => byId.get(id)!)
        .find(e => e.step.arm === 'probe' && isProtocolSucceedingEntry(e))
/**
 * `derived_crypto_binding` destination. Into the terminal hop the edge stands for the forged credential's own use, so it
 * binds only the context's terminal exchange; when none resolves there is no target (fail closed).
 */
export function derivedCryptoEdgeTargets(
  receipt: Pick<CompositeProofReceipt, 'terminalImpact'>,
  toHop: Pick<HopReceipt, 'exchangeIds'>,
  byId: ReadonlyMap<string, HostTranscriptEntry>,
  isTermTo: boolean,
): HostTranscriptEntry[] {
  if (!isTermTo) return edgeTargetEntries(toHop, byId, false)
  const termId = receiptTerminalExchange(receipt.terminalImpact, toHop, byId)?.exchangeId
  return termId ? edgeTargetEntries(toHop, byId, true, termId) : []
}

/**
 * Every value one header line carries: the line, each `;` / `,` part (a cookie pair, a `t=..,v1=..` signature), and what
 * follows that part's auth scheme or `name=` (quotes dropped).
 */
const headerArtifacts = (line: string): readonly string[] => [
  line,
  ...line
    .split(';')
    .flatMap(part => part.split(','))
    .map(part => part.trim())
    .flatMap(part => [
      part,
      part.slice(part.indexOf(' ') + 1),
      part.slice(part.indexOf('=') + 1).replaceAll('"', ''),
    ]),
]

/**
 * SHA-256 of every artifact the recorded request put on the wire: each header value, path segment, query value and body
 * leaf, plus each compact JWS inside one. The declared `alg` never picks the carrier: a signed cookie, an opaque bearer
 * and a signed URL carry HMAC artifacts, and `EdDSA` signs a JWS too.
 */
function sentArtifactDigests(entry: HostTranscriptEntry): ReadonlySet<string> {
  const headers = entry.step.requestHeaders ?? {}
  const pathAndQuery = entry.step.pathAndQuery ?? ''
  const body = stepRequestBody(entry)
  const contentType = headerCI(headers, 'content-type')
  const lines = Object.values(headers)
  const slots = requestSlotJws({
    pathAndQuery,
    mediaType: contentType.split(';', 1)[0]!.trim().toLowerCase(),
    body,
  })
  const [path = '', ...rest] = pathAndQuery.split('?')
  const query = decodeUrlencodedPlane(rest.join('?'), 'form')
  return new Set(
    [
      ...lines.flatMap(headerArtifacts),
      ...lines.flatMap(jwsIn),
      ...path.split('/'),
      ...(query.kind === 'pairs' ? query.pairs : query.segmentPairs).map(([, v]) => v),
      ...extractWireLeafSet({ body, contentType }).leaves.map(l => l.value),
      ...slots.map(j => j.token),
    ]
      .filter(v => v !== '')
      .map(sha256Hex),
  )
}

/**
 * Layer-1 `derived_crypto_binding` witness: some `toEntries` exchange carries a host attestation deriving its artifact
 * from `edge.sourceCapabilityId` (matching `derivedCapabilityId` / `alg` when declared; `artifactDigest` is the exact
 * SHA-256 of an artifact that exchange sent, so attesting a token that never reached the wire binds nothing), and a
 * source emission precedes the derivation which precedes the request. QA-14E6205D7: in host order
 * (`HO.instantBetweenSpans`): the source span completed before the derivation instant, which is no later than the
 * request was sent; a derivation inside a straddling request span fails closed.
 */
export function verifyDerivedCryptoBindingWitness(
  edge: Extract<CausalEdgeBinding, { kind: 'derived_crypto_binding' }>,
  fromHopId: string,
  toHopId: string,
  sources: readonly DerivedCryptoSource[],
  toEntries: readonly HostTranscriptEntry[],
): DerivedCryptoBindingWitness {
  if (sources.length === 0)
    return {
      ok: false,
      reason: `sourceCapabilityId "${edge.sourceCapabilityId}" not emitted by "${fromHopId}".`,
    }
  let sawOutOfOrder = false
  for (const entry of toEntries) {
    if (!isFiniteTs(entry.timestampMs)) continue
    const reqArm = HO.clockArmOf(entry)
    for (const att of entry.cryptoAttestations ?? []) {
      if (att.derivedFromCapabilityId !== edge.sourceCapabilityId) continue
      if (edge.derivedCapabilityId && att.derivedCapabilityId !== edge.derivedCapabilityId) continue
      if (edge.alg && att.alg.toLowerCase() !== edge.alg.toLowerCase()) continue
      if (!isFiniteTs(att.timestampMs)) continue
      if (!sentArtifactDigests(entry).has(att.artifactDigest.toLowerCase())) continue
      const src = sources.find(o =>
        HO.instantBetweenSpans(
          { span: o.span ?? 'unstamped', timestampMs: o.timestampMs },
          att.timestampMs,
          reqArm,
        ),
      )
      if (src)
        return {
          ok: true,
          reason: 'Layer-1 derived_crypto_binding verified.',
          evidence: {
            sourceId: src.sourceId,
            targetExchangeId: entry.exchangeId,
            alg: att.alg,
            tSource: src.timestampMs,
            tDerive: att.timestampMs,
            tRequest: entry.timestampMs,
          },
        }
      sawOutOfOrder = true
    }
  }
  return {
    ok: false,
    reason: sawOutOfOrder
      ? 'derived_crypto_binding violated monotonic ordering.'
      : `toHop "${toHopId}" lacks Layer-1 derivedFromCapabilityId attestation.`,
  }
}

// --- Signed webhook / export / URL signature provenance -----------------------------------------------------------

/* causal_dag signature-carrier provenance. Hardware MAC-address fields are NOT cryptographic carriers. */
const SIG_CARRIER_KEY_RE =
  /(?:^|[-_])(?:sig|signature|hmac|digest|derivation)(?:$|[-_])|signature|hmac/i
const MAC_CARRIER_KEY_RE =
  /^(?:(?:x|request|req|message|msg|auth|api|webhook|payload|body|content)[-_])?mac(?:[-_](?:sha\d+|md5|\d+))?$/i
const SIGNED_URL_QUERY_KEY_RE = /^(?:x-)?sign$|^sig(?:\[\]|\d+)$/i
/** Cryptographic signature/MAC carrier key (`x-signature`, `stripe-signature`, `hmac`, `x-mac`, ...); never `mac_address` / `device_mac`. */
export const isSignatureCarrierKey = (key: string): boolean => {
  const k = key.trim()
  return SIG_CARRIER_KEY_RE.test(k) || MAC_CARRIER_KEY_RE.test(k)
}
/** Host-side detector for signature carriers across headers, query params, and (for non-reads) JSON request bodies. */
export function hasSignatureCarrier(
  entry: HydratableEntry | undefined,
  includeBody = true,
): boolean {
  if (!entry) return false
  for (const [k, v] of Object.entries(entry.step.requestHeaders ?? {}))
    if (isSignatureCarrierKey(k) && (includeBody || (typeof v === 'string' && v.trim().length > 0)))
      return true
  const raw = entry.step.pathAndQuery ?? entry.step.route ?? '',
    q = raw.indexOf('?')
  if (q >= 0)
    for (const [k, v] of new URLSearchParams(raw.slice(q + 1).split('#', 1)[0] ?? '').entries())
      if (
        (isSignatureCarrierKey(k) || SIGNED_URL_QUERY_KEY_RE.test(k.trim())) &&
        (includeBody || v.trim().length > 0)
      )
        return true
  // C60-S6D: the recorded body (`stepRequestBody`, raw wire first): JSON top-level keys plus form / multipart field names,
  // repeated keys kept. An unreadable (lossy, carrier-only) or clipped body fails closed.
  const text = includeBody ? stepRequestBody(entry) : ''
  if (text === null) return true
  const wire = extractWireLeafSet({ body: text, headers: entry.step.requestHeaders ?? null }),
    fields = wire.leaves.filter(l => l.format === 'form' || l.format === 'multipart')
  const keys = [...fields.map(l => l.key), ...Object.keys(rec(parseBody(text)))]
  return includeBody && (wire.truncated || keys.some(isSignatureCarrierKey))
}
const SIG_CLASS_RE = /^(?:webhook_forgery|webhook|forged_signature.*)$/i
export interface SignatureProvenanceGuardParams {
  normCls: string
  hopCount: number
  verifiedEdgeCount: number
  singleHopProofOk: boolean
  termEx: HydratableEntry | undefined
  terminalCtrl: HydratableEntry | undefined
  preChainControlIds: readonly string[]
  entriesById: ReadonlyMap<string, HydratableEntry>
  hasTermDerivedCrypto: boolean
  /** A primitive crypto oracle (cryptographic_scope_replay) already verified the in-transcript minting exchange. */
  hostVerifiedCryptoOracle?: boolean
  /** Host-verified capabilities emitted by cited non-terminal exec-arm exchanges in the DAG (never out-of-DAG own secrets). */
  dagMintedCaps?: ReadonlySet<string>
}
/** causal_dag provenance: a 1-hop (`hops < 2`, no verified edge) terminal carrying a signature carrier (or claiming a signature-forgery class) must prove in-DAG emitter/crypto provenance; otherwise fail closed. */
export function evaluateSignatureProvenanceGuard(p: SignatureProvenanceGuardParams): string | null {
  const term = p.termEx
  if (p.singleHopProofOk || p.hopCount >= 2 || p.verifiedEdgeCount > 0 || !term) return null
  const meth = term.step.method.toUpperCase(),
    isRead = isReadMethod(meth)
  const atts = term.cryptoAttestations ?? []
  // Fail closed on a missing/non-finite attestation or terminal timestamp: derivation-before-request ordering must be
  // provable. QA-14E6205D7: in host order, so an attestation instant inside the terminal's span never counts.
  const termArm = HO.clockArmOf(term)
  const hasInDagAttestation =
    atts.length > 0 &&
    Boolean(p.dagMintedCaps?.size) &&
    isFiniteTs(term.timestampMs) &&
    atts.every(a => {
      const ts = (a as { timestampMs?: unknown }).timestampMs
      return (
        p.dagMintedCaps!.has(a.derivedFromCapabilityId) &&
        isFiniteTs(ts) &&
        HO.strictlyBeforeByHostOrder(
          { span: HO.hostInstantOf(ts), timestampMs: ts },
          termArm,
          HO.legacyClockBefore,
        )
      )
    })
  if ((isRead && p.hostVerifiedCryptoOracle) || p.hasTermDerivedCrypto || hasInDagAttestation)
    return null
  const hasSigCarrier = hasSignatureCarrier(term, !isRead)
  if (!hasSigCarrier && !(!isRead && SIG_CLASS_RE.test(p.normCls))) return null
  const termFam = routeFamily(term.step.route ?? term.step.pathAndQuery)
  const hasDeniedCtrl =
    outcomeIsDeniedOrNotFound(foldStatus(p.terminalCtrl?.step.status)) ||
    p.preChainControlIds.some(cid => {
      const c = p.entriesById.get(cid)
      return Boolean(
        c &&
        c.step.arm === 'control' &&
        outcomeIsDeniedOrNotFound(foldStatus(c.step.status)) &&
        c.step.method.toUpperCase() === meth &&
        (!termFam || routeFamily(c.step.route ?? c.step.pathAndQuery) === termFam),
      )
    })
  if (!hasDeniedCtrl && !hasSigCarrier) return null
  return isRead
    ? 'signed_url_unproven_capability_provenance: 1-hop signature-bearing read requires >= 2 hops with a verified causal edge or host-attested derived_crypto_binding proving in-DAG signature/capability provenance.'
    : 'forged_signature_unproven_secret_provenance: 1-hop signature-bearing terminal exchange requires >= 2 hops with a verified causal edge or host-attested derived_crypto_binding proving in-DAG emitter/crypto provenance.'
}

// --- Invariant verdict --------------------------------------------------------------------------------------------

export interface CryptoForgeryVerdict {
  readonly invariant: 'crypto_forgery'
  /** No unproven 1-hop signature-bearing / forged-signature terminal (in-DAG provenance verified or out of scope). */
  readonly holds: boolean
  readonly reason: string | null
  /** The terminal request carries a signature / HMAC carrier (header, signed-URL query key, or non-read body key). */
  readonly signatureCarrier: boolean
}

/** Invariant 4: untrusted cryptographic / trust-boundary forgery verdict for a composite terminal exchange. */
export function evaluateCryptoForgeryInvariant(
  p: SignatureProvenanceGuardParams,
): CryptoForgeryVerdict {
  const reason = evaluateSignatureProvenanceGuard(p)
  const signatureCarrier = hasSignatureCarrier(
    p.termEx,
    Boolean(p.termEx && !isReadMethod(p.termEx.step.method)),
  )
  return { invariant: 'crypto_forgery', holds: reason === null, reason, signatureCarrier }
}

// --- R3-05 B1 / B2 / S8 / S9: Target-bound readback & crypto scope ------------------------------------------------
const SELF_PROFILE_READBACK_RE =
  /^\/(?:(?:api|rest)\/)?(?:v\d+\/)?(?:me|profile|whoami|session|account\/me|users\/me)(?:\/|$)/i
const TARGET_ENTITY_KEY_RE =
  /^(?:id|entity_?id|record_?id|order_?id|file_?id|doc_?id|item_?id|export_?id)$/i
const normKey = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')

/** Deterministic UTF-16 code-unit order (never locale-sensitive `localeCompare`). */
export const codepointCmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** Path of `raw` normalized exactly as `routeFamily` sees it, so raw and family segments align index-for-index. */
function familyAlignedSegs(raw: string): { raw: string[]; fam: string[] } {
  const path = raw.split(/[?#]/, 1)[0] ?? ''
  const norm =
    path
      .replace(/\/{2,}/g, '/')
      .replace(/\/+$/, '')
      .toLowerCase() || '/'
  return { raw: norm.split('/'), fam: routeFamily(path).split('/') }
}
/**
 * Same concrete `:id` slot value, raw or percent-decoded. Servers disagree on a broken escape (`%zz`, a latin1 `%e9`), so
 * two spellings with one are the same object only to the competing-write `veto`, never to `credit` a readback.
 */
const sameIdSlot = (a: string, b: string, polarity: 'credit' | 'veto'): boolean => {
  if (a === b) return true
  const [x, y] = [partReadings(a, 'literal'), partReadings(b, 'literal')]
  return x[0] === y[0] && (polarity === 'veto' || (x.length === 1 && y.length === 1))
}
/** R3-05 review: a `.`/`..` segment (raw or `%2e`/`%2f`/`%5c`-encoded; segs are lowercased) re-targets the path (fail closed). */
const hasDotSeg = (segs: readonly string[]): boolean =>
  segs.some(s =>
    s
      .replaceAll('%2e', '.')
      .replaceAll('%2f', '/')
      .replaceAll('%5c', '/')
      .replaceAll('\\', '/')
      .split('/')
      .some(p => p === '.' || p === '..'),
  )

function collectTargetEntityIds(target: HydratableEntry): string[] {
  const out: string[] = []
  if (target.entityId?.trim()) out.push(target.entityId.trim())
  const j = target.step.json
  if (j && typeof j === 'object' && !Array.isArray(j)) {
    for (const [k, v] of Object.entries(j as Record<string, unknown>)) {
      if (typeof v === 'string' && v.trim().length >= 3 && TARGET_ENTITY_KEY_RE.test(k))
        out.push(v.trim())
    }
  }
  return out
}

/** C60-S6D: decoded from the recorded body text (`stepRequestBody`, raw wire first), never the folded `requestJson`. */
const decodeReq = (e: HydratableEntry): DecodedRequest =>
  decodeProtocolRequest({
    origin: e.origin,
    method: e.step.method,
    path: e.step.pathAndQuery ?? e.step.route ?? '/',
    headers: e.step.requestHeaders ?? undefined,
    body: stepRequestBody(e) || undefined,
  })
/** Key-sorted JSON (never drops a key: every request member may address the object). */
const canonJson = (v: unknown): string =>
  JSON.stringify(v ?? null, (_k, x: unknown) =>
    x !== null && typeof x === 'object' && !Array.isArray(x)
      ? Object.fromEntries(Object.entries(x).sort(([p], [q]) => codepointCmp(p, q)))
      : x,
  )
/** BH50: the same read request: decoded operation (opId) and request body; a route key never sees the body. */
function sameReadRequest(a: HydratableEntry, b: HydratableEntry): boolean {
  const [aReq, bReq, ka, kb] = [decodeReq(a), decodeReq(b), bodyKey(a), bodyKey(b)]
  return (
    protocolOperationsAgree(aReq, bReq) &&
    aReq.opId === bReq.opId &&
    (ka === null || kb === null || ka === kb)
  )
}
/** C60-S6D: key-sorted recorded body (`stepRequestBody`); `null` (unreadable) never narrows the baseline veto. */
const bodyKey = (e: HydratableEntry): string | null => {
  const t = stepRequestBody(e),
    j = t ? parseBody(t) : null
  return t === null ? null : canonJson(j === undefined ? t : j)
}
const isRestEntry = (e: HydratableEntry): boolean => decodeReq(e).transport === 'rest'
/** BH107: the exact sent request target (fragment dropped); case, `;`, empty parts and every `?` stay distinct. */
const requestTargetOf = (e: HydratableEntry): string => e.step.pathAndQuery?.split('#', 1)[0] ?? ''
const headerPlaneOf = (e: HydratableEntry): HeaderPlane => ({
  requestHeaders: e.step.requestHeaders ?? {},
  attestedAuthHeaders: e.wireCredentialProvenance?.vaultHeaderNames ?? [],
})
/** Two request header names equal after trim + lowercase: the wire carries both, the plane keeps only one. */
const hasHeaderNameCollision = (e: HydratableEntry): boolean => {
  const names = Object.keys(e.step.requestHeaders ?? {}).map(k => k.trim().toLowerCase())
  return new Set(names).size !== names.length
}
/**
 * BH107: the same object: the opId folds ids and drops the query, so only the exact request target, the lossless
 * request body (`stepRequestBody`) and the non-credential request headers (a header-selected scope) bind it. A
 * missing target, a lossy body or colliding header names never bind (fail closed).
 */
function sameReadTarget(a: HydratableEntry, b: HydratableEntry): boolean {
  const body = stepRequestBody(a)
  return (
    requestTargetOf(a) !== '' &&
    requestTargetOf(a) === requestTargetOf(b) &&
    body !== null &&
    body === stepRequestBody(b) &&
    !hasHeaderNameCollision(a) &&
    !hasHeaderNameCollision(b) &&
    nonCredHeadersMatch(headerPlaneOf(a), headerPlaneOf(b))
  )
}

function canonicalReadbackRouteKey(e: HydratableEntry): string {
  const raw = (e.step.pathAndQuery ?? e.step.route ?? '').trim()
  if (!raw) return ''
  const qAt = raw.indexOf('?'), // the FIRST `?`: a later one is query text, never dropped
    path = qAt < 0 ? raw : raw.slice(0, qAt),
    q = qAt < 0 ? '' : raw.slice(qAt + 1)
  const cleanP = normalizeGuardPath(path),
    qs = q.split('#', 1)[0] ?? ''
  const pairs = [...new URLSearchParams(qs).entries()]
    .map(([k, v]) => [k.trim().toLowerCase(), v.trim().toLowerCase()] as const)
    .sort((a, b) => codepointCmp(a[0], b[0]) || codepointCmp(a[1], b[1]))
  return pairs.length > 0 ? `${cleanP}?${pairs.map(([k, v]) => `${k}=${v}`).join('&')}` : cleanP
}

/**
 * State-slice fingerprint for baseline bracketing (default: whole readback body). c60-f7910c6032: a broker-cut or a
 * repeated-key body (`readbackStateFingerprint`) is null, so its baseline is unobserved and never credits a delta.
 */
type ReadbackStateFp = (e: HydratableEntry) => string | null
const wholeStateFp: ReadbackStateFp = e => readbackStateFingerprint(e.step)
const idOf = (x: unknown): string | null =>
  typeof x === 'string'
    ? x.trim().toLowerCase()
    : typeof x === 'number'
      ? wireNumeral(x).toLowerCase()
      : null
/** Hits of `ids` among scalar values and object keys: whole tree, iterative, uncapped, cycle-safe. */
function idHits(root: unknown, ids: ReadonlySet<string>): number {
  const stack: unknown[] = [root],
    seen = new Set<object>()
  let hits = 0
  while (stack.length > 0) {
    const n = stack.pop(),
      s = idOf(n)
    if (s !== null) hits += ids.has(s) ? 1 : 0
    else if (n !== null && typeof n === 'object' && !seen.has(n)) {
      seen.add(n)
      for (const [k, v] of Object.entries(n)) {
        hits += !Array.isArray(n) && ids.has(idOf(k) ?? '') ? 1 : 0
        stack.push(v)
      }
    }
  }
  return hits
}
const rec = (x: unknown): Record<string, unknown> =>
  x !== null && typeof x === 'object' ? (x as Record<string, unknown>) : {}
/** Last-wins reading; both callers read a repeated key on their own polarity. */
const parseBody = (b: string): unknown => {
  const read = parseWireJsonText(b)
  switch (read.kind) {
    case 'unique':
      return read.value
    case 'duplicate_key':
      return read.lastWins
    case 'invalid_or_truncated':
      return undefined
    default:
      return assertNever(read)
  }
}
const UNREADABLE_BODY = Symbol('unreadable_body')
/** C60-S6D: a batch's recorded JSON body; an unreadable body or a repeated key (the fold hides a reading) is unreadable. */
const wireJson = (e: HydratableEntry | undefined): unknown => {
  const t = e ? stepRequestBody(e) : ''
  return t === null || hasDuplicateJsonKeyInRaw(t) ? UNREADABLE_BODY : parseBody(t)
}
/**
 * BH38-R2: the batch's id set from its own wire request, never agent-supplied ids: the union of every list carrying
 * `f` (scalar array, records sharing `f`'s key, id-keyed map, query multi-value). Null (fail closed) when `f` is in no
 * list, a member is no scalar id, or `own` is unlisted. No entry cap and no length floor (whole-scalar matching).
 */
function wireBatchIds(
  batch: HydratableEntry | undefined,
  f: string,
  own: string,
): Set<string> | null {
  const ids = new Set<string>(),
    body = wireJson(batch),
    stack: unknown[] = [body],
    seen = new Set<object>(),
    q = new Map<string, string[]>()
  if (body === UNREADABLE_BODY) return null
  let bad = false
  const take = (xs: unknown[]): void => {
    for (const x of xs) {
      const s = idOf(x)
      if (s) ids.add(s)
      else bad = true
    }
  }
  while (stack.length > 0) {
    const n = stack.pop()
    if (n === null || typeof n !== 'object' || seen.has(n)) continue
    seen.add(n)
    const vs = Object.values(n)
    if (Array.isArray(n)) {
      const k = n.some(x => idOf(x) === f)
        ? null
        : n.flatMap(x => Object.keys(rec(x)).filter(k => idOf(rec(x)[k]) === f))[0]
      if (k !== undefined) take(k === null ? n : n.map(x => rec(x)[k]))
    } else if (Object.keys(n).some(k => idOf(k) === f)) take(Object.keys(n))
    for (const v of vs) stack.push(v)
  }
  for (const [k, v] of new URLSearchParams(batch?.step.pathAndQuery?.split('?')[1] ?? '')) {
    const g = k.replace(/\[[^\]]*\]$/, '')
    q.set(g, [...(q.get(g) ?? []), ...v.split(',')])
  }
  for (const vs of q.values()) if (vs.some(v => idOf(v) === f)) take(vs)
  return !bad && ids.has(f) && own !== '' && ids.has(own) ? ids : null
}
/** `key\0value` pairs the batch wire request writes: JSON object members at any depth plus query params (uncapped). */
function wirePairs(batch: HydratableEntry | undefined): Set<string> {
  const out = new Set<string>(),
    stack: unknown[] = [wireJson(batch)],
    seen = new Set<object>()
  while (stack.length > 0) {
    const n = stack.pop()
    if (n === null || typeof n !== 'object' || seen.has(n)) continue
    seen.add(n)
    for (const [k, v] of Object.entries(n)) {
      const s = idOf(v)
      if (s !== null && !Array.isArray(n)) out.add(`${k}\0${s}`)
      else stack.push(v)
    }
  }
  for (const [k, v] of new URLSearchParams(batch?.step.pathAndQuery?.split('?')[1] ?? ''))
    out.add(`${k}\0${idOf(v)}`)
  return out
}
const routePath = (e: HydratableEntry | undefined): string =>
  (e?.step.pathAndQuery ?? '').split('?')[0]!.toLowerCase().replace(/\/+$/, '')
/**
 * BH38-R3: positive identity, never by exclusion alone (a body cannot tell an identity key from a link key without a
 * key-name wordlist): `rb` addresses `f` itself as the final path segment directly under the batch's collection (the
 * batch path or its parent). List, map and sub-resource readbacks are not identified (fail closed).
 */
function addressesBatchRecord(
  rb: HydratableEntry,
  batch: HydratableEntry | undefined,
  f: string,
): boolean {
  const p = routePath(rb),
    b = routePath(batch),
    i = p.lastIndexOf('/')
  return (
    b !== '' &&
    idOf(p.slice(i + 1)) === f &&
    [b, b.slice(0, b.lastIndexOf('/'))].includes(p.slice(0, i))
  )
}
/**
 * BH38-R: `fid`'s record slice of a readback. Null (no delta, fail closed) when the batch id set is not derivable from
 * `batch`'s wire request (or `batch` is absent), the readback does not address `fid` itself, the slice is not that
 * readback's root record (or its sole wrapped member), the slice names another batch id, or `fid` occurs more than
 * once in the readback (e.g. an embedded back-reference): a legitimate own-record write (an own record linking `fid`)
 * never masquerades as a foreign delta. The state is write reflection only: the record's top-level members whose key
 * and value the batch wire request wrote. A derived field (e.g. a count of linking records) or an embedded sub-record
 * changing as a side effect of an own-record write is no foreign delta.
 */
export function batchRecordSliceFp(
  fid: string,
  own: unknown,
  batch: HydratableEntry | undefined,
): ReadbackStateFp {
  const f = idOf(fid) ?? '',
    o = idOf(own) ?? '',
    one = new Set([f]),
    ids = wireBatchIds(batch, f, o),
    written = wirePairs(batch)
  ids?.delete(f)
  return e => {
    const reading = readStepJson(e.step) // c60-e869c5d418: only the sealed reading, never a last-wins re-parse
    if (reading.kind !== 'parsed') return null
    const root = reading.value,
      r = ids && findNonErrorBatchRecord(root, undefined, fid),
      top = Object.values(rec(root))
    return r &&
      (r === root || (top.length === 1 && top[0] === r)) &&
      addressesBatchRecord(e, batch, f) &&
      !idHits(r, ids) &&
      idHits(root, one) === 1
      ? readbackStateFingerprint({
          json: Object.fromEntries(
            Object.entries(r).filter(
              ([k, v]) => idOf(v) !== null && written.has(`${k}\0${idOf(v)}`),
            ),
          ),
        })
      : null
  }
}
/**
 * R3-05 N1 / C1 (sole implementation, re-exported by state-witness): `rb`'s state fingerprint plus those of every
 * earlier (pre-`target`, else pre-`rb`) same-origin/route/method/actor 2xx baseline of the same decoded read (BH50);
 * null when `rb` has no fingerprintable state or route. `routeBaselines` keeps every same-origin/route/method/actor
 * baseline (body-blind, the pre-BH50 set): only the zero-delta VETO reads it, so narrowing a delta never weakens it.
 * BH107: `targetBaselines` narrows `baselines` to the same object (`sameReadTarget`); only it credits a delta and
 * opens the sole-writer window, while every veto keeps reading the wider sets. QA-14E6205D7: "earlier" is host order
 * against the cutoff exchange: the veto sets keep every baseline not provably sent after the cutoff completed (a
 * straddling read may already see the write), while a credit (`targetBaselines`, `creditedBaselines`) must have
 * completed before the cutoff was sent.
 */
export function preProbeBaselineFingerprints(
  rb: HydratableEntry,
  target: HydratableEntry | undefined,
  entriesById: ReadonlyMap<string, HydratableEntry>,
  fp: ReadbackStateFp = wholeStateFp,
): {
  rbFp: string
  baselines: Array<string | null>
  targetBaselines: Array<string | null>
  routeBaselines: Array<string | null>
  creditedBaselines: HO.ClockArm[]
} | null {
  const rbFp = fp(rb)
  const rbRoute = canonicalReadbackRouteKey(rb)
  if (!rbFp || !rbRoute) return null
  const rbMeth = rb.step.method.toUpperCase(),
    rbActor = normKey(actorOfEntry(rb))
  const cutoffEntry = isFiniteTs(target?.timestampMs)
    ? target
    : isFiniteTs(rb.timestampMs)
      ? rb
      : null
  const cutoff = cutoffEntry ? HO.clockArmOf(cutoffEntry) : null
  const baselines: Array<string | null> = [],
    targetBaselines: Array<string | null> = [],
    routeBaselines: Array<string | null> = []
  const creditedBaselines: HO.ClockArm[] = []
  for (const pre of entriesById.values()) {
    if (pre.exchangeId === rb.exchangeId || pre.exchangeId === target?.exchangeId) continue
    if (
      !isOk(pre.step.status) ||
      !stepReadsState(pre.step) ||
      pre.step.method.toUpperCase() !== rbMeth
    )
      continue
    const preArm = HO.clockArmOf(pre)
    if (
      cutoff !== null &&
      (!isFiniteTs(pre.timestampMs) ||
        HO.strictlyBeforeByHostOrder(cutoff, preArm, HO.legacyClockBefore))
    )
      continue
    if (
      originsAgree(pre, rb) &&
      canonicalReadbackRouteKey(pre) === rbRoute &&
      normKey(actorOfEntry(pre)) === rbActor
    ) {
      const preFp = fp(pre)
      routeBaselines.push(preFp)
      if (!sameReadRequest(pre, rb)) continue
      baselines.push(preFp)
      if (!sameReadTarget(pre, rb)) continue
      if (cutoff !== null && !HO.strictlyBeforeByHostOrder(preArm, cutoff, clockStrictlyBefore))
        continue
      targetBaselines.push(preFp)
      // Only a fingerprinted same-object baseline witnesses state: a null one must not narrow the sole-writer window.
      if (preFp !== null) creditedBaselines.push(preArm)
    }
  }
  return { rbFp, baselines, targetBaselines, routeBaselines, creditedBaselines }
}
/**
 * C1: `rb` brackets the probe with a host-observed persisted delta — a pre-probe same-object (BH107) baseline
 * read exists and EVERY same-route/method/actor baseline of the same read differs from `rb`. Never used alone to bind an unrelated route.
 */
export function hasBracketingBaselineDelta(
  rb: HydratableEntry,
  target: HydratableEntry | undefined,
  entriesById: ReadonlyMap<string, HydratableEntry>,
  fp?: ReadbackStateFp,
): boolean {
  const b = preProbeBaselineFingerprints(rb, target, entriesById, fp)
  // QA-55351BC6B n1: an unfingerprinted same-read baseline is `absent`, so the fold is `unproven`, never a delta.
  const delta = b
    ? persistedDeltaOf(
        observedOrAbsent(b.rbFp, 'readback_state_unobserved'),
        b.baselines.map(f => observedOrAbsent(f, 'baseline_state_unobserved')),
      )
    : null
  return Boolean(b && b.targetBaselines.some(fp => fp !== null) && delta?.kind === 'nonzero')
}
/**
 * BH38 (sole readback-persistence predicate): `rb` proves `target` persisted only as a strictly later 2xx read bound
 * to `target` that brackets a pre-probe baseline delta (of `fp`'s state slice). Presence alone or an absent baseline
 * is no delta (fail closed). BH38-R9: `target` must be the sole 2xx write bound to `rb` from the last baseline through
 * `rb` (an unordered one counts); another actor's legitimate write in that window owns the delta. BH38-R10: binding is
 * route-shaped, so an alias-route write (GraphQL, other version, body-addressed) of another (or unknown) actor counts,
 * at any status (BH38-R11: a 303 post/redirect/get or 5xx write may persist).
 */
export function isBoundReadbackDelta(
  rb: HydratableEntry,
  target: HydratableEntry | undefined,
  entriesById: ReadonlyMap<string, HydratableEntry>,
  fp?: ReadbackStateFp,
): boolean {
  if (!target || rb.exchangeId === target.exchangeId || !isOk(rb.step.status)) return false
  const [rArm, tArm] = [HO.clockArmOf(rb), HO.clockArmOf(target)]
  // QA-14E6205D7: `rb` follows `target` in host order (a same-millisecond untimed pair: sealed custody order).
  const rbAfter = (t: HO.ClockArm, r: HO.ClockArm): boolean =>
    clockStrictlyBefore(t, r) ||
    (HO.legacyClockBefore(t, r) && HO.legacyClockBefore(r, t) && hostOrderAfter(rb, target))
  if (
    !isFiniteTs(rb.timestampMs) ||
    !isFiniteTs(target.timestampMs) ||
    !HO.strictlyBeforeByHostOrder(tArm, rArm, rbAfter) ||
    !isReadbackBoundToTarget(rb, target) ||
    !hasBracketingBaselineDelta(rb, target, entriesById, fp)
  )
    return false
  const credited =
      preProbeBaselineFingerprints(rb, target, entriesById, fp)?.creditedBaselines ?? [],
    tActor = normKey(actorOfEntry(target))
  for (const w of entriesById.values()) {
    if (w.exchangeId === rb.exchangeId || w.exchangeId === target.exchangeId) continue
    if (stepReadsState(w.step)) continue
    // QA-14E6205D7: outside the window only when host order places `w` before a credited baseline or after `rb`.
    const wArm = HO.clockArmOf(w)
    if (
      credited.some(b => HO.strictlyBeforeByHostOrder(wArm, b, clockStrictlyBefore)) ||
      HO.strictlyBeforeByHostOrder(rArm, wArm, clockStrictlyBefore)
    )
      continue
    // BH38-R11: another actor's write owns the delta whatever its status (a 3xx/5xx write may persist).
    if (!tActor || normKey(actorOfEntry(w)) !== tActor) return false
    if (isOk(w.step.status) && (routeFamilyBinds(rb, w, 'veto') || isReadbackBoundToTarget(rb, w)))
      return false
  }
  return true
}

const CF_EPOCH: TimelineEpoch = Object.freeze({ id: 'crypto-forgery-transcript' })
const HOST_ORDER_AFTER = need(
  { kind: 'before', a: 'earlier', b: 'later' },
  'crypto_forgery_not_host_ordered',
)
/** C60-S6D: `later` provably follows `earlier` in host custody order (a sealed legacy host-window view, never raw `seq`). */
function hostOrderAfter(later: HydratableEntry, earlier: HydratableEntry): boolean {
  const entries = [later, earlier].map(e => ({
    ...e,
    step: { ...e.step, pathAndQuery: e.step.pathAndQuery || '/', status: e.step.status ?? 0 },
  }))
  let v: EvidenceView
  try {
    v = sealLiveEvidenceView({
      kind: 'hydratable_entries',
      epoch: CF_EPOCH,
      custody: 'legacy_host_window',
      entries,
    })
  } catch (err) {
    if (err instanceof TypeError) return false // an unsealable sequence orders nothing
    throw err
  }
  // `order(l, e) === 'after'` is `Before(e, l)`: `precedes` is a strict seq order, so it is antisymmetric.
  const arms = { earlier: earlier.exchangeId, later: later.exchangeId }
  return evaluateObligationTree(HOST_ORDER_AFTER, v, { arms, groups: {} }).ok
}
/**
 * R3-05 N1: True when `target` newly minted a concrete entity ID in-chain (not pre-existing in an
 * earlier 2xx response) and `rb` reads that exact entity on the same origin.
 */
export function isReadbackOfNewlyCreatedEntity(
  rb: HydratableEntry,
  target: HydratableEntry | undefined,
  entriesById: ReadonlyMap<string, HydratableEntry>,
): boolean {
  if (!target || !originsAgree(rb, target)) return false
  const pool = [...entriesById.values()]
  for (const eid of collectTargetEntityIds(target)) {
    const nid = normKey(eid)
    if (!nid || !(entryRefsEntity(rb, nid) || rb.correlationIds?.some(c => normKey(c) === nid)))
      continue
    const creator = findEntityCreationExchange(nid, pool, target.origin)
    if (creator && creator.exchangeId === target.exchangeId) return true
  }
  return false
}

/** Path-shaped binding: same origin, exact or parent/child route family, no contradicting concrete `:id` slot. */
function routeFamilyBinds(
  rb: HydratableEntry,
  target: HydratableEntry,
  polarity: 'credit' | 'veto',
): boolean {
  if (!originsAgree(rb, target)) return false
  const rbRaw = rb.step.route ?? rb.step.pathAndQuery ?? ''
  const tRaw = target.step.route ?? target.step.pathAndQuery ?? ''
  const rbFam = routeFamily(rbRaw.split(/[?#]/, 1)[0] ?? '')
  const tFam = routeFamily(tRaw.split(/[?#]/, 1)[0] ?? '')
  if (SELF_PROFILE_READBACK_RE.test(rbFam) && !SELF_PROFILE_READBACK_RE.test(tFam)) return false
  if (
    rbFam &&
    tFam &&
    (rbFam === tFam || rbFam.startsWith(`${tFam}/`) || tFam.startsWith(`${rbFam}/`))
  ) {
    // DA2 L06 P0-1: an ID conflict is any concrete-value mismatch at a segment `routeFamily` normalized to `:id`.
    const rS = familyAlignedSegs(rbRaw),
      tS = familyAlignedSegs(tRaw)
    let idConflict =
      rS.raw.length !== rS.fam.length ||
      tS.raw.length !== tS.fam.length ||
      hasDotSeg(rS.raw) ||
      hasDotSeg(tS.raw)
    const minLen = Math.min(rS.fam.length, tS.fam.length)
    for (let i = 0; !idConflict && i < minLen; i++) {
      if (rS.fam[i] !== ':id' && tS.fam[i] !== ':id') continue
      idConflict = rS.fam[i] !== tS.fam[i] || !sameIdSlot(rS.raw[i]!, tS.raw[i]!, polarity)
    }
    return !idConflict
  }
  return false
}

/**
 * R3-05 B1 / B2 / S9: True only when post-chain readback `rb` is structurally bound to `target` on the same origin:
 * either (a) (REST only) exact or parent/child route family without contradicting concrete dynamic-ID segments,
 * or (b) matching concrete entity ID from `target`. Never treats an unrelated route's baseline delta as binding.
 * Rejects unrelated self-profile reads (`/me`, `/v1/users/me`, `/rest/profile`, `/whoami`) when `target` is elsewhere.
 */
export function isReadbackBoundToTarget(
  rb: HydratableEntry,
  target: HydratableEntry | undefined,
): boolean {
  if (!target || !originsAgree(rb, target)) return false
  // BH50: a shared GraphQL/RPC endpoint path never addresses the object: only an exact entity id binds there.
  if (isRestEntry(rb) && isRestEntry(target) && routeFamilyBinds(rb, target, 'credit')) return true
  return readbackRefsTargetEntity(rb, target)
}

/** c60-fce987ea7f G4: `rb` (same origin) references one of `target`'s concrete entity ids; never a route family. */
export function readbackRefsTargetEntity(rb: HydratableEntry, target: HydratableEntry): boolean {
  if (!originsAgree(rb, target)) return false
  for (const eid of collectTargetEntityIds(target)) {
    const nid = normKey(eid)
    if (nid && (entryRefsEntity(rb, nid) || rb.correlationIds?.some(c => normKey(c) === nid)))
      return true
  }
  return false
}

/**
 * R3-05 S8: Select a host-bound target tenant from response markers without trusting worker hints.
 * When multiple markers exist, select deterministically from host-known non-source tenants only.
 */
export function selectHostBoundCryptoTargetTenant(
  responseTenants: ReadonlySet<string>,
  sourceTenant: string,
  hostKnownTenants: ReadonlySet<string>,
): string {
  if (responseTenants.size === 0) return ''
  const src = sourceTenant.trim().toLowerCase()
  const sorted = [...responseTenants]
    .map(t => t.trim().toLowerCase())
    .filter(Boolean)
    .sort()
  if (sorted.length === 1) return sorted[0]!
  const knownForeign = sorted.filter(t => t !== src && hostKnownTenants.has(t))
  if (knownForeign.length > 0) return knownForeign[0]!
  return src && sorted.includes(src) ? src : sorted[0]!
}
