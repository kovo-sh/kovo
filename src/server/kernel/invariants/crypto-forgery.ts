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
import { createHash, createHmac, timingSafeEqual } from 'node:crypto'
import type {
  CausalEdgeBinding,
  CompositeProofReceipt,
  HopReceipt,
  HostSignableRecord,
  HostTranscriptEntry,
} from '../../composite-receipt.ts'
import { isReadMethod, routeFamily, stepReadsState } from '../../oracle-invariants.ts'
import type { HydratableEntry } from '../../v8-oracle-hydrate.ts'
import {
  entryRefsEntity,
  findEntityCreationExchange,
  findNonErrorBatchRecord,
  isOk,
  normalizeGuardPath,
  originsAgree,
  readbackStateFingerprint,
} from '../../v8-oracle-families.ts'
import { decodeProtocolRequest, type DecodedRequest } from '../../protocol/operation-ir.ts'
import { isProtocolSucceedingEntry, protocolOperationsAgree } from './victim-setup-idor.ts'
import { nonCredHeadersMatch, type HeaderPlane } from '../support/request-credentials.ts'
import { stepRequestBody } from '../support/v8-family-evidence.ts'

const SHA256_RE = /^[0-9a-f]{64}$/
const isFiniteTs = (ts: unknown): ts is number =>
  typeof ts === 'number' && Number.isFinite(ts) && ts >= 0

// --- Host-record HMAC integrity -----------------------------------------------------------------------------------

export const sha256Hex = (value: string): string =>
  createHash('sha256').update(value, 'utf8').digest('hex')
function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(',')}]`
  return `{${Object.entries(value as Record<string, unknown>)
    .filter(([k, v]) => k !== 'hostSignature' && v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalStringify(v)}`)
    .join(',')}}`
}
export const signHostRecord = (record: HostSignableRecord, signingKey: string): string =>
  createHmac('sha256', signingKey).update(canonicalStringify(record), 'utf8').digest('hex')
/** Constant-time HMAC verification of a host-signed transcript record (fails closed on absent/malformed signatures). */
export function verifyHostRecordSignature(record: HostSignableRecord, signingKey: string): boolean {
  if (!record.hostSignature || !SHA256_RE.test(record.hostSignature.toLowerCase())) return false
  const expected = Buffer.from(signHostRecord(record, signingKey), 'hex'),
    actual = Buffer.from(record.hostSignature.toLowerCase(), 'hex')
  return expected.length === actual.length && timingSafeEqual(expected, actual)
}

// --- derived_crypto_binding ---------------------------------------------------------------------------------------

/** An upstream hop output that emitted the binding's source capability. */
export interface DerivedCryptoSource {
  readonly sourceId: string
  readonly timestampMs: number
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
 * The composite confirmation context's terminal exchange, the one authoritative resolver: the declared
 * `terminalExchangeId`, else the terminal hop's last protocol-succeeding probe (2xx semantic denials never qualify).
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
 * `derived_crypto_binding` destination. Into the terminal hop the edge waives the clean-denied-control requirement, so
 * it binds only the context's terminal exchange; when none resolves there is no target (fail closed).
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
 * Layer-1 `derived_crypto_binding` witness: some `toEntries` exchange carries a host attestation deriving its artifact
 * from `edge.sourceCapabilityId` (matching `derivedCapabilityId` / `alg` when declared, sha256 artifact digest), and a
 * source emission precedes the derivation which precedes the request.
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
    for (const att of entry.cryptoAttestations ?? []) {
      if (att.derivedFromCapabilityId !== edge.sourceCapabilityId) continue
      if (edge.derivedCapabilityId && att.derivedCapabilityId !== edge.derivedCapabilityId) continue
      if (edge.alg && att.alg.toLowerCase() !== edge.alg.toLowerCase()) continue
      if (!SHA256_RE.test(att.artifactDigest.toLowerCase()) || !isFiniteTs(att.timestampMs))
        continue
      const src = sources.find(
        o => o.timestampMs <= att.timestampMs && att.timestampMs <= entry.timestampMs!,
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
  const body = entry.step.requestJson
  return (
    includeBody &&
    Boolean(
      body &&
      typeof body === 'object' &&
      !Array.isArray(body) &&
      Object.keys(body).some(isSignatureCarrierKey),
    )
  )
}
const SIG_DENIED_STATUSES: ReadonlySet<number> = new Set([401, 403, 404]),
  SIG_CLASS_RE = /^(?:webhook_forgery|webhook|forged_signature.*)$/i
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
  // Fail closed on a missing/non-finite attestation or terminal timestamp: derivation-before-request ordering must be provable.
  const termTs = term.timestampMs
  const hasInDagAttestation =
    atts.length > 0 &&
    Boolean(p.dagMintedCaps?.size) &&
    isFiniteTs(termTs) &&
    atts.every(a => {
      const ts = (a as { timestampMs?: unknown }).timestampMs
      return p.dagMintedCaps!.has(a.derivedFromCapabilityId) && isFiniteTs(ts) && ts <= termTs
    })
  if ((isRead && p.hostVerifiedCryptoOracle) || p.hasTermDerivedCrypto || hasInDagAttestation)
    return null
  const hasSigCarrier = hasSignatureCarrier(term, !isRead)
  if (!hasSigCarrier && !(!isRead && SIG_CLASS_RE.test(p.normCls))) return null
  const termFam = routeFamily(term.step.route ?? term.step.pathAndQuery)
  const hasDeniedCtrl =
    SIG_DENIED_STATUSES.has(p.terminalCtrl?.step.status ?? 0) ||
    p.preChainControlIds.some(cid => {
      const c = p.entriesById.get(cid)
      return Boolean(
        c &&
        c.step.arm === 'control' &&
        SIG_DENIED_STATUSES.has(c.step.status ?? 0) &&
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
const guardActorOf = (e: HydratableEntry): string | null =>
  e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null)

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
/** Same concrete `:id` slot value (raw or percent-decoded); an undecodable mismatch is a conflict (fail closed). */
const sameIdSlot = (a: string, b: string): boolean => {
  if (a === b) return true
  try {
    return decodeURIComponent(a) === decodeURIComponent(b)
  } catch {
    return false
  }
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

const decodeReq = (e: HydratableEntry): DecodedRequest =>
  decodeProtocolRequest({
    origin: e.origin,
    method: e.step.method,
    path: e.step.pathAndQuery ?? e.step.route ?? '/',
    headers: e.step.requestHeaders ?? undefined,
    body: e.step.requestJson,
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
  const aReq = decodeReq(a),
    bReq = decodeReq(b)
  return (
    protocolOperationsAgree(aReq, bReq) &&
    aReq.opId === bReq.opId &&
    canonJson(a.step.requestJson) === canonJson(b.step.requestJson)
  )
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
  const [path = '', q = ''] = raw.split('?', 2)
  const cleanP = normalizeGuardPath(path),
    qs = q.split('#', 1)[0] ?? ''
  const pairs = [...new URLSearchParams(qs).entries()]
    .map(([k, v]) => [k.trim().toLowerCase(), v.trim().toLowerCase()] as const)
    .sort((a, b) => codepointCmp(a[0], b[0]) || codepointCmp(a[1], b[1]))
  return pairs.length > 0 ? `${cleanP}?${pairs.map(([k, v]) => `${k}=${v}`).join('&')}` : cleanP
}

/** State-slice fingerprint for baseline bracketing (default: whole readback body). */
type ReadbackStateFp = (e: HydratableEntry) => string | null
const wholeStateFp: ReadbackStateFp = e => readbackStateFingerprint(e.step.json, e.step.body)
const idOf = (x: unknown): string | null =>
  typeof x === 'string' || typeof x === 'number' ? String(x).trim().toLowerCase() : null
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
const parseBody = (b: string | undefined): unknown => {
  try {
    return b === undefined ? undefined : JSON.parse(b)
  } catch {
    return undefined
  }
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
    stack: unknown[] = [batch?.step.requestJson],
    seen = new Set<object>(),
    q = new Map<string, string[]>()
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
    stack: unknown[] = [batch?.step.requestJson],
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
    const root = e.step.json !== undefined ? e.step.json : parseBody(e.step.body),
      r = ids && findNonErrorBatchRecord(root, undefined, fid),
      top = Object.values(rec(root))
    return r &&
      (r === root || (top.length === 1 && top[0] === r)) &&
      addressesBatchRecord(e, batch, f) &&
      !idHits(r, ids) &&
      idHits(root, one) === 1
      ? readbackStateFingerprint(
          Object.fromEntries(
            Object.entries(r).filter(
              ([k, v]) => idOf(v) !== null && written.has(`${k}\0${idOf(v)}`),
            ),
          ),
        )
      : null
  }
}
/**
 * R3-05 N1 / C1 (sole implementation, re-exported by state-witness): `rb`'s state fingerprint plus those of every
 * earlier (pre-`target`, else pre-`rb`) same-origin/route/method/actor 2xx baseline of the same decoded read (BH50);
 * null when `rb` has no fingerprintable state or route. `routeBaselines` keeps every same-origin/route/method/actor
 * baseline (body-blind, the pre-BH50 set): only the zero-delta VETO reads it, so narrowing a delta never weakens it.
 * BH107: `targetBaselines` narrows `baselines` to the same object (`sameReadTarget`); only it credits a delta and
 * opens the sole-writer window, while every veto keeps reading the wider sets.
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
  lastTs: number
} | null {
  const rbFp = fp(rb)
  const rbRoute = canonicalReadbackRouteKey(rb)
  if (!rbFp || !rbRoute) return null
  const rbMeth = rb.step.method.toUpperCase(),
    rbActor = normKey(guardActorOf(rb))
  const targetTs = target?.timestampMs
  const cutoff = isFiniteTs(targetTs)
    ? targetTs
    : isFiniteTs(rb.timestampMs)
      ? rb.timestampMs
      : null
  const baselines: Array<string | null> = [],
    targetBaselines: Array<string | null> = [],
    routeBaselines: Array<string | null> = []
  let lastTs = -Infinity
  for (const pre of entriesById.values()) {
    if (pre.exchangeId === rb.exchangeId || pre.exchangeId === target?.exchangeId) continue
    if (
      !isOk(pre.step.status) ||
      !stepReadsState(pre.step) ||
      pre.step.method.toUpperCase() !== rbMeth
    )
      continue
    if (cutoff !== null && (!isFiniteTs(pre.timestampMs) || pre.timestampMs >= cutoff)) continue
    if (
      originsAgree(pre, rb) &&
      canonicalReadbackRouteKey(pre) === rbRoute &&
      normKey(guardActorOf(pre)) === rbActor
    ) {
      const preFp = fp(pre)
      routeBaselines.push(preFp)
      if (!sameReadRequest(pre, rb)) continue
      baselines.push(preFp)
      if (!sameReadTarget(pre, rb)) continue
      targetBaselines.push(preFp)
      // Only a fingerprinted same-object baseline witnesses state: a null one must not narrow the sole-writer window.
      if (preFp !== null)
        lastTs = Math.max(lastTs, isFiniteTs(pre.timestampMs) ? pre.timestampMs : Infinity)
    }
  }
  return { rbFp, baselines, targetBaselines, routeBaselines, lastTs }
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
  return Boolean(b && b.targetBaselines.some(fp => fp !== null) && !b.baselines.includes(b.rbFp))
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
  const rTs = rb.timestampMs,
    tTs = target.timestampMs
  if (
    !isFiniteTs(rTs) ||
    !isFiniteTs(tTs) ||
    !(
      rTs > tTs ||
      (rTs === tTs && isFiniteTs(target.seq) && isFiniteTs(rb.seq) && target.seq < rb.seq)
    ) ||
    !isReadbackBoundToTarget(rb, target) ||
    !hasBracketingBaselineDelta(rb, target, entriesById, fp)
  )
    return false
  const from = preProbeBaselineFingerprints(rb, target, entriesById, fp)?.lastTs ?? -Infinity,
    tActor = normKey(guardActorOf(target))
  for (const w of entriesById.values()) {
    if (w.exchangeId === rb.exchangeId || w.exchangeId === target.exchangeId) continue
    if (stepReadsState(w.step)) continue
    if (isFiniteTs(w.timestampMs) && (w.timestampMs < from || w.timestampMs > rTs)) continue
    // BH38-R11: another actor's write owns the delta whatever its status (a 3xx/5xx write may persist).
    if (!tActor || normKey(guardActorOf(w)) !== tActor) return false
    if (isOk(w.step.status) && (routeFamilyBinds(rb, w) || isReadbackBoundToTarget(rb, w)))
      return false
  }
  return true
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
function routeFamilyBinds(rb: HydratableEntry, target: HydratableEntry): boolean {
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
      idConflict = rS.fam[i] !== tS.fam[i] || !sameIdSlot(rS.raw[i]!, tS.raw[i]!)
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
  if (isRestEntry(rb) && isRestEntry(target) && routeFamilyBinds(rb, target)) return true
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
