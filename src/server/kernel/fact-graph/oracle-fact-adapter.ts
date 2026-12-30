/**
 * C60-FINAL pre-seal oracle fact adapter: projects oracle-shaped exchanges (`OracleExchangeLike`) into the raw
 * `RawFactExchangeInput` rows that `buildEvidenceFactGraph` admits. It is one of the three pre-seal producers in
 * `PRE_SEAL_PRODUCER_ALLOWLIST` (scripts/check-kernel-evidence-firewall.ts): it reads raw custody fields because
 * it constructs them, and it decides nothing. Actor semantics arrive through the required `OracleFactAdapterPorts`:
 * anonymous-actor classification is the `support/tenant-identity.ts` `isAnonExchange` reading (C108-W0: no legacy
 * oracle owns it), and header-key folding stays with the calling oracle.
 */
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import type { JarLineage, WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import { boundedCanonicalJson } from '../support/bounded-json-walk.ts'
import type { TenantActor } from '../support/tenant-identity.ts'
import { decodeWireText, wireTextIdentity } from '../support/wire-text-identity.ts'
import { buildEvidenceFactGraph } from './builder.ts'
import {
  sessionEvidenceTagsOf,
  type AbsentAnonRefusalPair,
  type EvidenceFactGraph,
  type MintedCanaryInput,
  type RawFactExchangeInput,
  type SessionEvidenceTags,
} from './types.ts'

/** The host's two absent-object controls of one anonymous exchange, by recorded exchange id. */
export type AbsentAnonControls = Omit<AbsentAnonRefusalPair, 'targetAnonExchangeId'>

export interface OracleExchangeLike extends SessionEvidenceTags {
  readonly exchangeId: string
  readonly seq?: number
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: unknown
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string
  readonly responseJson?: unknown
  /** Host binary custody of the response (canonical base64 of the raw bytes; `truncated` = a prefix only). */
  readonly responseBinary?: { readonly bodyBase64: string; readonly truncated: boolean }
  readonly actorPersona: string | null
  readonly actorTenant: string | null
  readonly actorRole?: string | null
  readonly isShareOrGrantMutation?: boolean
  /** C10: broker credential fingerprint. */
  readonly credentialFingerprint?: string | null
  /** Broker / vault attested custody header names of this hop (the fact builder's credential-plane attestation). */
  readonly attestedAuthHeaders?: readonly string[] | null
  /**
   * The host's broker wire-auth custody plane of this hop, forwarded verbatim to the fact builder (absent or
   * `unprojected` seals unattested, so principal / persona axes fall back to the header plane and never mix with it).
   */
  readonly wireAuthCustody?: WireAuthCustodyPlane | null
  /**
   * pmr-567d6df9229f: the broker's sealed egress arm identity of this hop as the live view projected it (RBAC
   * `toKernel`, tenancy `roundKernelView`), forwarded verbatim to the fact builder so the kernel's arm relations read
   * the live arm as its replay does. Absent = an identity-less record format (`armIdentityOfRecord`'s pre-W1 record).
   */
  readonly armIdentity?: Readonly<HostArmIdentity> | null
  /**
   * DJ-RCP S1: the broker's session-jar lineage of this hop as recorded (sealed by `freezeJarLineage` where a k2 ledger
   * reads it); a repeat that disagrees on it is a conflicting repeat, never deduplicated.
   */
  readonly jarLineage?: JarLineage
  /** BH83: prove-host event-order stamps; windows compare them (`seq` is completion-ordered). */
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
  /** The absent-object controls the host sent for this anonymous exchange (absent: none sent). */
  readonly absentAnonControls?: AbsentAnonControls
}

/** Oracle-owned semantics the adapter applies (required: the adapter has no fallback reading). */
export interface OracleFactAdapterPorts {
  /** Anonymous / public actor: the fact drops its persona and tenant. */
  readonly isAnon: (ex: TenantActor) => boolean
  /** Header map as the repeat fingerprint compares it (`null` = no headers). */
  readonly headerKey: (
    h: Readonly<Record<string, string>> | undefined,
  ) => Readonly<Record<string, string>> | null
}

export const safeSerialize = (val: unknown): string => {
  if (typeof val === 'string') return val
  if (val === null || val === undefined) return ''
  try {
    return JSON.stringify(val)
  } catch {
    return ''
  }
}
/** Tag no canonical JSON form and no verbatim non-JSON key can start with (see {@link canonicalBodyText}). */
const UNBOUND_BODY_TAG = '\u0000'
const taggedBodyKey = (tag: string, raw: string): string =>
  `${UNBOUND_BODY_TAG}${tag}:${JSON.stringify(raw)}`
/**
 * Lossless request body identity text (QA d0fc1d6d8): two texts are equal only when they name one wire value.
 *   - wire text the codec decodes losslessly: the `wireBodyIdentity` key-sorted canonical JSON (`wire-text-identity.ts`);
 *   - wire text that does not bind one value (a repeated key, a number lexeme the decode folds such as `1.0` or an
 *     integer past 2^53, a walk past the ceiling): its exact wire text under an `unbound` tag, so it never equals the
 *     canonical form of the fold nor any other wire text;
 *   - wire text that is not JSON: verbatim (no canonical JSON form equals a non-JSON text); `''` = no body;
 *   - a pre-parsed value (no wire text): the same key-sorted canonical form, so it equals a lossless wire twin.
 * Never `JSON.parse` -> serialize: that folds `{"id":9007199254740993}` into `{"id":9007199254740992}`.
 */
export const canonicalBodyText = (val: unknown): string => {
  if (val === null || val === undefined) return ''
  if (typeof val !== 'string') {
    const canonical = boundedCanonicalJson(val)
    return canonical.kind === 'ok'
      ? canonical.value
      : taggedBodyKey('walk_exhausted', safeSerialize(val))
  }
  const json = decodeWireText(val)
  if (json === undefined) return val.startsWith(UNBOUND_BODY_TAG) ? taggedBodyKey('text', val) : val
  const identity = wireTextIdentity(val, json)
  return identity.kind === 'bound' ? identity.key : taggedBodyKey(identity.reason, val)
}
export function stableJson(val: unknown, depth = 0): string {
  if (depth > 8 || val === null || val === undefined || typeof val !== 'object')
    return JSON.stringify(val) ?? 'undefined'
  if (Array.isArray(val)) return `[${val.map(v => stableJson(v, depth + 1)).join(',')}]`
  const rec = val as Record<string, unknown>
  return `{${Object.keys(rec)
    .sort()
    .map(k => `${JSON.stringify(k)}:${stableJson(rec[k], depth + 1)}`)
    .join(',')}}`
}

/**
 * The fact target: `path` kept byte-for-byte (raw query with every repeated key in wire order, encoding, bare `?k`
 * flags and any `#fragment` untouched — the host's H0b `kernelPathOf` puts the ordered wire query there exactly when
 * a key repeats) plus, spliced before the fragment, each decoded `query` pair the path does not already carry.
 * `query` is a single-value projection, so a pair it shares with the path adds nothing, and a value the path
 * disagrees with is appended beside it (never over it): no byte or value of either source is dropped or reordered, so
 * the kernel's repeated-key and request-reflection readers see every one (QA d4b5d17c7).
 */
function mergePathAndQuery(path: string, query?: Readonly<Record<string, string>>): string {
  const hashIdx = path.indexOf('#')
  const beforeHash = hashIdx >= 0 ? path.slice(0, hashIdx) : path
  const qIdx = beforeHash.indexOf('?')
  const carried = new URLSearchParams(qIdx >= 0 ? beforeHash.slice(qIdx + 1) : '')
  const missing = new URLSearchParams()
  for (const [k, v] of Object.entries(query ?? {}))
    if (!carried.getAll(k).includes(v)) missing.append(k, v)
  const tail = missing.toString()
  if (!tail) return path
  const last = beforeHash.slice(-1)
  const sep = qIdx < 0 ? '?' : last === '?' || last === '&' ? '' : '&'
  return `${beforeHash}${sep}${tail}${hashIdx >= 0 ? path.slice(hashIdx) : ''}`
}

/** FactGraph key (`exchangeId#seq`). */
export const oracleFactId = (ex: Pick<OracleExchangeLike, 'exchangeId' | 'seq'>): string =>
  typeof ex.seq === 'number' && Number.isFinite(ex.seq)
    ? `${ex.exchangeId}#${ex.seq}`
    : ex.exchangeId

const optMark = (v: unknown): unknown => (v === undefined ? '__undef__' : v)

/**
 * R3-05 review: forward only attested custody header names carrying a non-empty wire value on `headers` (matching
 * `credentialHeaderEntries`'s `v.trim()` bar). The builder's `hasAuthHeaders` checks key presence only, so forwarding
 * an attested name whose wire value is absent or whitespace-only would mark a credential-free hop `hasAuthHeaders = true`
 * and suppress `isAnonymous` / `publicVetoes`.
 */
function carriedAttestedAuthHeaders(
  attested: readonly string[] | null | undefined,
  headers: Readonly<Record<string, string>> | undefined,
): readonly string[] | null {
  if (!attested || !headers) return null
  const nonEmpty = new Set<string>()
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v === 'string' && v.trim().length > 0) nonEmpty.add(k.trim().toLowerCase())
  }
  return attested.filter(n => typeof n === 'string' && nonEmpty.has(n.trim().toLowerCase()))
}

/** Each exchange's absent-object controls by fact id; a control id recorded never or twice names no fact (fail closed). */
function absentPairsOf(kept: readonly OracleExchangeLike[]): readonly AbsentAnonRefusalPair[] {
  const factId = (id: string): string => {
    const hits = kept.filter(x => x.exchangeId === id)
    return hits.length === 1 ? oracleFactId(hits[0]!) : ''
  }
  return kept.flatMap(ex => {
    const c = ex.absentAnonControls
    if (c === undefined) return []
    return {
      ...c,
      targetAnonExchangeId: oracleFactId(ex),
      control1ExchangeId: factId(c.control1ExchangeId),
      control2ExchangeId: factId(c.control2ExchangeId),
    }
  })
}

/** Seq-sorted graph; repeats dedup; conflicts fail closed. */
export function buildOracleFactGraphWith(
  exchanges: readonly OracleExchangeLike[],
  ports: OracleFactAdapterPorts,
  mintedCanaries?: readonly MintedCanaryInput[],
): EvidenceFactGraph {
  const seen = new Map<string, string>()
  const kept: OracleExchangeLike[] = []
  for (const ex of exchanges) {
    const id = oracleFactId(ex)
    const fp = stableJson([
      ex.origin,
      ex.method,
      ex.path,
      ex.query ?? null,
      // L9-01: an oracle's `headerKey` may fold both to `null`; an unrecorded plane never dedups into an observed one.
      ex.requestHeaders !== undefined && ex.requestHeaders !== null,
      ports.headerKey(ex.requestHeaders),
      ex.status,
      ports.headerKey(ex.responseHeaders),
      ex.actorPersona,
      ex.actorTenant,
      ex.actorRole ?? null,
      ex.isShareOrGrantMutation === true,
      optMark(ex.requestBody),
      optMark(ex.responseBody),
      optMark(ex.responseJson),
      ex.responseBinary ?? null,
      ex.credentialFingerprint ?? null,
      ex.attestedAuthHeaders ?? null,
      ex.wireAuthCustody ?? null,
      optMark(ex.armIdentity),
      ex.jarLineage ?? null,
      ex.sentOrder ?? null,
      ex.doneOrder ?? null,
      ex.absentAnonControls ?? null,
      sessionEvidenceTagsOf(ex),
    ])
    const prev = seen.get(id)
    if (prev !== undefined && prev === fp) continue
    if (prev === undefined) seen.set(id, fp)
    kept.push(ex)
  }
  const sorted = kept.sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
  const raw: RawFactExchangeInput[] = sorted.map((ex, idx) => {
    const anon = ports.isAnon(ex)
    const reqIsObj =
      ex.requestBody !== undefined && ex.requestBody !== null && typeof ex.requestBody !== 'string'
    const reqBodyStr =
      typeof ex.requestBody === 'string'
        ? ex.requestBody
        : reqIsObj
          ? safeSerialize(ex.requestBody)
          : null
    return {
      exchangeId: oracleFactId(ex),
      seq: typeof ex.seq === 'number' && Number.isFinite(ex.seq) ? ex.seq : idx,
      sentOrder: ex.sentOrder ?? null,
      doneOrder: ex.doneOrder ?? null,
      origin: ex.origin,
      method: ex.method,
      pathAndQuery: mergePathAndQuery(ex.path, ex.query),
      actorPersona: anon ? null : ex.actorPersona,
      tenant: anon ? null : ex.actorTenant,
      role: ex.actorRole ?? null,
      cleanSession: true,
      status: ex.status,
      requestHeaders: ex.requestHeaders ?? null,
      attestedAuthHeaders: carriedAttestedAuthHeaders(ex.attestedAuthHeaders, ex.requestHeaders),
      wireAuthCustody: ex.wireAuthCustody ?? null,
      // An absent identity stays absent (the pre-W1 record reading); a recorded one, `null` included, passes verbatim.
      ...(ex.armIdentity !== undefined ? { armIdentity: ex.armIdentity } : {}),
      requestBody: reqBodyStr,
      ...(reqIsObj ? { requestJson: ex.requestBody } : {}),
      responseHeaders: ex.responseHeaders ?? null,
      responseBody: typeof ex.responseBody === 'string' ? ex.responseBody : null,
      ...(ex.responseJson !== undefined ? { responseJson: ex.responseJson } : {}),
      // R3-05 (W0-A): binary custody reaches the seal, which frames a lossy decode of non-UTF-8 bytes as lossy.
      ...(ex.responseBinary !== undefined ? { responseBinary: ex.responseBinary } : {}),
      ...sessionEvidenceTagsOf(ex),
    }
  })
  return buildEvidenceFactGraph({
    exchanges: raw,
    ...(mintedCanaries?.length ? { mintedCanaries } : {}),
    absentAnonRefusalPairs: absentPairsOf(kept),
  })
}
