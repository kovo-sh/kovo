/**
 * Pure witnessed-exchange wire primitives shared by the EvidenceView seal (`seal.ts`) and the wire-leaf codec
 * (`../wire-leaves.ts`); C60-FINAL-WIRE-LEAVES, R3-05 confirmation kernel.
 *
 * Leaf module: it imports neither `seal.ts` nor `wire-leaves.ts`, so `seal.ts -> wire-leaf-primitives.ts` and
 * `wire-leaves.ts -> seal.ts` stay acyclic. It never reads a raw custody field (`seq` / bodies): the host seal digest and
 * the sequence check of a witnessed exchange live in the seal, the one raw-custody reader.
 */
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import type { HostVerifiedExchangeWitness } from '../support/host-exchange-witness.ts'

export type WireHeaderValue = string | readonly string[] | null | undefined
export type WireHeadersLike = Readonly<Record<string, WireHeaderValue>>

/** One host-recorded HTTP exchange (symbol-branded `hostWitness` + seal: deserialized JSON never validates). */
export interface WitnessedWireExchange {
  readonly hostWitness: HostVerifiedExchangeWitness
  /** Plane-1 host sequence number. */
  readonly seq: number
  readonly origin: string
  readonly method: string
  /** Path + query (no origin). */
  readonly path: string
  readonly status: number | null
  /** Host persona handle; empty / `anonymous` for the anonymous control. */
  readonly principal: string
  /** Host fingerprint of the credential binding (empty for anonymous). */
  readonly credentialFingerprint?: string | null
  /**
   * Broker wire-auth custody of this hop, covered by the host seal: run-scoped HMAC credential atoms (every carrier) and
   * `Set-Cookie` transitions, never a value. Absent = unprojected. Read only through `sealWireAuthCustody`.
   */
  readonly wireAuthCustody?: WireAuthCustodyPlane
  readonly requestHeaders?: WireHeadersLike | null | undefined
  readonly requestBody?: string | null
  /**
   * Host binary custody of a `user.fetch` multipart upload: canonical base64 of the exact bytes the broker sent (the
   * recorded `requestBody` holds only content digests of its binary parts). Read only through `binaryUploadOf`.
   */
  readonly requestBodyBase64?: string
  /** Required with `requestBodyBase64` (absent flag fails closed): `true` when the bytes were cut or withheld. */
  readonly requestBodyTruncated?: boolean
  readonly responseHeaders?: WireHeadersLike | null | undefined
  readonly responseBody?: string | null
  /** Host binary custody: canonical base64 of the raw response bytes (primitive; never a `Uint8Array`). */
  readonly responseBodyBase64?: string
  /** Required with `responseBodyBase64` (absent flag fails closed): `true` when the bytes are only a prefix. */
  readonly responseBodyTruncated?: boolean
  /** BH94 prove-host event-order stamps (`kernel/support/host-window.ts`; absent / malformed = unstamped). */
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
}

const CTL_OR_SPACE_RE = /[\s\u0000-\u001f\u007f]/
const METHOD_TOKEN_RE = /^[A-Z]{3,10}$/

/** `scheme://host[:port]` (lower-cased) for an http(s) origin without userinfo / path / query; `null` otherwise. */
export function normalizeWireOrigin(raw: unknown): string | null {
  if (typeof raw !== 'string' || !raw || CTL_OR_SPACE_RE.test(raw)) return null
  let u: URL
  try {
    u = new URL(raw)
  } catch {
    return null
  }
  if (
    (u.protocol !== 'http:' && u.protocol !== 'https:') ||
    u.username ||
    u.password ||
    !u.hostname
  )
    return null
  if (
    (u.pathname !== '/' && u.pathname !== '') ||
    u.search ||
    u.hash ||
    raw.replace(/\/$/, '').length !== u.origin.length
  )
    return null
  return u.origin.toLowerCase()
}

/** Frozen copy of a header record (multi-value arrays frozen too); non-objects pass through unchanged. */
export const frozenHeaders = (
  h: WireHeadersLike | null | undefined,
): WireHeadersLike | null | undefined =>
  h === null || typeof h !== 'object'
    ? h
    : Object.freeze(
        Object.fromEntries(
          Object.keys(h).map(k => [k, Array.isArray(h[k]) ? Object.freeze([...h[k]]) : h[k]]),
        ),
      )

/** Deep-frozen plain-data copy of a custody plane (the seal digests it; JSON-shaped, so the copy is lossless). */
export const frozenWireAuthCustody = <P extends WireAuthCustodyPlane | undefined>(plane: P): P =>
  (plane === undefined ? undefined : deepFrozen(plane)) as P
const deepFrozen = <T>(v: T): T =>
  v === null || typeof v !== 'object'
    ? v
    : (Object.freeze(
        Array.isArray(v)
          ? v.map(deepFrozen)
          : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, deepFrozen(x)])),
      ) as T)

/** Frozen plain data (no accessors / functions / exotic prototypes) down to `depth`: every later read is stable. */
export const frozenData = (v: unknown, depth: number): boolean =>
  v === null || typeof v !== 'object'
    ? typeof v !== 'function'
    : depth > 0 &&
      Object.isFrozen(v) &&
      Object.getPrototypeOf(v) === (Array.isArray(v) ? Array.prototype : Object.prototype) &&
      Object.values(Object.getOwnPropertyDescriptors(v)).every(
        d => !d.get && !d.set && frozenData(d.value, depth - 1),
      )

/**
 * Envelope-shape checks of a witnessed exchange after its custody checks (witness, seal, sequence) passed in the seal:
 * origin, method token, path, status range and principal, in that order; a reason code or `null`. Body custody
 * (`*_invalid_binary_custody`) is checked next by the seal, the one reader of the raw body fields.
 */
export function witnessedEnvelopeError(e: WitnessedWireExchange, label: string): string | null {
  if (normalizeWireOrigin(e.origin) === null) return `${label}_invalid_origin`
  if (typeof e.method !== 'string' || !METHOD_TOKEN_RE.test(e.method))
    return `${label}_invalid_method`
  if (typeof e.path !== 'string' || !e.path.startsWith('/') || CTL_OR_SPACE_RE.test(e.path))
    return `${label}_invalid_path`
  if (e.status !== null && (!Number.isInteger(e.status) || e.status < 100 || e.status > 599))
    return `${label}_invalid_status`
  if (typeof e.principal !== 'string') return `${label}_invalid_principal`
  return null
}
