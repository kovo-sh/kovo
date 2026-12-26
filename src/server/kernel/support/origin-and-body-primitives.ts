/**
 * Leaf readers of one recorded exchange: origin parity, JSON body flattening and path shape. They import no kernel module
 * above the bounded JSON walk, so the evidence seal's own import closure can use them.
 */
import { walkJsonLeavesBounded } from './bounded-json-walk.ts'

/**
 * S7-N19: one JSON flatten walk over the registered kernel walk budget (`walkJsonLeavesBounded`: no per-array prefix,
 * no private depth / leaf cage). `exhausted` past a ceiling; `collided` when two leaves flatten to one path (overwrite).
 */
function walkFlatJson(value: unknown): {
  readonly flat: Map<string, string>
  readonly exhausted: boolean
  readonly collided: boolean
} {
  const flat = new Map<string, string>()
  let collided = false
  const walk = walkJsonLeavesBounded(value, leaf => {
    if (flat.has(leaf.path)) collided = true
    flat.set(leaf.path, String(leaf.value))
    return false
  })
  return { flat, exhausted: walk.kind === 'exhausted', collided }
}

/**
 * Shared JSON flattener (a lossy view): every leaf within the registered walk budget. Past a ceiling it holds only the
 * leaves walked so far: a caller that must prove a field absent or unchanged reads {@link flattenJsonPathExact}.
 */
export function flattenJson(value: unknown): Map<string, string> {
  return walkFlatJson(value).flat
}

/**
 * Audit 15 (A1): `flattenJson` as a path-exact reading, or `exhausted`. The registered walk budget drops leaves by
 * traversal order (a benign added field pushes a protected one past it) and a path collision overwrites one leaf with
 * another: a delta over such a map can invent an added / removed field, so either reads `exhausted` (S7-N19).
 */
export type FlatJsonReading =
  | { readonly kind: 'path_exact'; readonly flat: ReadonlyMap<string, string> }
  | { readonly kind: 'exhausted' }

export function flattenJsonPathExact(value: unknown): FlatJsonReading {
  const walk = walkFlatJson(value)
  return walk.exhausted || walk.collided
    ? { kind: 'exhausted' }
    : { kind: 'path_exact', flat: walk.flat }
}

// --- Universal boundary control (default-deny) ---

/** Collapse path identifiers so a negative/foreign-id control matches the real resource route. */
export function routeFamily(pathAndQuery: string | null | undefined): string {
  if (!pathAndQuery) return ''
  const path =
    ((pathAndQuery.split('?')[0] ?? '').split('#')[0] ?? '')
      // @syntactic-regex: rfc RFC 3986 §3.3 empty path segments
      .replace(/\/{2,}/g, '/')
      .replace(/\/+$/, '')
      .toLowerCase() || '/'
  return (
    path
      .split('/')
      .map(segment => {
        // A version segment (`v1`) is id-shaped below yet names the API version, never a resource.
        if (/^v\d+$/.test(segment)) return segment
        const idShaped =
          /(?:^|[-_.])\d|^[0-9a-f]{8,}$|^[a-z]{2,10}_[A-Za-z0-9_-]{4,}$|^[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*$/.test(
            segment,
          )
        if (idShaped && (segment.length >= 4 || /^[a-z]\d{1,3}$/i.test(segment))) return ':id'
        return segment
      })
      .join('/') || '/'
  )
}

export function exactPathnameOf(pathAndQuery: string | undefined): string {
  const raw = (pathAndQuery ?? '/').split('?')[0]!.split('#')[0]!
  // @syntactic-regex: rfc RFC 3986 §3.3 trailing slash
  return raw.length > 1 ? raw.replace(/\/+$/, '') : raw || '/'
}

// @syntactic-regex: rfc RFC 3986 §3.1 scheme
const ABSOLUTE_URL_RE = /^[a-z][a-z0-9+.-]*:\/\//i,
  // @syntactic-regex: wire-grammar WHATWG URL §4.4 forbidden control and space
  ORIGIN_CONTROL_WS_RE = /[\s\x00-\x1f]/,
  // @syntactic-regex: wire-grammar WHATWG URL §4.1 special schemes with a tuple origin (minus `ftp:`)
  ORIGIN_SCHEMES: ReadonlySet<string> = new Set(['http:', 'https:', 'ws:', 'wss:'])
/** Exchange origin of a host record: its `origin`, else an absolute URL target; `''` when unparseable. */
export interface OriginBearing {
  readonly origin?: string | null | undefined
  readonly pathAndQuery?: string | null
  readonly route?: string | null
  readonly step?: { readonly pathAndQuery?: string | null; readonly route?: string | null } | null
}
export type OriginParityRejection =
  | 'control_origin_mismatch'
  | 'control_origin_asymmetric'
  | 'control_origin_unparseable'
  | 'control_origin_missing'
export type OriginParityResult =
  | { readonly ok: true; readonly origin: string | null }
  | { readonly ok: false; readonly rejectedBy: OriginParityRejection; readonly reason: string }

export function normalizeExchangeOrigin(x: OriginBearing | null | undefined): string | null {
  const cands = [x?.pathAndQuery, x?.route, x?.step?.pathAndQuery, x?.step?.route]
  const raw =
    (typeof x?.origin === 'string' ? x.origin.trim() : '') ||
    (cands
      .find((u): u is string => typeof u === 'string' && ABSOLUTE_URL_RE.test(u.trim()))
      ?.trim() ??
      '')
  if (!raw) return null
  if (ORIGIN_CONTROL_WS_RE.test(raw)) return ''
  try {
    const p = new URL(raw),
      o = p.origin
    return !ORIGIN_SCHEMES.has(p.protocol) || p.username || p.password || !o || o === 'null'
      ? ''
      : o.toLowerCase()
  } catch {
    return ''
  }
}

/** Control vs. variant origin parity: both arms on one origin (fail closed on asymmetric or unparseable). */
export function evaluateOriginParity(
  control: OriginBearing | null | undefined,
  variant: OriginBearing | null | undefined,
  opts: { readonly requireOrigin?: boolean } = {},
): OriginParityResult {
  const a = normalizeExchangeOrigin(control),
    b = normalizeExchangeOrigin(variant)
  const fail = (rejectedBy: OriginParityRejection, why: string): OriginParityResult => ({
    ok: false,
    rejectedBy,
    reason: `Control vs. variant origin parity failed closed: ${why}.`,
  })
  if (a === '' || b === '')
    return fail('control_origin_unparseable', 'an exchange origin is unparseable')
  if (a === null && b === null)
    return opts.requireOrigin
      ? fail('control_origin_missing', 'host-signed exchanges carry no origin')
      : { ok: true, origin: null }
  if (a === null || b === null)
    return fail(
      'control_origin_asymmetric',
      `only one arm carries an origin (${a ?? '(missing)'} vs ${b ?? '(missing)'})`,
    )
  return a === b
    ? { ok: true, origin: a }
    : fail('control_origin_mismatch', `control origin ${a} differs from variant origin ${b}`)
}

export const originsAgree = (
  a: OriginBearing | null | undefined,
  b: OriginBearing | null | undefined,
  requireOrigin = false,
): boolean => evaluateOriginParity(a, b, { requireOrigin }).ok
