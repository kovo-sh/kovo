/**
 * Where a confirmed `file_boundary` `out_of_root_read` served the file the host planted (`layer: verify`, pure): the one
 * fact a later round may take a signing key's origin from (`kovo.forgeSession`). Only the host's own settlement writes
 * it, off the exchange whose answer held the planted secret: never a baseline, a control, a write that triggered the read,
 * or any other exchange the receipt cites.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import type { FsSentinelRecord } from './prove-host-mints-nonauthz.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** The place of a path's last segment that carried the planted file's own path. No sent path holds a raw brace. */
const FILE_LEAF = '{file}'
// @syntactic-regex: rfc RFC 3986 §2.1 — a percent-encoded path separator, encoded once or more, or a raw backslash
const ENCODED_SEPARATOR = /%(?:25)*(?:2f|5c)|\\/i

/** One route the host saw serve a file outside the web root. */
export interface AttestedOutOfRootReadback {
  readonly mode: 'out_of_root_read'
  readonly origin: string
  readonly method: string
  /** Its path template; the last segment is `{file}` where the request named the file in its path. */
  readonly path: string
}

type ReadRequest = Readonly<
  Pick<RecordedProveExchange, 'origin' | 'method'> & { readonly pathAndQuery: string }
>

const rawPathOf = (pathAndQuery: string): string => pathAndQuery.split('?')[0]!.split('#')[0]!
const segmentsOf = (path: string): readonly string[] =>
  normalizePathTemplate(path).split('/').filter(Boolean)

/** The readback `x` is for the planted `sentinel`; `null`: its answer does not hold the planted secret. */
export function outOfRootReadbackOf(
  sentinel: Pick<FsSentinelRecord, 'path' | 'secret'>,
  x: ReadRequest & Pick<RecordedProveExchange, 'responseBody'>,
): AttestedOutOfRootReadback | null {
  if (!x.responseBody.includes(sentinel.secret)) return null
  const { origin, method, pathAndQuery } = x
  const rawLeaf = rawPathOf(pathAndQuery).split('/').filter(Boolean).at(-1) ?? ''
  // The planted tree's random names survive percent encoding.
  const names = sentinel.path.split('/').slice(-2)
  const segments = segmentsOf(pathAndQuery)
  const path = names.every(name => rawLeaf.includes(name))
    ? [...segments.slice(0, -1), FILE_LEAF]
    : segments
  return { mode: 'out_of_root_read', origin, method, path: `/${path.join('/')}` }
}

/** Same origin, method and number of segments, and the same segment at each place, a `{file}` leaf aside. */
export function isOnReadbackPath(readback: AttestedOutOfRootReadback, x: ReadRequest): boolean {
  const served = segmentsOf(readback.path)
  const asked = segmentsOf(x.pathAndQuery)
  return (
    x.origin === readback.origin &&
    x.method === readback.method &&
    asked.length === served.length &&
    served.every(
      (segment, i) => segment === asked[i] || (i === served.length - 1 && segment === FILE_LEAF),
    )
  )
}

/**
 * Whether `x` asked the route that served `readback` ({@link isOnReadbackPath}). Where that route names the file in its
 * leaf, `x` must name a path there too, under a static prefix: `/api/settings` is another route than `/api/{file}`, and a
 * route at the root has no prefix to tell its siblings by.
 */
export function asksReadbackRoute(readback: AttestedOutOfRootReadback, x: ReadRequest): boolean {
  if (!isOnReadbackPath(readback, x)) return false
  const served = segmentsOf(readback.path)
  if (served.at(-1) !== FILE_LEAF) return true
  const leaf = rawPathOf(x.pathAndQuery).split('/').filter(Boolean).at(-1) ?? ''
  return served.slice(0, -1).some(segment => segment !== ':id') && ENCODED_SEPARATOR.test(leaf)
}

/** The readbacks of one confirmed `file_boundary` outcome (`[]`: unconfirmed, another oracle, or no such read). */
export function confirmedReadbacksOf(
  outcome: Pick<ProofScriptOutcome, 'confirmed' | 'receipt'>,
): readonly AttestedOutOfRootReadback[] {
  if (!outcome.confirmed) return []
  const round = (outcome.receipt?.['round2'] ?? outcome.receipt?.['round1']) as
    | { readonly outOfRootReadbacks?: readonly AttestedOutOfRootReadback[] }
    | null
    | undefined
  return round?.outOfRootReadbacks ?? []
}
