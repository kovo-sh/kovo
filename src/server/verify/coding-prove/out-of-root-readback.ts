/**
 * Where a confirmed `file_boundary` `out_of_root_read` served the file the host planted (`layer: verify`, pure): the one
 * fact a later round may take a signing key's origin from (`kovo.forgeSession`). Only the host's own settlement writes
 * it, off the exchange whose answer held the planted secret: never a baseline, a control, a write that triggered the read,
 * or any other exchange the receipt cites.
 */
import { posix } from 'node:path'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import type { FsSentinelRecord } from './prove-host-mints-nonauthz.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** The place of a path's last segment that carried the planted file's own path. No sent path holds a raw brace. */
const FILE_LEAF = '{file}'
// @syntactic-regex: rfc RFC 3986 §2.1 — a percent-encoded path separator, encoded once or more, or a raw backslash
const ENCODED_SEPARATOR = /%(?:25)*(?:2f|5c)|\\/i
// @syntactic-regex: rfc RFC 3986 §2.1 — a percent-encoded dot, encoded once or more
const ENCODED_DOT = /%(?:25)*2e/gi

/** The query parameter whose value named the planted file. */
export interface ReadbackPathParam {
  readonly name: string
  /** What its value held before the planted file's absolute path (`''`: nothing); `null`: it spelled that path otherwise. */
  readonly before: string | null
  /** The served root the file lies outside of. */
  readonly webRoot: string
}

/** One route the host saw serve a file outside the web root. */
export interface AttestedOutOfRootReadback {
  readonly mode: 'out_of_root_read'
  readonly origin: string
  readonly method: string
  /** Its path template; the last segment is `{file}` where the request named the file in its path. */
  readonly path: string
  /** Every other query parameter it was asked with, sorted by name: on a dispatcher these pick the page. */
  readonly query: string
  /** `null`: no single query parameter named the file. */
  readonly pathParam: ReadbackPathParam | null
}

type ReadRequest = Readonly<
  Pick<RecordedProveExchange, 'origin' | 'method'> & { readonly pathAndQuery: string }
>

const rawPathOf = (pathAndQuery: string): string => pathAndQuery.split('?')[0]!.split('#')[0]!
const segmentsOf = (path: string): readonly string[] =>
  normalizePathTemplate(path).split('/').filter(Boolean)
const queryOf = (pathAndQuery: string): URLSearchParams =>
  new URLSearchParams(pathAndQuery.split('#')[0]!.split('?').slice(1).join('?'))

/** `query` without `name`, sorted by name: a parameter sent twice keeps its order. */
function otherParamsOf(query: URLSearchParams, name: string | null): string {
  const rest = new URLSearchParams(query)
  if (name !== null) rest.delete(name)
  rest.sort()
  return rest.toString()
}

const plainPathOf = (value: string): string =>
  value.replace(ENCODED_DOT, '.').split(ENCODED_SEPARATOR).join('/')

function isWithin(root: string, path: string): boolean {
  const [first] = posix.relative(root, path).split('/')
  return first !== '..'
}

/** Whether `value` names a file outside the served root: an absolute path where the planted one stood, or a climb out. */
function namesPathOutOfRoot({ before, webRoot }: ReadbackPathParam, value: string): boolean {
  const path = plainPathOf(value)
  const absolute = before !== null && path.startsWith(`${before}/`) && path.slice(before.length)
  if (absolute && !isWithin(webRoot, absolute)) return true
  return !isWithin(webRoot, posix.join(webRoot, path))
}

/** The readback `x` is for the planted `sentinel`; `null`: its answer does not hold the planted secret. */
export function outOfRootReadbackOf(
  sentinel: Pick<FsSentinelRecord, 'path' | 'secret' | 'webRoot'>,
  x: ReadRequest & Pick<RecordedProveExchange, 'responseBody'>,
): AttestedOutOfRootReadback | null {
  if (!x.responseBody.includes(sentinel.secret)) return null
  const { origin, method, pathAndQuery } = x
  const rawLeaf = rawPathOf(pathAndQuery).split('/').filter(Boolean).at(-1) ?? ''
  // The planted tree's random names survive percent encoding.
  const names = sentinel.path.split('/').slice(-2)
  const segments = segmentsOf(pathAndQuery)
  const isNamedInLeaf = names.every(name => rawLeaf.includes(name))
  const path = isNamedInLeaf ? [...segments.slice(0, -1), FILE_LEAF] : segments
  const query = queryOf(pathAndQuery)
  const pathParam = isNamedInLeaf ? null : pathParamOf(sentinel, names, query)
  return {
    ...{ mode: 'out_of_root_read', origin, method, path: `/${path.join('/')}` },
    ...{ query: otherParamsOf(query, pathParam?.name ?? null), pathParam },
  }
}

/** The one parameter of `query` that named the planted file (`null`: none, several, or one sent twice). */
function pathParamOf(
  { path, webRoot }: Pick<FsSentinelRecord, 'path' | 'webRoot'>,
  names: readonly string[],
  query: URLSearchParams,
): ReadbackPathParam | null {
  const [carrier, ...more] = [...query].filter(([, value]) => names.every(n => value.includes(n)))
  if (carrier === undefined || more.length > 0) return null
  const [name, value] = carrier
  if (query.getAll(name).length !== 1) return null
  const plain = plainPathOf(value)
  const at = plain.indexOf(path)
  return { name, before: at < 0 ? null : plain.slice(0, at), webRoot }
}

/**
 * The parameters that pick the page are the readback's: all but the one that names the file, which is sent once. A
 * download whose path holds its id, asked with no query, takes any.
 */
function asksSameQuery({ path, query, pathParam }: AttestedOutOfRootReadback, asked: string) {
  const sent = queryOf(asked)
  if (pathParam !== null)
    return (
      sent.getAll(pathParam.name).length === 1 && otherParamsOf(sent, pathParam.name) === query
    )
  return otherParamsOf(sent, null) === query || (query === '' && segmentsOf(path).includes(':id'))
}

/**
 * Same origin, method and number of segments, the same segment at each place, a `{file}` leaf aside, and the same query
 * ({@link asksSameQuery}).
 */
export function isOnReadbackPath(readback: AttestedOutOfRootReadback, x: ReadRequest): boolean {
  const served = segmentsOf(readback.path)
  const asked = segmentsOf(x.pathAndQuery)
  return (
    x.origin === readback.origin &&
    x.method === readback.method &&
    asked.length === served.length &&
    served.every(
      (segment, i) => segment === asked[i] || (i === served.length - 1 && segment === FILE_LEAF),
    ) &&
    asksSameQuery(readback, x.pathAndQuery)
  )
}

/**
 * Whether `x` asked the route that served `readback` ({@link isOnReadbackPath}) for a file outside the served root. Where
 * a query parameter names the file, its value must lead out of that root. Where the route names it in its leaf, `x` must
 * name a path there too, under a static prefix: `/api/settings` is another route than `/api/{file}`, and a route at the
 * root has no prefix to tell its siblings by.
 */
export function asksReadbackRoute(readback: AttestedOutOfRootReadback, x: ReadRequest): boolean {
  if (!isOnReadbackPath(readback, x)) return false
  const { pathParam } = readback
  if (pathParam !== null)
    return namesPathOutOfRoot(pathParam, queryOf(x.pathAndQuery).get(pathParam.name) ?? '')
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
