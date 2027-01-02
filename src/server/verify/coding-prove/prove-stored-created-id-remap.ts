/**
 * Stored `compute_expr` challenge-B replay (`layer: verify`): when the host replays challenge A's store with a fresh
 * challenge B and the target allocates a NEW object, the replayed render must read B's object, not A's. The created
 * object is named structurally — the same-pointer scalar leaves that differ between A's and B's store answers (JSON
 * body, custodied `Location` path / query) — and only exact render-URL path segments / query values equal to A's id
 * are rewritten (never a substring). A pointer that pairs A's value with two different B values is ambiguous and
 * never remaps. The untouched kernel still requires both distinct challenges to evaluate (0 FP).
 */
import { decodeURIComponentSafe } from '../../core/url/decode-uri-component.ts'
import { acceptedLocationOf, createdLocationDocument } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

type IdSwap = readonly [from: string, to: string]

const isScalar = (v: unknown): v is string | number | bigint =>
  typeof v === 'string' || typeof v === 'number' || typeof v === 'bigint'

/** The store answer's created-object document: its custodied `Location` (a create's, or a `202`'s job) and JSON body. */
const createdDocumentOf = (ex: RecordedProveExchange): unknown => ({
  location: createdLocationDocument(ex)?.location ?? acceptedLocationOf(ex),
  body: ex.responseJson ?? null,
})

/** A link leaf (an absolute URL or rooted path, `statusUrl: '/jobs/7'`) as its decoded path segments and query values. */
function linkPartsOf(leaf: string): object | null {
  const url = leaf.startsWith('/') ? URL.parse(leaf, 'http://link.invalid') : URL.parse(leaf)
  if (url === null || (url.protocol !== 'http:' && url.protocol !== 'https:')) return null
  const path = url.pathname.split('/').map(s => decodeURIComponentSafe(s))
  // Every value of a repeated key, in order.
  const query = Object.groupBy([...url.searchParams], ([key]) => key)
  return { depth: { [path.length]: path }, query }
}

/** Same-pointer scalar leaves whose values differ between `a` and `b` (A value -> every B value seen for it). */
function differingLeaves(a: unknown, b: unknown, out: Map<string, Set<string>>): void {
  if (isScalar(a) && isScalar(b)) {
    const [from, to] = [String(a), String(b)]
    if (from === to || from === '' || to === '') return
    out.set(from, (out.get(from) ?? new Set()).add(to))
    const [x, y] = [linkPartsOf(from), linkPartsOf(to)]
    if (x !== null && y !== null) differingLeaves(x, y, out)
    return
  }
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return
  if (Array.isArray(a) !== Array.isArray(b)) return
  const bRec = b as Record<string, unknown>
  for (const [k, v] of Object.entries(a as Record<string, unknown>))
    if (Object.hasOwn(bRec, k)) differingLeaves(v, bRec[k], out)
}

/** The raw token, or its percent-decoded value (any escape spelling, `+` spaces in a query value), equals `id`. */
const matchesId = (token: string, id: string, plusAsSpace: boolean): boolean =>
  token === id || decodeURIComponentSafe(plusAsSpace ? token.replace(/\+/g, ' ') : token) === id

/**
 * Rewrite exact path segments / query values (every value of a repeated key) of `rawUrl` per `swaps`, matched raw or
 * percent-decoded; origin, keys, and fragment stay verbatim.
 */
export function remapCreatedIdUrl(rawUrl: string, swaps: readonly IdSwap[]): string {
  const origin = URL.parse(rawUrl)?.origin
  const lead = origin && origin !== 'null' && rawUrl.startsWith(origin) ? origin : ''
  const rest = rawUrl.slice(lead.length)
  const hashAt = rest.indexOf('#')
  const head = hashAt < 0 ? rest : rest.slice(0, hashAt)
  const hash = hashAt < 0 ? '' : rest.slice(hashAt)
  const queryAt = head.indexOf('?')
  const path = queryAt < 0 ? head : head.slice(0, queryAt)
  const query = queryAt < 0 ? null : head.slice(queryAt + 1)
  const swapToken = (token: string, plusAsSpace: boolean): string | null => {
    const hit = swaps.find(([from]) => matchesId(token, from, plusAsSpace))
    return hit ? encodeURIComponent(hit[1]) : null
  }
  const newPath = path
    .split('/')
    .map(s => swapToken(s, false) ?? s)
    .join('/')
  const newQuery =
    query === null
      ? ''
      : '?' +
        query
          .split('&')
          .map(part => {
            const eq = part.indexOf('=')
            const to = eq < 0 ? null : swapToken(part.slice(eq + 1), true)
            return to === null ? part : `${part.slice(0, eq + 1)}${to}`
          })
          .join('&')
  return `${lead}${newPath}${newQuery}${hash}`
}

/**
 * The `[A id, B id]` swaps that name challenge A's created object on `evalA`'s render URL and challenge B's on the
 * replayed store's answer; `[]` when the stores named no differing id the render URL carries (an overwrite route).
 */
export function createdIdSwapsOf(
  storeA: RecordedProveExchange,
  storeB: RecordedProveExchange,
  evalA: Pick<RecordedProveExchange, 'rawRequestUrl'>,
): readonly IdSwap[] {
  const leaves = new Map<string, Set<string>>()
  differingLeaves(createdDocumentOf(storeA), createdDocumentOf(storeB), leaves)
  return [...leaves]
    .filter(([, tos]) => tos.size === 1)
    .map(([from, tos]): IdSwap => [from, [...tos][0]!])
    .filter(s => remapCreatedIdUrl(evalA.rawRequestUrl, [s]) !== evalA.rawRequestUrl)
}

/**
 * Where the object `storeB` created is served, given the page `pageA` of `storeA`'s: the URL `storeB`'s answer holds at
 * the pointer whose value in `storeA`'s answer is that page, else `pageA` with the created ids swapped (`pageA` itself when
 * the stores named nothing that differs: an overwrite route). `null` = two answers for one pointer value, or a page on
 * another origin.
 */
export function createdPageUrlOf(
  storeA: RecordedProveExchange,
  storeB: RecordedProveExchange,
  pageA: string,
): string | null {
  const leaves = new Map<string, Set<string>>()
  differingLeaves(createdDocumentOf(storeA), createdDocumentOf(storeB), leaves)
  const page = new URL(pageA)
  const urlOf = (leaf: string): string | null => URL.parse(leaf, storeA.origin)?.href ?? null
  const named = new Set(
    [...leaves].flatMap(([from, tos]) => (urlOf(from) === page.href ? [...tos].map(urlOf) : [])),
  )
  if (named.size > 1) return null
  const [direct] = named
  const swaps = createdIdSwapsOf(storeA, storeB, { rawRequestUrl: pageA })
  const url = direct === undefined ? remapCreatedIdUrl(pageA, swaps) : direct
  return url !== null && URL.parse(url)?.origin === page.origin ? url : null
}
