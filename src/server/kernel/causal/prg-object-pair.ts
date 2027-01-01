/**
 * CL-16k: which objects two Post-Redirect-Get answers of one create name (`layer: kernel` k2; pure, sync, zero-I/O,
 * zero-LLM). A create that redirects to the object it made answers every caller with another `Location`, so the
 * authenticated control (`/items/42`) and the anonymous probe (`/items/43`) pair by their shared collection. The pair
 * proves no write: `anon-read-entitlement.ts` still needs the probe's host canary read back.
 */
import { isIdSegment } from '../support/id-segment.ts'
import { isPlainPath, pathOf, segmentsOf } from '../support/missing-authentication-anon-carriers.ts'

/** Resolved PRG `Location` target: origin, path and query (never a fragment, never a route template). */
export interface PrgTarget {
  readonly origin: string
  readonly pathname: string
  readonly search: string
}

/** One arm's created object: its id, and its address inside any link to it (`items/43`, or `id=43`). */
interface PrgObject {
  readonly id: string
  readonly address: string
  readonly target: PrgTarget
}

/** Two PRG arms: one shared target, or (CL-16k) one object each of one collection. */
export type PrgRedirectPair =
  | { readonly kind: 'same_target'; readonly location: string; readonly target: PrgTarget }
  | {
      readonly kind: 'per_object'
      readonly location: string
      readonly control: PrgObject
      readonly probe: PrgObject
      /** The shared collection page, without a trailing slash or a query. */
      readonly collection: PrgTarget
      /** The probe's own object page may witness persistence, not only the collection page. */
      readonly isObjectPageWitness: boolean
    }

/** Two arms that name one object each. */
export type PrgObjectPair = Extract<PrgRedirectPair, { readonly kind: 'per_object' }>

/** A target's raw parts in wire order: its path segments, then its query's `[name, value]` pairs. */
function targetParts({ pathname, search }: PrgTarget) {
  const path = pathname.split('/').map((s): readonly [string, string] => ['', s])
  const query = search === '' ? [] : search.slice(1).split('&')
  const pairs = query.map((pair): readonly [string, string] => {
    const eq = pair.indexOf('=')
    return eq < 0 ? [pair, ''] : [pair.slice(0, eq), pair.slice(eq + 1)]
  })
  return { depth: path.length, parts: [...path, ...pairs] }
}

const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
const isNumber = (v: string): boolean => [...v].every(isDigit)
/** A word around one bare 4xx / 5xx code (`err-403`): an error page, never an object. */
function namesErrorPage(v: string): boolean {
  const digits = [...v].filter(isDigit).join('')
  const isCode = digits.length === 3 && (digits[0] === '4' || digits[0] === '5')
  return isCode && !isNumber(v) && v.includes(digits)
}

const isHexLetter = (ch: string): boolean => ch >= 'a' && ch <= 'f'
/** The digit-free words of a worded id, in order (`rejected` of `rejected-17`); a run of hex letters is a uuid part. */
const wordsOf = (v: string): string =>
  v
    .toLowerCase()
    .replaceAll('_', '-')
    .split('-')
    .filter(w => ![...w].some(isDigit) && ![...w].every(isHexLetter))
    .join('-')

/**
 * The one raw part two targets differ in: a path segment or a query value. `null` when they differ in more, or when
 * either value is no object id ({@link isIdSegment}, {@link namesErrorPage}). A numeric id never pairs with a worded
 * one (`/items/42` beside `/items/rejected-7`), nor two worded ids of other words (`itm-42` beside `rejected-7`).
 */
function splitObjectIds(c: PrgTarget, p: PrgTarget) {
  if (!isPlainPath(c.pathname) || !isPlainPath(p.pathname)) return null
  const [cs, ps] = [targetParts(c), targetParts(p)]
  if (cs.depth !== ps.depth || cs.parts.length !== ps.parts.length) return null
  const differing = ps.parts.flatMap(([name, value], i) => {
    const [otherName, other] = cs.parts[i]!
    return name === otherName && value === other ? [] : [{ i, name, otherName, value, other }]
  })
  const [at] = differing
  if (at === undefined || differing.length !== 1 || at.name !== at.otherName) return null
  const [control, probe] = [at.other, at.value]
  if (isNumber(control) !== isNumber(probe) || wordsOf(control) !== wordsOf(probe)) return null
  if (![control, probe].every(v => isIdSegment(v) && !namesErrorPage(v))) return null
  const byPath = at.i < ps.depth
  const page = p.pathname.split('/').slice(0, byPath ? at.i : ps.depth)
  const pathname = (page.at(-1) === '' ? page.slice(0, -1) : page).join('/')
  const parent = segmentsOf(pathOf(pathname)).at(-1)
  return parent === undefined ? null : { byPath, name: at.name, control, probe, pathname, parent }
}

/**
 * CL-16k: the arms name one object each of the collection they posted to (`POST /items` -> `/items/43`) or of the one
 * that holds the posted form (`POST /items/new` -> `/items/43`). A redirect into any other collection (an
 * error-reference page) names nothing this operation creates. Only a numeric path id directly inside the posted
 * collection makes its own page a witness: a `?flash=43` page, a page beside the posted route or a worded reference
 * (`/items/rejected17`) may show a refused submission.
 */
export function perObjectPair(route: string, c: PrgTarget, p: PrgTarget): PrgObjectPair | null {
  const ids = splitObjectIds(c, p)
  if (ids === null) return null
  const isPosted = segmentsOf(route).at(-1) === ids.parent
  if (!isPosted && segmentsOf(route).at(-2) !== ids.parent) return null
  const objectOf = (raw: string, target: PrgTarget): PrgObject => {
    const id = raw.toLowerCase()
    return {
      id,
      address: `${ids.byPath ? `${ids.parent}/` : `${ids.name.toLowerCase()}=`}${id}`,
      target,
    }
  }
  return {
    kind: 'per_object',
    location: `${p.pathname}${p.search}`,
    control: objectOf(ids.control, c),
    probe: objectOf(ids.probe, p),
    collection: { origin: p.origin, pathname: ids.pathname, search: '' },
    isObjectPageWitness: isPosted && ids.byPath && isNumber(ids.probe),
  }
}
