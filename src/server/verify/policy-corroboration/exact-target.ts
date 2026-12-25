/**
 * The exact object one recorded request reached, and whether a posted path names that very object. A wire refutation
 * speaks for this object alone, so a board post it does not name stays open for the source review.
 *
 * A path that carries an id (`/docs/1`) names the object itself; its other arguments only shape the answer unless the post
 * states a different value for one. A path that carries none (`/doc?id=1`, `POST /doc {"id":1}`) names it in the
 * arguments. The host cannot prove such an argument a mere filter, so only a post stating the same query names the
 * object, and a request that names it in the body, which a post cannot state, is named by no post. Pure.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { resolveUniqueRouteTemplate } from '../../core/url/route-shape.ts'
import { isPlaceholderSegment, normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import type { DecodedRequest } from '../../protocol/operation-types.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import {
  decodedRequestOf,
  maskMinted,
  mintedValuesOf,
  pathAndQueryOf,
  probedObjectOf,
  type ProbedObject,
} from './wire-facts.ts'

type QueryPair = readonly [name: string, value: string]

/** What the arguments of a request say about its object (host mints left out). */
export type TargetArguments =
  /** A multiplexed call: `ProbedObject` holds its decoded arguments, or is `path` when they cannot be decoded in full. */
  | { readonly kind: 'protocol' }
  | {
      readonly kind: 'request'
      readonly query: readonly QueryPair[]
      readonly body: 'names_object' | 'names_nothing'
    }

/** The exact object one recorded request reached: its concrete path, and what it names beyond that path. */
export interface ExactTarget {
  readonly path: string
  readonly object: ProbedObject
  readonly args: TargetArguments
}

const queryPairsOf = (pathAndQuery: string): QueryPair[] => {
  const at = pathAndQuery.indexOf('?')
  return at < 0 ? [] : [...new URLSearchParams(pathAndQuery.slice(at))]
}

/** Nothing but blanks and host mints: a value the host invented names no object of the application. */
function namesNothing(value: unknown, minted: readonly string[]): boolean {
  const blank = (v: unknown): boolean => {
    if (v === null || v === undefined) return true
    if (typeof v === 'string') return v.replaceAll('\0', '').trim() === ''
    return typeof v === 'object' && Object.values(v).every(blank)
  }
  return blank(maskMinted(value, minted))
}

/** Whether the body states a value of the application's own (one no codec reads as fields states its whole text). */
function bodyNamesObject(f: KisFact, decoded: DecodedRequest, minted: readonly string[]): boolean {
  const fields = decoded.argSlots.filter(slot => slot.location === 'body')
  if (fields.length > 0) return fields.some(slot => !namesNothing(decoded.args[slot.name], minted))
  const { requestBody: body } = f
  const parsed = typeof body === 'string' ? parseJsonSafe(body) : null
  return !namesNothing(parsed?.ok === true ? parsed.value : body, minted)
}

function targetArgumentsOf(snapshot: KernelInputSnapshotV1, f: KisFact): TargetArguments {
  const decoded = decodedRequestOf(f)
  if (decoded.transport !== 'rest') return { kind: 'protocol' }
  const minted = mintedValuesOf(snapshot)
  return {
    kind: 'request',
    query: queryPairsOf(pathAndQueryOf(f)).filter(([, value]) => !namesNothing(value, minted)),
    body: bodyNamesObject(f, decoded, minted) ? 'names_object' : 'names_nothing',
  }
}

export const exactTargetOf = (snapshot: KernelInputSnapshotV1, f: KisFact): ExactTarget => ({
  path: f.path,
  object: probedObjectOf(snapshot, f),
  args: targetArgumentsOf(snapshot, f),
})

/** What a request with no arguments names beyond its path (`probedObjectOf`): nothing. */
const NO_ARGS_KEY = '{}'

/** The values each name carries, in one order-free spelling. */
const valuesOf = (pairs: readonly QueryPair[], name: string): string =>
  JSON.stringify(pairs.flatMap(([n, value]) => (n === name ? [value] : [])).sort())

const segmentsOf = (path: string): string[] => path.split('?')[0]!.split('/').filter(Boolean)

/** The placeholder the host writes when it folds a segment of a stored route. */
const FOLDED_SEGMENT = ':id'

/**
 * Whether the path carries an id: a parameter of the one declared route it names (a slug has no id shape), else a segment
 * of an id shape. A digit-bearing word (`reports-v2`) has none. The host stores a route it only observed with such a word
 * folded to `:id`, so that spelling over such a word declares no parameter, and the arguments must name the object.
 */
function pathCarriesId(path: string, declaredTemplates: readonly string[]): boolean {
  const shaped = segmentsOf(normalizeRouteTemplate(path, { literalDigitBearingWords: true }))
  const declared = resolveUniqueRouteTemplate(declaredTemplates, path)
  if (declared.kind !== 'unique') return shaped.some(isPlaceholderSegment)
  const folded = segmentsOf(normalizeRouteTemplate(path))
  const isFoldedWord = (i: number): boolean =>
    folded[i] === FOLDED_SEGMENT && shaped[i] !== FOLDED_SEGMENT
  return segmentsOf(declared.template).some(
    (segment, i) =>
      isPlaceholderSegment(segment) && !(segment === FOLDED_SEGMENT && isFoldedWord(i)),
  )
}

/**
 * Whether a posted path (its query as written, no protocol suffix) names the target. An object named in RPC arguments
 * (decoded or not), or a post whose path is a template, is never the same one. `declaredTemplates`: the run's known routes
 * of the target's origin and method.
 */
export function targetNamedBy(
  { path, object, args }: ExactTarget,
  posted: string,
  declaredTemplates: readonly string[],
): boolean {
  if (posted.split('?')[0] !== path.split('?')[0]) return false
  switch (args.kind) {
    case 'protocol':
      // Arguments the host cannot decode in full may name any object, so only a call proven to carry none is named.
      return object.kind === 'args' && object.key === NO_ARGS_KEY
    case 'request': {
      const stated = queryPairsOf(posted)
      const agrees = ([name]: QueryPair): boolean =>
        valuesOf(args.query, name) === valuesOf(stated, name)
      if (pathCarriesId(path, declaredTemplates))
        return args.query.every(pair => !stated.some(([name]) => name === pair[0]) || agrees(pair))
      return args.body === 'names_nothing' && [...args.query, ...stated].every(agrees)
    }
    default:
      return assertNever(args, 'TargetArguments')
  }
}
