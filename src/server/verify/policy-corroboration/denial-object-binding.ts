/**
 * Which object a recorded request names, for the Tier 1.5 observed denials (`judged-observed-denials.ts`, `sibling-facts.ts`).
 * Pure over the recorded path / query and the route template; structural only, never a key or value wordlist.
 *
 * An id is a `(key, value)` binding, never a bare value (`/items/1` and `/teams/1` share nothing, nor do two routes that
 * both carry `page=1`):
 *   - a path placeholder is keyed by its collection, the nearest literal segment before it (`/items/{id}` -> `items`);
 *   - a query / RPC input leaf is keyed by its leaf path within its resource: the route's literal path, where a dotted
 *     final segment (`doc.get`, `doc.history`: an RPC procedure) keeps only its namespace. A route naming one call of a
 *     multiplexed endpoint keys them by that call too: `id` of one `/graphql` operation is no `id` of another;
 *   - a decoded protocol argument is keyed by what it refers to (`recordId`, or the `id` of a call named `record`), and by
 *     its own call when it states no reference (`protocol-call.ts`): its resource, as a query leaf is, when the path names
 *     that call (`doc.get`), so two procedures of one namespace share it. Such a call's input binds once, as its decoded
 *     arguments, whether a `GET` sent it in the query or a `POST` in the body. An argument names the request's own object,
 *     unless the path of the page a Server Action was posted to already does.
 *
 * A plain argument beside the id that names a call's object is a detail of what the call does (`{ id, title }`): two
 * procedures on one id may differ in it. Every other shared key with different values is a conflict (`requestsAgree`).
 */
import { erasedRoute } from '../../core/url/route-shape.ts'
import { splitOperationSuffix, withOperationSuffix } from '../../protocol/operation-key.ts'
import {
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsDeniedOrNotFound,
  outcomeIsOk,
} from '../../protocol/wire-outcome.ts'
import {
  argumentBindingKeyOf,
  argumentLeavesOf,
  isPostedToItsPage,
  protocolArgumentOf,
  referentOfArgument,
  type ProtocolArgument,
  type ProtocolCall,
} from './protocol-call.ts'
import { leafKeyOf } from './referent-names.ts'

/** The ids one recorded request names. */
export interface RequestObject {
  /** Every binding: key -> values. */
  readonly bindings: ReadonlyMap<string, ReadonlySet<string>>
  /** The keys naming the request's own object: its protocol argument, else the innermost path placeholder, else every leaf. */
  readonly objectKeys: readonly string[]
  /** The key of the innermost path placeholder; `null`: the path names no object. */
  readonly innermost: string | null
  /** The decoded argument naming a protocol call's object; `null`: REST, no one argument does, or its page's path does. */
  readonly argument: ProtocolArgument | null
  /** The keys of the plain arguments sent beside `argument`, which name nothing; empty when `argument` is `null`. */
  readonly details: ReadonlySet<string>
}

/** JSON number leaves keep their exact recorded source text (a parsed float would merge distinct large ids). */
const numberSource = (
  _key: string,
  value: unknown,
  context: { readonly source?: string },
): unknown => (typeof value === 'number' && context.source !== undefined ? context.source : value)

/**
 * Decoded leaves of a recorded value with their key path (array positions dropped): a query / RPC input string is
 * JSON-decoded when it parses (numbers as their verbatim source text, so the comparison stays lossless).
 */
function eachLeaf(name: string, raw: string, put: (key: string, value: string) => void): void {
  const walk = (key: string, v: unknown): void => {
    if (typeof v === 'string') {
      if (v !== '') put(key, v)
    } else if (Array.isArray(v)) for (const x of v) walk(key, x)
    else if (v !== null && typeof v === 'object')
      for (const [k, x] of Object.entries(v)) walk(`${key}.${k}`, x)
  }
  let parsed: unknown = raw
  try {
    parsed = JSON.parse(raw, numberSource as Parameters<typeof JSON.parse>[1])
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error // not JSON: the decoded value itself is the leaf
  }
  walk(name, parsed)
}

/** A percent-decoded path segment (a malformed escape stays verbatim: it is still the recorded value). */
function decodedSegment(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch (error) {
    if (error instanceof URIError) return value
    throw error
  }
}

/** The resource a route's query leaves belong to: its literal path, minus an RPC procedure's own name. */
function resourceScopeOf(template: readonly string[]): string {
  const last = template.at(-1) ?? ''
  const dot = last.lastIndexOf('.')
  return [...template.slice(0, -1), dot > 0 ? last.slice(0, dot) : last].join('/')
}

export function requestObjectOf(
  template: string,
  pathAndQuery: string,
  query?: Readonly<Record<string, string>>,
  /** The protocol call the request made; `null`: none was decoded, so its path and query alone name an object. */
  call: ProtocolCall | null = null,
): RequestObject {
  const bindings = new Map<string, Set<string>>()
  const put = (key: string, value: string): void => {
    const values = bindings.get(key) ?? new Set<string>()
    values.add(value)
    bindings.set(key, values)
  }
  const tpl = erasedRoute(template).split('/')
  const declaredCall = multiplexedCallOf(template)
  const scope = `${resourceScopeOf(tpl)}${declaredCall === '' ? '' : `#${declaredCall}`}`
  const { path } = splitOperationSuffix(template)
  const isNamedByPath = call !== null && withOperationSuffix(path, call.opId) === path
  // Decoded in full, such a call's query holds its input alone (any other name leaves `args` null): bound below, once.
  const isQueryDecoded = isNamedByPath && call.args !== null
  const putQuery = (name: string, value: string): void => {
    if (!isQueryDecoded) eachLeaf(name, value, (leaf, v) => put(`${scope}?${leaf}`, v))
  }
  for (const [k, v] of Object.entries(query ?? {})) putQuery(k, v)
  let innermost: string | null = null
  let lead = 0
  while (pathAndQuery[lead] === '/') lead++
  const raw = `http://case.invalid/${pathAndQuery.slice(lead)}`
  // An unparseable recorded path names no structural id (the query record alone binds).
  if (URL.canParse(raw)) {
    const url = new URL(raw)
    for (const [k, v] of url.searchParams) putQuery(k, v)
    // Repeated and trailing slashes collapse exactly as in `erasedRoute`, whose route this path was joined to.
    const concrete = `/${url.pathname.split('/').filter(Boolean).join('/')}`.split('/')
    if (tpl.length === concrete.length) {
      let collection = ''
      for (const [i, seg] of tpl.entries()) {
        const value = concrete[i]!
        if (seg !== '{id}') collection = seg
        else if (value !== '') {
          innermost = `/${collection}`
          put(innermost, decodedSegment(value))
        }
      }
    }
  }
  const isPageObject = innermost !== null && call !== null && isPostedToItsPage(call)
  const argument = call === null || isPageObject ? null : protocolArgumentOf(call)
  const details = new Set<string>()
  if (call !== null)
    for (const [key, value] of argumentLeavesOf(call.args ?? {})) {
      const sent = { opId: call.opId, key }
      const isShared = isNamedByPath && referentOfArgument(sent) === null
      const binding = isShared ? `${scope}?${key}` : argumentBindingKeyOf(sent)
      put(binding, value)
      // An `id` inside an input object is no detail: it may be of the container the object is in.
      if (argument !== null && leafKeyOf(`.${key}`).kind === 'plain') details.add(binding)
    }
  const own = argument === null ? innermost : argumentBindingKeyOf(argument)
  const objectKeys = own === null ? [...bindings.keys()] : [own]
  return { bindings, objectKeys, innermost, argument, details }
}

const sameValues = (a: ReadonlySet<string>, b: ReadonlySet<string> | undefined): boolean =>
  b !== undefined && a.size === b.size && [...a].every(v => b.has(v))

/** Two different calls, each naming its object by an id, send `key` as a mere detail beside it. */
const isDetailOfTwoCalls = (key: string, a: RequestObject, b: RequestObject): boolean =>
  a.details.has(key) && b.details.has(key) && a.argument?.opId !== b.argument?.opId

/**
 * No key both requests bind carries different values (`/orgs/1/items/7` is not `/orgs/2/items/7`), details of two calls
 * left out. Within one call a detail still counts: the value it sent may be what was refused.
 */
export const requestsAgree = (a: RequestObject, b: RequestObject): boolean =>
  [...a.bindings].every(
    ([k, values]) =>
      !b.bindings.has(k) || sameValues(values, b.bindings.get(k)) || isDetailOfTwoCalls(k, a, b),
  )

/** `other` names `object`'s own object: every key naming it is bound to the same values, and nothing conflicts. */
export const namesSameObject = (object: RequestObject, other: RequestObject): boolean =>
  object.objectKeys.length > 0 &&
  object.objectKeys.every(k => sameValues(object.bindings.get(k)!, other.bindings.get(k))) &&
  requestsAgree(object, other)

/**
 * The resources a route names: the collection of each placeholder, and what its last literal segment addresses (an RPC
 * procedure: its namespace). A mount prefix every route shares (`/api/v1`) is none.
 */
function resourceSegmentsOf(template: string): readonly string[] {
  const segments = erasedRoute(template).split('/')
  const last = segments.at(-1)
  const named = segments.filter((_, i) => segments[i + 1] === '{id}')
  if (last !== undefined && last !== '{id}') named.push(resourceScopeOf([last]))
  return named.filter(segment => segment !== '' && segment !== '{id}')
}

/** Two routes name a resource in common. */
export function sharesResourceSegment(a: string, b: string): boolean {
  const named = new Set(resourceSegmentsOf(b))
  return resourceSegmentsOf(a).some(segment => named.has(segment))
}

/** The call a route of a multiplexed endpoint names; `''`: none, or one its path already names (tRPC). */
function multiplexedCallOf(template: string): string {
  const { path, opId } = splitOperationSuffix(template)
  return splitOperationSuffix(withOperationSuffix(path, opId)).opId
}

/**
 * One route addresses the very resource the other is about: the innermost one it names. A shared container is not enough
 * (`/orgs/{id}/items` and `/orgs/{id}/users`), and two calls of one multiplexed endpoint name no resource in common.
 */
export function namesSameResource(a: string, b: string): boolean {
  if (multiplexedCallOf(a) !== multiplexedCallOf(b)) return false
  const [ofA, ofB] = [resourceSegmentsOf(a), resourceSegmentsOf(b)]
  const [ownA, ownB] = [ofA.at(-1), ofB.at(-1)]
  return (ownA !== undefined && ofB.includes(ownA)) || (ownB !== undefined && ofA.includes(ownB))
}

/** One recorded request on a route: the path the broker saw and its status. */
interface RecordedRequest {
  readonly path: string
  readonly status: number
}

/** A protocol call as it was answered. */
export interface AnsweredCall extends ProtocolCall {
  /** A `2xx` whose whole answer is a clean typed refusal (`WireReading`: `refused_document`). */
  readonly isTypedRefusal: boolean
}

/** A recorded request that made a protocol call: its path names neither the operation nor its object. */
interface RecordedCall extends RecordedRequest {
  readonly call: AnsweredCall
}

/** The protocol call of a recorded request; `null`: it made none. */
export const callOf = (request: RecordedRequest | RecordedCall): AnsweredCall | null =>
  'call' in request ? request.call : null

/** The object a recorded request names on its route. */
export const recordedObjectOf = (
  routeTemplate: string,
  request: RecordedRequest | RecordedCall,
): RequestObject => requestObjectOf(routeTemplate, request.path, undefined, callOf(request))

/**
 * How a sibling route withheld an object: `refused` (`401` / `403`, an authorization refusal) or `not_found` (`404`, as
 * consistent with a deleted or absent record as with a hidden one: shown as a raw fact, never credited as a refusal), or
 * `redirected` (a `302` elsewhere, which no bare status tells from any other redirect: `redirect-refusal.ts`).
 */
export type WithheldOutcome = 'refused' | 'not_found' | 'redirected'
export function denialOutcomeOf(status: number): Exclude<WithheldOutcome, 'redirected'> | null {
  const outcome = foldStatus(status)
  if (outcomeIsAuthDenial(outcome)) return 'refused'
  return outcomeIsDeniedOrNotFound(outcome) ? 'not_found' : null
}

/** How the app withheld what one request asked: by its status, or by a typed refusal inside a protocol `2xx`. */
export const withheldOutcomeOf = (
  request: RecordedRequest | RecordedCall,
): ReturnType<typeof denialOutcomeOf> =>
  callOf(request)?.isTypedRefusal === true ? 'refused' : denialOutcomeOf(request.status)

/** The app knew the caller and refused it: a `403`, or a typed refusal inside a protocol `2xx`. */
export const isForbiddenAnswer = (request: RecordedRequest | RecordedCall): boolean =>
  callOf(request)?.isTypedRefusal === true || foldStatus(request.status).kind === 'forbidden'

/**
 * The app withheld (`withheldOutcomeOf`) from one persona the very object it served (`2xx`) another. Every lab fork copies the
 * live target, so the two answers pair across universes; a row whose persona's authority moved during the run is
 * dropped before it is paired (`judged-observed-denials.ts`). A route naming no id at all pairs its own collection.
 */
export const isSameObjectDenial = (
  routeTemplate: string,
  refused: RecordedRequest | RecordedCall,
  served: RecordedRequest | RecordedCall,
): boolean => sameObjectDenialOn(routeTemplate)(refused, served)

/** {@link isSameObjectDenial} on one route, for a caller pairing many requests of it: each is read once. */
export function sameObjectDenialOn(
  routeTemplate: string,
): (refused: RecordedRequest | RecordedCall, served: RecordedRequest | RecordedCall) => boolean {
  const objects = new Map<RecordedRequest | RecordedCall, RequestObject>()
  const objectOf = (request: RecordedRequest | RecordedCall): RequestObject => {
    const known = objects.get(request)
    if (known !== undefined) return known
    const object = recordedObjectOf(routeTemplate, request)
    objects.set(request, object)
    return object
  }
  return (refused, served) => {
    if (withheldOutcomeOf(refused) === null || withheldOutcomeOf(served) !== null) return false
    if (!outcomeIsOk(foldStatus(served.status))) return false
    const [r, s] = [objectOf(refused), objectOf(served)]
    return r.bindings.size === 0 ? s.bindings.size === 0 : namesSameObject(r, s)
  }
}
