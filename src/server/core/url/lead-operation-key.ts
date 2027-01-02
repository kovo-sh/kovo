/**
 * BH16-04: the ONE canonical `verification_leads.operation_key` identity, shared by every producer and consumer:
 * the rejection tap (save), the finding sink + leads repository (cross-session supersede), and the run session's
 * in-session confirmed-operation suppression.
 *
 *   rest         `METHOD /orgs/:id/members`              concrete ids (incl. prefixed opaque ids) and `{x}` / `:x` /
 *                                                         `[x]` route params all fold into `:id`; digit-bearing
 *                                                         static words (`search-v2`, `login-2fa`) stay literal
 *   multiplexed  `POST /graphql#gql:mutation:createWidget`  the protocol opId (`#gql:` / `#trpc:` / `#next-action:` /
 *                                                         `#jsonrpc:` / `#msg:`) is part of the identity, so distinct
 *                                                         operations on one transport never collide or supersede
 *                                                         each other.
 *   dispatched   `POST /index.php?action=edit`            the front-controller query (`dispatchQueryOf`) names the
 *                                                         handler, so two handlers of one script never share a key; any
 *                                                         other query (`?sort=`, a REST path's own) is left out.
 *   object-bound `GET /doc?doc_id=:id`                    the parameter a sealed attempt bound its object through
 *                                                         (`objectBoundOperationKey`), never one read off a path.
 *
 * The operation a prover or explorer surface names (`--op`, `kovo-board lead --route`, source routes, confirmations) is
 * the branded {@link CanonicalOperationKey}: {@link parseCanonicalOperationKey} is its one parser. Both
 * read the `?dispatch` query through the same `dispatchQueryOf`.
 *
 * Pure (core layer): route normalizers, the dispatch-query reader and the canonical operation-key primitives only.
 */
import { canonicalMethod } from '../http/method-semantics.ts'
import { requestMethodOf } from '../http/request-method.ts'
import {
  declaredBranchNamesOf,
  declarableQueryOf,
  queryPairsWhere,
  dispatchQueryOf,
  isBranchName,
  sentParamNamesOf,
  surfaceQueryOf,
} from '../http/request-dispatch-identity.ts'
import {
  mintOperationKey,
  protocolOpIdOf,
  splitOperationSuffix,
  withOperationSuffix,
} from '../../protocol/operation-key.ts'
import {
  serializeOperationKey,
  type CanonicalOperationKey,
} from '../../protocol/operation-key-serializer.ts'
import { WS_HANDSHAKE_OP_ID } from '../../protocol/operation-calls.ts'
import { canonicalParamsOf } from './exact-operation.ts'
import { foldHostMarkers } from './host-marker-path.ts'
import { normalizePathTemplate } from './path-shape.ts'
import { uniqueRouteTemplateResolverOf, type RouteTemplateResolution } from './route-shape.ts'
import { normalizeRouteTemplate, type CanonicalRouteTemplate } from './route-template.ts'

export type { CanonicalOperationKey }

declare const LEAD_OPERATION_KEY: unique symbol
/**
 * The persisted lead identity `METHOD /template[?dispatch][#opId]`. Never a {@link CanonicalOperationKey}: that one folds
 * digit-bearing words, so one operation may read differently under the two.
 */
export type LeadOperationKey = string & { readonly [LEAD_OPERATION_KEY]: true }

/** The one mint of the brand: every producer below serializes through the shared operation-key serializer first. */
const leadKeyOf = (key: CanonicalOperationKey): LeadOperationKey =>
  key as string as LeadOperationKey

/** Splits `<origin> <key>`, the name of an operation on its origin. */
export function splitPlacedOperation(placed: string): {
  readonly origin: string
  readonly operationKey: LeadOperationKey
} {
  const space = placed.indexOf(' ')
  return {
    origin: placed.slice(0, space),
    operationKey: placed.slice(space + 1) as LeadOperationKey,
  }
}

/** What is known about the operation behind one `METHOD path`; every {@link canonicalRouteKeyOf} caller states it. */
export type OperationDiscriminator =
  /** The path alone names the operation. */
  | { readonly kind: 'rest' }
  /** One operation of a shared endpoint, named by its protocol opId (`gql:mutation:createWidget`). */
  | { readonly kind: 'multiplexed'; readonly opId: string }
  /** A shared endpoint whose operation was not recovered: its key covers nothing and nothing covers it. */
  | { readonly kind: 'undecoded' }

/** Key suffix of an `undecoded` operation (no protocol opId has this shape). */
const UNDECODED_OP = 'undecoded'

const isUndecodedKey = (operationKey: string): boolean =>
  operationKey.trim().endsWith(`#${UNDECODED_OP}`)

/**
 * A recorded path as a lead key spells it (concrete ids as `:id`, any `#<opId>` left out). A folded `:id` is a coverage
 * wildcard (`leadOperationKeyCovers`): digit-bearing static words stay literal.
 */
export const leadPathTemplateOf = (rawPath: string): CanonicalRouteTemplate =>
  normalizeRouteTemplate(splitOperationSuffix(rawPath).path, { literalDigitBearingWords: true })

/** The dispatch query a recorded path names its handler by (`''`: none, or no rooted path). */
export function leadDispatchOf(method: string, rawPath: string): string {
  const { path } = splitOperationSuffix(rawPath)
  if (!path.startsWith('/')) return ''
  const template = normalizePathTemplate(foldHostMarkers(path))
  return hostFreeQueryOf(path, template, url => dispatchQueryOf(method, url))
}

/**
 * THE lead route key: `METHOD /template[?dispatch][#opId]`. `disc` alone decides the suffix; a `#<opId>` carried by `rawPath` is
 * ignored. A `multiplexed` opId of no known protocol shape is `undecoded`, never a silent REST key.
 */
export function canonicalRouteKeyOf(
  method: string,
  rawPath: string,
  disc: OperationDiscriminator,
): LeadOperationKey {
  const shaped = `${leadPathTemplateOf(rawPath)}${leadDispatchOf(method, rawPath)}`
  switch (disc.kind) {
    case 'rest':
      return leadKeyOf(mintOperationKey({ method, endpoint: shaped }))
    case 'multiplexed': {
      const opId = protocolOpIdOf(disc.opId)
      if (opId === '') return canonicalRouteKeyOf(method, rawPath, { kind: 'undecoded' })
      return leadKeyOf(mintOperationKey({ method, endpoint: withOperationSuffix(shaped, opId) }))
    }
    case 'undecoded':
      return leadKeyOf(
        serializeOperationKey(canonicalMethod(method) || '*', shaped, UNDECODED_OP, false),
      )
  }
}

/**
 * {@link canonicalRouteKeyOf} of a path that may carry a protocol `#<opId>` suffix and an optional explicit protocol
 * opId (wins over the path suffix; REST opIds are ignored so REST keys stay suffix-free).
 */
export function canonicalLeadOperationKey(
  method: string,
  rawPath: string,
  opId?: string | null,
): LeadOperationKey {
  const named = protocolOpIdOf(opId) || splitOperationSuffix(rawPath).opId
  return canonicalRouteKeyOf(
    method,
    rawPath,
    named === '' ? { kind: 'rest' } : { kind: 'multiplexed', opId: named },
  )
}

/** What an object selector's value reads as; no dispatch pair ends so (`dispatchPairOf` keeps URL-literal text alone). */
const BOUND_VALUE = '=:id'

/** A lead key without its object selector, and the selector (`null`: it names none). */
function objectSelectorOf(operationKey: string): {
  readonly unbound: string
  readonly selector: string | null
} {
  const cut = Math.max(operationKey.lastIndexOf('?'), operationKey.lastIndexOf('&'))
  return cut < 0 || !operationKey.endsWith(BOUND_VALUE)
    ? { unbound: operationKey, selector: null }
    : {
        unbound: operationKey.slice(0, cut),
        selector: operationKey.slice(cut + 1, -BOUND_VALUE.length),
      }
}

/** The plain operation behind a lead key: what its attempts share whichever parameter bound their object. */
export const withoutObjectSelector = (operationKey: string): string =>
  objectSelectorOf(operationKey).unbound

/**
 * `key` naming the query parameter its sealed attempt binds the object through: `GET /doc?doc_id=:id`. Two such actions on
 * one path are two operations. `selector` comes from the sealed binding alone (`sealed-object-selector.ts`). The key stays
 * as it is without one, for a protocol operation, and for a name that is no plain URL text or already dispatches.
 */
export function objectBoundOperationKey(
  key: LeadOperationKey,
  selector: string | null,
): LeadOperationKey {
  if (selector === null || !isBranchName(selector) || key.includes('#')) return key
  const at = key.indexOf('?')
  const dispatch = at < 0 ? [] : key.slice(at + 1).split('&')
  if (dispatch.some(pair => pair.startsWith(`${selector}=`))) return key
  return `${key}${at < 0 ? '?' : '&'}${selector}${BOUND_VALUE}` as LeadOperationKey
}

/** One persona's concrete request, as the run's authority timeline compares its answers. */
export interface ConcreteRequest {
  readonly personaHandle: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  /** Decoded protocol opId; `''`: REST, or a request naming no observed call. */
  readonly opId: string
  /** The object the request names on its path. */
  readonly objectKey: string
}

/**
 * Equal only for the same persona asking the same thing: the concrete path (`/docs/7` is not `/docs/8`) and, on a
 * multiplexed endpoint, the same call on the same object (`/rpc` call A is not call B).
 */
export const concreteRequestKeyOf = (r: ConcreteRequest): string =>
  JSON.stringify([
    r.personaHandle,
    r.origin,
    r.method.toUpperCase(),
    r.pathAndQuery,
    r.opId,
    r.objectKey,
  ])

/** The declared route one recorded request names: its concrete path and its decoded protocol opId (`''`: none). */
export type RouteReader = (concretePath: string, decodedOpId: string) => RouteTemplateResolution

/**
 * The reader of one declared set, whose templates are decoded once for every request asked. A decoded protocol call reads
 * the routes declared for that call first, then the bare endpoint, never another call's route, so the operations of one
 * `/graphql` never tie. With no decoded call the path alone decides, and such operations stay `ambiguous`.
 */
export function routeReaderOf(templates: readonly string[]): RouteReader {
  const byPath = uniqueRouteTemplateResolverOf(templates)
  const byCall = new Map(
    [...Map.groupBy(templates, t => splitOperationSuffix(t).opId)].map(([opId, declared]) => [
      opId,
      uniqueRouteTemplateResolverOf(declared),
    ]),
  )
  return (concretePath, decodedOpId) => {
    if (decodedOpId === '') return byPath(concretePath)
    const own = byCall.get(decodedOpId)?.(concretePath)
    if (own !== undefined && own.kind !== 'unmatched') return own
    return byCall.get('')?.(concretePath) ?? { kind: 'unmatched' }
  }
}

/** Split a `METHOD path[#opId]` key into its method and path (method `''` when the key has no method token). */
export function splitLeadOperationKey(operationKey: string): { method: string; path: string } {
  const trimmed = operationKey.trim()
  const space = trimmed.indexOf(' ')
  return space > 0
    ? { method: trimmed.slice(0, space), path: trimmed.slice(space + 1).trim() }
    : { method: '', path: trimmed }
}

/** Re-canonicalize any stored / minted `METHOD path[#opId]` key (e.g. `GET /orgs/{orgId}/x` -> `GET /orgs/:id/x`). */
export function canonicalizeLeadOperationKey(operationKey: string): string {
  const { unbound, selector } = objectSelectorOf(operationKey.trim())
  const { method, path } = splitLeadOperationKey(unbound)
  if (!method) return operationKey.trim()
  return isUndecodedKey(path)
    ? canonicalRouteKeyOf(method, path, { kind: 'undecoded' })
    : objectBoundOperationKey(canonicalLeadOperationKey(method, path), selector)
}

/**
 * Template coverage between two canonical lead keys: same method, same protocol opId (a multiplexed operation never
 * covers a different one, nor an opId-less key on the same transport), same dispatch query (likewise), same segment count, and every segment of
 * `templateOp` either `:id`, a catch-all `*` (here one segment) or equal to `concreteOp`'s. An `undecoded` key covers nothing, not even an equal key: two
 * unread bodies on one endpoint may be two operations. Two object selectors never cover each other; a key that names none
 * (a finding's receipt seals none) is about every one of its operation, either way round.
 */
export function leadOperationKeyCovers(templateOp: string | null, concreteOp: string): boolean {
  if (!templateOp || isUndecodedKey(templateOp) || isUndecodedKey(concreteOp)) return false
  if (templateOp === concreteOp) return true
  const [bound, asked] = [objectSelectorOf(templateOp), objectSelectorOf(concreteOp)]
  if (bound.selector !== null && asked.selector !== null && bound.selector !== asked.selector)
    return false
  const t = splitLeadOperationKey(bound.unbound)
  const c = splitLeadOperationKey(asked.unbound)
  if (t.method !== c.method) return false
  const tp = splitOperationSuffix(t.path)
  const cp = splitOperationSuffix(c.path)
  if (tp.opId !== cp.opId) return false
  const [tr = '', tq = ''] = tp.path.split('?', 2)
  const [cr = '', cq = ''] = cp.path.split('?', 2)
  if (tq !== cq) return false
  const ts = tr.split('/'),
    cs = cr.split('/')
  return (
    ts.length === cs.length && ts.every((seg, i) => seg === ':id' || seg === '*' || seg === cs[i])
  )
}

const SOCKETIO_PREFIX = 'socketio:'

/**
 * The key of the HTTP request that opens the operation: `GET` for a recorded `WS` conversation, else the key itself. A
 * conversation that sent no message (`#msg:handshake`) is that request alone, so its key carries no message opId.
 */
function requestKeyOf(operationKey: string): string {
  const { method, path } = splitLeadOperationKey(operationKey)
  const isSocketIo = method.startsWith(SOCKETIO_PREFIX)
  const verb = isSocketIo ? method.slice(SOCKETIO_PREFIX.length) : method
  const split = splitOperationSuffix(path)
  const route = split.opId === WS_HANDSHAKE_OP_ID ? split.path : path
  return serializeOperationKey(requestMethodOf(verb), route, '', isSocketIo)
}

/**
 * Whether a finding committed on `confirmedKey` (its receipt's own verb) is about `operationKey`: either key covers the
 * other. A confirmed `WS` conversation is also named by its `GET` handshake, the only spelling a board lead can give it;
 * a confirmed `GET` never names a conversation.
 */
export const confirmedOperationKeyCovers = (confirmedKey: string, operationKey: string): boolean =>
  [confirmedKey, requestKeyOf(confirmedKey)].some(
    key => leadOperationKeyCovers(key, operationKey) || leadOperationKeyCovers(operationKey, key),
  )

/** What `read` finds in the query of `transport`, sent to `template`; one carrying a host marker is dropped (`''`). */
function hostFreeQueryOf(transport: string, template: string, read: (url: URL) => string): string {
  const at = transport.indexOf('?')
  const query = at < 0 ? '' : read(new URL(transport.slice(at), `http://host${template}`))
  return foldHostMarkers(query) === query ? query : ''
}

/** The declarable query a path is spelled with (`declarableQueryOf`; `''`: none, or a protocol op). */
export function spelledDeclarableQueryOf(method: string, path: string): string {
  const { path: transport, opId } = splitOperationSuffix(path)
  if (opId !== '') return ''
  const template = normalizePathTemplate(foldHostMarkers(transport))
  // Pair by pair: a host marker in one option never hides the action spelled beside it.
  return hostFreeQueryOf(transport, template, url =>
    queryPairsWhere(
      declarableQueryOf(method, url),
      pair => foldHostMarkers(`?${pair}`) === `?${pair}`,
    ),
  )
}

/**
 * The parameter names a REST path is spelled with: the branch selectors its source declares (`declaredBranchNamesOf`), or
 * every one a request sent (`sentParamNamesOf`). `[]`: none, a protocol op, or a name carrying a host marker.
 */
export function spelledParamNamesOf(path: string, by: 'source' | 'request'): string[] {
  const { path: transport, opId } = splitOperationSuffix(path)
  if (opId !== '') return []
  const template = normalizePathTemplate(foldHostMarkers(transport))
  const read = by === 'source' ? declaredBranchNamesOf : sentParamNamesOf
  return hostFreeQueryOf(transport, template, url => read(url).join('&'))
    .split('&')
    .filter(Boolean)
}

/** `operation` as the surface ledger reads it off the request that was sent: with its declarable pairs and parameter names. */
export function sentSpellingOf(
  operation: CanonicalOperationKey,
  pathAndQuery: string,
): { method: string; path: string } {
  const { method, path } = splitLeadOperationKey(operation)
  if (splitOperationSuffix(path).opId !== '') return { method, path }
  const names = spelledParamNamesOf(pathAndQuery, 'request')
  return {
    method,
    path: `${path}${surfaceQueryOf(spelledDeclarableQueryOf(method, pathAndQuery), names)}`,
  }
}

/**
 * `/template[?dispatch][#protocol-op]` of one path under a canonical method. A protocol op or dispatch query carrying a
 * host marker is dropped, as the hop tap drops it.
 */
export function operationTemplateOf(method: string, path: string): string {
  const { path: transport, opId } = splitOperationSuffix(path)
  const template = normalizePathTemplate(foldHostMarkers(transport))
  const query = hostFreeQueryOf(transport, template, url => dispatchQueryOf(method, url))
  return withOperationSuffix(`${template}${query}`, foldHostMarkers(opId) === opId ? opId : '')
}

/**
 * THE operation identity every prover and explorer surface keys on (prove dispositions, board confirmations, lead
 * anchors, source routes): `METHOD /template[?dispatch][#protocol-op]` of an exact `METHOD /path` text, else `null`
 * (fail closed). Operations multiplexed on one URL stay distinct; any other query or fragment is dropped.
 */
export function parseCanonicalOperationKey(raw: string): CanonicalOperationKey | null {
  const text = raw.trim()
  const space = text.indexOf(' ')
  if (space <= 0) return null
  const method = canonicalMethod(text.slice(0, space))
  const named = text.slice(space + 1).trim()
  if (!named.startsWith('/') || named.includes(' ')) return null
  const { path, opId } = splitOperationSuffix(operationTemplateOf(method, named))
  return serializeOperationKey(method, path, opId, false)
}

/**
 * `key`, parsed off `raw`, with the declarable query `raw` spells (`declarableQueryOf`): `GET /page.php?view=a/b` names one
 * handler of the script, never each of them. A key read off a sent request also holds the filters sent beside it.
 */
export function withSpelledVariant(key: CanonicalOperationKey, raw: string): CanonicalOperationKey {
  const { method, path } = splitLeadOperationKey(raw)
  const query = spelledDeclarableQueryOf(method, path)
  if (query === '') return key
  const { method: verb, template } = operationPartsOf(key)
  return serializeOperationKey(verb, `${template}${query}`, '', false)
}

/** {@link parseCanonicalOperationKey} that keeps the declarable query `raw` spells ({@link withSpelledVariant}). */
export function parseVariantOperationKey(raw: string): CanonicalOperationKey | null {
  const key = parseCanonicalOperationKey(raw)
  return key === null ? null : withSpelledVariant(key, raw)
}

/** {@link parseCanonicalOperationKey} of a route spelled from source: its parameters (`{id}`, `<int:id>`) read `:id`. */
export function parseSourceOperationKey(raw: string): CanonicalOperationKey | null {
  const key = parseCanonicalOperationKey(raw)
  if (key === null) return null
  const { method, path: route } = splitLeadOperationKey(key)
  // The suffix comes off first: `{id}#next-action:x` is a parameter segment carrying an operation.
  const { path, opId } = splitOperationSuffix(route)
  return serializeOperationKey(method, canonicalParamsOf(path), opId, false)
}

/** The parts of one operation (`dispatch` without its `?`; `''`: no dispatch query / protocol op). */
export interface OperationParts {
  readonly method: string
  readonly template: string
  readonly dispatch: string
  readonly opId: string
}

export function operationPartsOf(key: CanonicalOperationKey): OperationParts {
  const { method, path: route } = splitLeadOperationKey(key)
  const { path, opId } = splitOperationSuffix(route)
  const [template = '', dispatch = ''] = path.split('?', 2)
  return { method, template, dispatch, opId }
}

/**
 * What a path is: a `template` some source or spec wrote (its literals are route words, whatever they look like), or the
 * `concrete` path of a request, whose id-shaped segments are values. A `source` template may also declare the one bare
 * query parameter its handler branches on (`/items/new?source_id`); in a spec's template that query is dropped.
 */
export type PathReading = 'template' | 'source' | 'concrete'

/** One operation keyed for joining its source, spec and wire spellings: every parameter reads `:id`. */
export interface SurfaceOperation extends OperationParts {
  readonly template: CanonicalRouteTemplate
  readonly key: CanonicalOperationKey
}

/**
 * {@link parseCanonicalOperationKey} with parameter names erased, so `/orgs/{orgId}`, `/orgs/:org` and `/orgs/42` are one
 * operation; dispatch query and protocol op stay part of it. Only a `concrete` path also folds opaque-token ids, so the
 * template `/rpc/getUserByIdV2` stays literal. Unlike the keys above, `dispatch` also holds the literal pairs of a REST
 * path (`POST /orders/:id?command=approve`) or page script (`GET /page.php?view=a/b`), or the branch selector of a
 * `source` one (`GET /items/new?source_id`). `OperationTemplateIndex` keeps such a query only where it was declared.
 * `null`: `method path` names no operation (fail closed).
 */
export function surfaceOperationOf(
  method: string,
  path: string,
  reading: PathReading,
): SurfaceOperation | null {
  const parsed = parseCanonicalOperationKey(`${method} ${path}`)
  if (parsed === null) return null
  const named = operationPartsOf(parsed)
  const [branch = '', ...others] = reading === 'source' ? spelledParamNamesOf(path, 'source') : []
  const action = named.dispatch || spelledDeclarableQueryOf(method, path).slice(1)
  const parts = { ...named, dispatch: action || (others.length === 0 ? branch : '') }
  const template = normalizeRouteTemplate(parts.template, {
    collapseConcreteIds: reading === 'concrete',
    literalDigitBearingWords: true,
  })
  const route = parts.dispatch === '' ? template : `${template}?${parts.dispatch}`
  return { ...parts, template, key: serializeOperationKey(parts.method, route, parts.opId, false) }
}
