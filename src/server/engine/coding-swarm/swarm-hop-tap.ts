/**
 * The run's per-hop route tap: every answered hop of the seam broker send (`createSeamSend`) becomes ONE scrubbed
 * `RouteHop` the moment its response lands, before any ledger or model-facing surface reads it.
 *
 *   - Host-internal hops never leave `routeHopOf` (`null`): rounds no agent started, and prove-host legs without a route stamp (handshakes, warm-ups, decoys).
 *   - Scrub (`scrubWireRoute`): the prove host's stamp already folds every egress-substituted segment; on top, every
 *     segment carrying a round mint (`roundMints`: self-substituting slug / uuid mints included) or a host canary marker
 *     (`countHostMarkers`) folds to `:id`. A value no single segment holds leaves no route (counted, never guessed).
 *   - An explore hop waits for its round (`RoutePriorIndex`), so a round's own sends never read as its `prior`.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type {
  ExplorePriorRow,
  ExplorePriorSighting,
  RuntimeHttpRequest,
} from '../../core/ports/kovo-scan-runtime.ts'
import { splitOperationSuffix, withOperationSuffix } from '../../protocol/operation-key.ts'
import {
  declarableFormPairsOf,
  declarableQueryOf,
  dispatchQueryOf,
  effectiveMethodOf,
  queryPairsWhere,
  sentParamNamesOf,
  surfaceQueryOf,
} from '../../core/http/request-dispatch-identity.ts'
import { egressUniverseOf, exchangeUniverseIdOf } from '../../core/ids/exchange-universe.ts'
import type { EgressUniverse } from '../../core/ports/universe-dial.ts'
import type { OperationSpelling } from '../../core/coverage/operation-identity.ts'
import { extractHtmlFormActions } from '../../core/http/csrf-extract.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { redirectTargetOf } from '../../core/http/redirect-location.ts'
import type { RedirectTargetFact } from '../../core/http/redirect-target-types.ts'
import { allowedMethodsOf } from './method-sibling-frontier.ts'
import { assertNever } from './seam-contracts.ts'
import type { ServedIdParamsOf } from './served-id-params.ts'
import { countHostMarkers } from './shared-plane-surface.ts'
import type { ParamName, SentParams } from '../../protocol/param-name.ts'
import { sentFormFieldsOf } from '../../protocol/sent-form-fields.ts'

/** Who sent a hop: a hop attributed at once (floor, proof round, direct send), or one its explore round claims. */
type RouteHopLane =
  | { readonly kind: 'settled'; readonly workerId: string; readonly roundId: string }
  | { readonly kind: 'explore_round' }

/** One operation a page's `<form>`s submit to, and the names of the fields they offer. */
export interface FormAction extends OperationSpelling {
  readonly fields: readonly ParamName[]
}

/** One answered, scrubbed wire hop (raw host facts; never a raw header, body, mint, marker or REST query). */
export interface RouteHop {
  readonly lane: RouteHopLane
  /** A prove round sent it (its probe, a control or its setup), not an explore round, the floor or a direct send. */
  readonly isProveRound: boolean
  readonly origin: string
  /** The universe the socket reached: the live target, or a host-checked-out lab fork of it. */
  readonly fork: EgressUniverse
  /** The effective method: the verb a `POST`'s override carrier names (`effectiveMethodOf`). */
  readonly method: string
  /** The scrubbed sent pathname; `normalizePathTemplate` keys it here and in the route ledger alike. */
  readonly wireRoute: string
  /** `METHOD template[?dispatch][#protocol-op]`: the host-stamped operation, so multiplexed operations never collapse. */
  readonly opId: string
  /**
   * The path of `opId` as the surface ledger reads it: with the sent pairs source may declare (`declarableQueryOf`) and
   * the names (never the values) of a REST path's parameters.
   */
  readonly surfacePath: string
  /**
   * The host-free pairs of the request's form body source may declare (`declarableFormPairsOf`). Matched against the
   * declared operations in memory; never written to a ledger line or shown.
   */
  readonly formPairs: readonly string[]
  readonly persona: string
  readonly status: number
  /** Where a `3xx` answer's `Location` points, scrubbed (`null`: no redirect, or no `Location`). */
  readonly redirectTarget: RedirectTargetFact | null
  /** The methods a `405` / `OPTIONS` answer's `Allow` header names (`allowedMethodsOf`; `[]`: it declared none). */
  readonly allowedMethods: readonly string[]
  /** The operations the answered page's `<form>`s submit to, scrubbed and spelled as a sent hop is (`[]`: none). */
  readonly formActions: readonly FormAction[]
  /** The query or body parameters that carried the id of an object the app had already served (`servedIdParamsReader`). */
  readonly wireObservedServedIdParams: readonly string[]
  readonly exchangeId: string
}

/** `sent`: the parameter names the hop sent, beside the hop because they never enter a route. */
export type RouteHopSink = (hop: RouteHop, sent: readonly SentParams[]) => void

/** The runtime's hop feed: a sink sees every hop recorded while it is subscribed; the return value unsubscribes. */
export interface RouteHopTap {
  subscribe(sink: RouteHopSink): () => void
}

/** The bridge's tap. A throwing sink is counted and never fails the send whose response already landed. */
export function createRouteHopTap(
  bump: (name: string) => void,
): RouteHopTap & { readonly record: RouteHopSink } {
  const sinks = new Set<RouteHopSink>()
  return {
    subscribe(sink) {
      sinks.add(sink)
      return () => void sinks.delete(sink)
    },
    record(hop, sent) {
      for (const sink of sinks) {
        try {
          sink(hop, sent)
        } catch {
          bump('route_ledger.hop_sink_failed')
        }
      }
    },
  }
}

const FLOOR_LANE: RouteHopLane = { kind: 'settled', workerId: 'floor', roundId: 'floor' }

/** The lane of one hop, `null` for a host-internal one. `proveHop`: it came from the prove host, not `broker.send`. */
function hopLaneOf(req: RuntimeHttpRequest, proveHop: boolean): RouteHopLane | null {
  const { caller, routeStamp } = req
  if (proveHop && routeStamp === undefined) return null
  switch (caller?.kind) {
    case undefined:
    case 'run_session':
      return proveHop ? null : FLOOR_LANE
    case 'swarm_worker':
    case 'root_agent': {
      const { workerId } = caller
      if (routeStamp === undefined) return { kind: 'settled', workerId, roundId: 'send' }
      if (routeStamp.round === 0) return { kind: 'explore_round' }
      return { kind: 'settled', workerId, roundId: `prove-r${routeStamp.round}` }
    }
    default:
      return assertNever(caller, 'RuntimeRoundCaller')
  }
}

/**
 * The route of an explore hop no scrub can align. Its exchange is folded with its round either way (a canary lead rests
 * on the exchange id), so it carries this instead of the raw path; any other unalignable hop is dropped.
 */
const UNROUTABLE_EXPLORE_ROUTE = '/:id'

/** Whether `text`, raw or percent-decoded, holds a round mint or a host canary marker (undecodable: assume it does). */
function carriesHostValue(text: string, mints: readonly string[]): boolean {
  let decoded: string
  try {
    decoded = decodeURIComponent(text)
  } catch {
    return true
  }
  return [text, decoded].some(
    t => countHostMarkers(t) > 0 || mints.some(m => m !== '' && t.includes(m)),
  )
}

/** `route` with every host-value segment folded to `:id`; `null` when a value spans segments. */
export function scrubWireRoute(route: string, roundMints: readonly string[]): string | null {
  const folded = route
    .split('/')
    .map(seg => (carriesHostValue(seg, roundMints) ? ':id' : seg))
    .join('/')
  return carriesHostValue(folded, roundMints) ? null : folded
}

/** One answered hop as `createSeamSend` sees it. `operationKeyOf`: the fact log's stamp of a recorded exchange. */
export interface AnsweredHop {
  readonly persona: string
  readonly req: RuntimeHttpRequest
  readonly proveHop: boolean
  readonly status: number
  readonly responseHeaders: HeaderBag
  /** The URL that answered (a followed redirect's target): what the page's relative form actions resolve against. */
  readonly pageUrl: string
  readonly responseBody: string
  readonly exchangeId: string
  readonly operationKeyOf: (exchangeId: string) => string | null
  readonly servedIdParamsOf: ServedIdParamsOf
}

/**
 * The scrubbed `RouteHop` of one answered hop; `null` for a host-internal or an unscrubbable (counted) one. Never
 * throws: the target already served the hop, so a failed tap must not turn it into a retryable send error.
 */
export function routeHopOf(h: AnsweredHop, bump: (name: string) => void): RouteHop | null {
  try {
    return tappedHopOf(h, bump)
  } catch {
    bump('route_ledger.hop_tap_failed')
    return null
  }
}

/** The body text an override carrier may ride in: a multipart `_method` part as its form pair, else the raw body. */
function overrideBodyOf(req: RuntimeHttpRequest): string | null {
  const part = req.multipartParts?.find(p => p.name.toLowerCase() === '_method')
  return part?.value === undefined
    ? (req.body ?? null)
    : `_method=${encodeURIComponent(part.value)}`
}

/** `text`, or `''` when it spells a host value: a query or protocol op is left out whole, never folded in place. */
const hostFreeOf = (text: string, mints: readonly string[]): string =>
  carriesHostValue(text, mints) ? '' : text

/** The path template of one request and its dispatch query; `query`: what else of its query the surface ledger reads. */
function requestSpellingOf(
  method: string,
  url: URL,
  wireRoute: string,
  mints: readonly string[],
): { readonly template: string; readonly query: string } {
  const names = sentParamNamesOf(url).filter(name => hostFreeOf(name, mints) !== '')
  return {
    template: `${normalizePathTemplate(wireRoute)}${hostFreeOf(dispatchQueryOf(method, url), mints)}`,
    query: surfaceQueryOf(
      queryPairsWhere(declarableQueryOf(method, url), pair => hostFreeOf(pair, mints) !== ''),
      names,
    ),
  }
}

/** The declarable pairs of a request's form body, without any that spells a host value. */
const formPairsOf = (req: RuntimeHttpRequest, mints: readonly string[]): string[] =>
  declarableFormPairsOf(sentFormFieldsOf(req)).filter(pair => hostFreeOf(pair, mints) !== '')

/** The operations an answered page's forms submit to; an action no scrub can align is counted, never guessed. */
function formActionsOf(
  h: AnsweredHop,
  mints: readonly string[],
  bump: (name: string) => void,
): FormAction[] {
  const page = new URL(h.pageUrl)
  const mediaType = headerCI(h.responseHeaders, 'content-type')
  return extractHtmlFormActions(mediaType, h.responseBody, page).flatMap(action => {
    const { method, path, fields, unread } = action
    const url = new URL(`${page.origin}${path}`)
    const route = scrubWireRoute(url.pathname, mints)
    if (route === null) {
      bump('route_ledger.unaligned_form_action')
      return []
    }
    const { template, query } = requestSpellingOf(method, url, route, mints)
    if (unread) bump('route_ledger.form_fields_unread')
    const named = fields.filter(({ name }) => hostFreeOf(name, mints) !== '')
    return [{ origin: page.origin, method, path: `${template}${query}`, fields: named }]
  })
}

function tappedHopOf(h: AnsweredHop, bump: (name: string) => void): RouteHop | null {
  const { req, persona, status, exchangeId } = h
  const lane = hopLaneOf(req, h.proveHop)
  if (lane === null) return null
  if (exchangeId.trim() === '') {
    bump('route_ledger.hop_unbound')
    return null
  }
  const url = new URL(req.url)
  const sent = req.routeStamp === undefined ? url.pathname : req.routeStamp.wireRoute
  const mints = req.roundMints ?? []
  const scrubbed = sent === null ? null : scrubWireRoute(sent, mints)
  if (scrubbed === null) {
    bump('route_ledger.unaligned_hop_route')
    if (lane.kind !== 'explore_round') return null
  }
  const wireRoute = scrubbed ?? UNROUTABLE_EXPLORE_ROUTE
  const method = effectiveMethodOf({
    method: req.method,
    url: req.url,
    headers: req.headers ?? {},
    body: overrideBodyOf(req),
  })
  const { template, query } = requestSpellingOf(method, url, wireRoute, mints)
  const protocolOp = hostFreeOf(splitOperationSuffix(h.operationKeyOf(exchangeId)).opId, mints)
  const redirect = { status, headers: h.responseHeaders, requestUrl: req.url }
  return {
    lane,
    isProveRound: h.proveHop && lane.kind !== 'explore_round',
    origin: url.origin,
    fork: egressUniverseOf(req.forkDial),
    method,
    wireRoute,
    opId: `${method} ${withOperationSuffix(template, protocolOp)}`,
    surfacePath: withOperationSuffix(`${template}${query}`, protocolOp),
    formPairs: formPairsOf(req, mints),
    persona,
    status,
    // A value no single segment holds folds the whole path (the redirect itself stays a fact).
    redirectTarget: redirectTargetOf(
      redirect,
      part => scrubWireRoute(part, mints) ?? UNROUTABLE_EXPLORE_ROUTE,
    ),
    // An answer no route could be read for says nothing about the path that stands in for it.
    allowedMethods:
      scrubbed === null ? [] : allowedMethodsOf(req.method, status, h.responseHeaders),
    formActions: formActionsOf(h, mints, bump),
    wireObservedServedIdParams: h.servedIdParamsOf(exchangeId),
    exchangeId,
  }
}

/** A ledger line's tapped hop facts (all `null`: the exchange crossed no tapped broker send). */
export const hopFactsOf = (hop: RouteHop | undefined) => ({
  origin: hop?.origin ?? null,
  fork: hop === undefined ? null : exchangeUniverseIdOf(hop.fork),
  opId: hop?.opId ?? null,
  surfacePath: hop?.surfacePath ?? null,
  wireRoute: hop?.wireRoute ?? null,
})

export type RouteUniverse = EgressUniverse['kind']

/** What one explore round's claimed hops say: each exchange's hop, and what the run drew on those operations before. */
export interface RoundHops {
  readonly byExchange: ReadonlyMap<string, RouteHop>
  readonly prior: readonly ExplorePriorRow[]
  /** The distinct universes the round's sends reached; `[]` unless every exchange has its tapped hop (never guessed). */
  readonly universes: readonly RouteUniverse[]
}

/**
 * Run-scoped `operation -> first (persona, status, universe) sightings` over every tapped hop (disposed with the run's
 * ledger). An explore hop is held by exchange id until its round claims it.
 */
export class RoutePriorIndex {
  private readonly byOp = new Map<string, Map<string, ExplorePriorSighting>>()
  private readonly held = new Map<string, RouteHop>()
  private readonly targetOrigin: string

  constructor(targetOrigin: string) {
    this.targetOrigin = targetOrigin
  }

  hold(hop: RouteHop): void {
    this.held.set(hop.exchangeId, hop)
  }

  add(hop: RouteHop, workerId: string, roundId: string): void {
    const { persona, status, exchangeId } = hop
    const op = this.opOf(hop)
    const seen = this.byOp.get(op) ?? new Map<string, ExplorePriorSighting>()
    this.byOp.set(op, seen)
    const universe = hop.fork.kind
    const key = `${persona} ${status} ${universe}`
    if (!seen.has(key)) seen.set(key, { persona, status, universe, workerId, roundId, exchangeId })
  }

  /** Claim a finished round's held hops: read every operation's earlier sightings FIRST, then add the round's own. */
  claimRound(workerId: string, roundId: string, exchangeIds: readonly string[]): RoundHops {
    const byExchange = new Map<string, RouteHop>()
    for (const id of exchangeIds) {
      const hop = this.held.get(id)
      if (hop !== undefined) byExchange.set(id, hop)
      this.held.delete(id)
    }
    const ops = new Set([...byExchange.values()].map(h => this.opOf(h)))
    const prior = [...ops].flatMap((op): ExplorePriorRow[] => {
      const seen = this.byOp.get(op)
      return seen === undefined ? [] : [{ op, sightings: [...seen.values()] }]
    })
    for (const hop of byExchange.values()) this.add(hop, workerId, roundId)
    const attested = exchangeIds.every(id => byExchange.has(id))
    const universes = attested ? [...new Set([...byExchange.values()].map(h => h.fork.kind))] : []
    return { byExchange, prior, universes }
  }

  /** `METHOD /template` on the target origin, `METHOD https://other/template` elsewhere. */
  private opOf(h: RouteHop): string {
    if (h.origin === this.targetOrigin) return h.opId
    const at = h.opId.indexOf(' ') + 1
    return `${h.opId.slice(0, at)}${h.origin}${h.opId.slice(at)}`
  }
}
