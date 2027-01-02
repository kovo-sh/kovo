/**
 * Which requests a lead is about, read against the run's surface ledger. Source spells a route as its handler file does
 * (`GET /v1/records/:id`), while the wire shows it under the app's mount (`GET /ctx/api/v1/records/:id`). A request on the
 * lead's own route always counts. One on its mounted twin may be about the lead only when the ledger observed that mount on
 * the origin that answered, the lead's path has a literal segment (`/:id` would fit anything), and that origin never answered
 * the path without the mount: an app that serves both `/users/:id` and `/api/v1/users/:id` has two routes, not one. It settles
 * the lead only once the app also said so (`isDisclaimedFor`): a path nobody asked for may be a route of its own. An origin may
 * have any number of mounts: each is shown by its own facts (`mountShownBy`, `observedMountsOf`), and none by its share of the traffic.
 *
 * A request's path may hold a value no shape tells from a route word (`/docs/my-page`). It is about a lead on `/docs/:slug`
 * only when source or a spec declares that route, and no other one, declared or named by a lead, spells the path more
 * literally (`wireRouteOf`): a verdict on `/docs/batch` never settles the lead on `/docs/:slug` beside it.
 */
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import type {
  SurfaceAnswer,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  operationPartsOf,
  splitLeadOperationKey,
  surfaceOperationOf,
  type CanonicalOperationKey,
  type OperationParts,
} from '../../core/url/lead-operation-key.ts'
import { joinMountPath } from '../../core/url/mount-prefix.ts'
import {
  matchesTemplate,
  uniqueRouteTemplateResolverOf,
  type RouteTemplateResolution,
} from '../../core/url/route-shape.ts'
import { routeSegmentOf } from '../../core/url/route-template.ts'
import { serializeOperationKey } from '../../protocol/operation-key-serializer.ts'
import { leadOnEachRoute, leadRoutesOf } from './board-lead-key.ts'
import { isDeclared } from './catch-all-projection.ts'
import { isSameTemplatePath } from './exact-template-match.ts'
import { leadRouteFor, type DeclaredVariants } from './lead-page-filter.ts'
import {
  hasLiteral,
  isObservedPair,
  isRedirect,
  mountShownBy,
  observedMountsOf,
  withCollection,
} from './mounted-source-spelling.ts'
import { operationMatchesLeadRoute, type LeadAnchor } from './swarm-board.ts'

/** The ledger facts leads are matched on. */
export type LeadRouteLedger = DeclaredVariants &
  Pick<
    RunSurfaceLedger,
    'answerRevision' | 'snapshot' | 'recordDroppedProof' | 'droppedProofs' | 'refusedPathsOf'
  >

/** A request as it was sent; one with no attested origin is matched to no mount. */
export interface SentOperation {
  readonly origin: CanonicalOrigin | null
  readonly operationKey: CanonicalOperationKey
}

/** The origin and routes a lead names. */
export type LeadPlace = Pick<LeadAnchor, 'origin' | 'route' | 'routes'>

interface OriginMounts {
  readonly prefixes: readonly string[]
  readonly operations: readonly SurfaceOperationRecord[]
  /** The templates the origin answered as spelled. */
  readonly served: readonly string[]
  /** The mounted spellings of each lead route already asked for. */
  readonly mounted: Map<CanonicalOperationKey, readonly CanonicalOperationKey[]>
}

/** The route of one method a concrete path names, and whether source or a spec declares it (else only a lead names it). */
type WireRouteReader = (path: string) => {
  readonly route: RouteTemplateResolution
  readonly isDeclared: boolean
}

interface LedgerRead {
  readonly revision: number
  readonly operations: readonly SurfaceOperationRecord[]
  readonly byOrigin: ReadonlyMap<CanonicalOrigin, OriginMounts>
  /** By origin and method, built when first asked for. */
  readonly wireRoutes: Map<string, WireRouteReader>
}

const endsInCatchAll = (template: string): boolean =>
  routeSegmentOf(template.split('/').at(-1) ?? '').kind === 'catch_all'

/**
 * What a match is for. `settles`: the request closes the lead, so the app must have said its own path is no route.
 * `may_contest`: the request only keeps the lead open, so an unasked path is enough.
 */
type MatchUse = 'settles' | 'may_contest'

const NO_LEDGER: LeadRouteLedger = {
  declaredPairsOf: () => new Set(),
  answerRevision: 0,
  droppedProofs: () => [],
  refusedPathsOf: () => null,
  recordDroppedProof: () => {
    throw new Error('a dropped case reached a board no surface ledger is bound to')
  },
  snapshot: () => ({
    ...{ operations: [], mounts: [], declaredSpecOps: 0, unanchoredSiblingFiles: [] },
    rejected: {
      invalid_origin: 0,
      invalid_operation: 0,
      invalid_mount_path: 0,
      unbound_exchange: 0,
    },
  }),
}

export class LeadRouteReader {
  ledger: LeadRouteLedger = NO_LEDGER
  private read: LedgerRead | null = null
  /** Every route a posted lead names: one more literal than another lead's keeps its own requests. */
  private readonly boarded = new Set<CanonicalOperationKey>()

  bind(ledger: LeadRouteLedger): void {
    this.ledger = ledger
    this.read = null
  }

  clear(): void {
    this.read = null
    this.boarded.clear()
  }

  /** A lead was posted on `at`. */
  board(at: LeadPlace): void {
    for (const route of leadRoutesOf(at)) this.boarded.add(route)
    this.read?.wireRoutes.clear()
  }

  /** The query variants source and specs declare. */
  get declared(): DeclaredVariants {
    return this.ledger
  }

  /** Whether a request was sent to an operation `at` names. */
  isOnRoute(at: LeadPlace, sent: SentOperation): boolean {
    return this.matches(at, sent, 'settles')
  }

  /**
   * The operation a request was sent on, by the one route source or a spec declares for its path, else with its id-shaped
   * segments folded. Each proof round mints its own objects, and a short or worded id (`/items/b`) has no shape that tells it
   * from a route word. A catch-all names no single operation.
   */
  operationOf({ origin, operationKey }: SentOperation): CanonicalOperationKey {
    const sent = splitLeadOperationKey(operationKey)
    const folded = surfaceOperationOf(sent.method, sent.path, 'concrete')
    if (folded === null) return operationKey
    const { method, dispatch, opId } = folded
    const { route, isDeclared: declared } = this.wireRouteOf(
      origin,
      method,
      operationPartsOf(operationKey).template,
    )
    if (route.kind !== 'unique' || !declared || endsInCatchAll(route.template)) return folded.key
    const named = surfaceOperationOf(method, route.template, 'template')
    if (named === null) return folded.key
    const query = dispatch === '' ? '' : `?${dispatch}`
    return serializeOperationKey(method, `${named.template}${query}`, opId, false)
  }

  /** Whether a request may have been sent to one, its mounted twin included while nobody asked for the path as spelled. */
  mayBeOnRoute(at: LeadPlace, sent: SentOperation): boolean {
    return this.matches(at, sent, 'may_contest')
  }

  private matches(at: LeadPlace, sent: SentOperation, use: MatchUse): boolean {
    return leadRoutesOf(at).some(named => {
      const route = this.routeFor(named, sent, use)
      return route !== null && operationMatchesLeadRoute({ origin: at.origin, route }, sent)
    })
  }

  /** `lead` on each route it names, spelled as `sent` is matched to it; a route `sent` is known not to be on is left out. */
  asSentBy<L extends LeadAnchor>(lead: L, sent: SentOperation): readonly L[] {
    return leadOnEachRoute(lead).flatMap(on => {
      if (on.route === null) return [on]
      const route = this.routeFor(on.route, sent, 'settles')
      return route === null ? [] : [{ ...on, route }]
    })
  }

  /**
   * `route` as `sent` is matched to it: its mounted spelling when `sent` is on that one, else its own (`leadRouteFor`), with
   * the values `sent` holds for its parameters. `null`: `sent` is on another declared route beneath this catch-all.
   */
  private routeFor(
    route: CanonicalOperationKey,
    sent: SentOperation,
    use: MatchUse,
  ): CanonicalOperationKey | null {
    const { origin, operationKey } = sent
    const named = leadRouteFor(route, operationKey, this.ledger)
    const { method, template } = operationPartsOf(named)
    if (!operationKey.startsWith(`${method} `)) return named
    const own = this.spelledAsSent(named, sent)
    if (own.kind !== 'elsewhere') return own.kind === 'sent' ? own.route : null
    if (origin === null || !hasLiteral(template)) return named
    const mounts = this.readLedger().byOrigin.get(origin)
    if (mounts === undefined) return named
    for (const mounted of mountedSpellingsOn(mounts, named)) {
      const twin = this.spelledAsSent(mounted, sent)
      if (twin.kind !== 'sent') continue
      if (mounts.served.some(t => isAt(template, t))) return named
      return use === 'may_contest' || isDisclaimedFor(mounts, named, mounted) ? twin.route : named
    }
    return named
  }

  /** `key` spelled as `sent` is on it; `outranked`: its catch-all takes the path, but a more literal route does too. */
  private spelledAsSent(
    key: CanonicalOperationKey,
    sent: SentOperation,
  ):
    | { readonly kind: 'sent'; readonly route: CanonicalOperationKey }
    | { readonly kind: 'outranked' | 'elsewhere' } {
    const isSent = (route: CanonicalOperationKey): boolean =>
      operationMatchesLeadRoute({ origin: null, route }, sent)
    const { method, template, dispatch, opId } = operationPartsOf(key)
    const path = operationPartsOf(sent.operationKey).template
    const isExact = isSent(key)
    if (isExact && (!endsInCatchAll(template) || isSameTemplatePath(template, path)))
      return { kind: 'sent', route: key }
    if (!matchesTemplate(template, path)) return { kind: 'elsewhere' }
    const { route, isDeclared: declared } = this.wireRouteOf(sent.origin, method, path)
    const isNamed = route.kind === 'unique' && isSameTemplatePath(route.template, template)
    if (isExact)
      return route.kind === 'unique' && !isNamed
        ? { kind: 'outranked' }
        : { kind: 'sent', route: key }
    const query = dispatch === '' ? '' : `?${dispatch}`
    const spelled = serializeOperationKey(method, `${path}${query}`, opId, false)
    return isNamed && declared && isSent(spelled)
      ? { kind: 'sent', route: spelled }
      : { kind: 'elsewhere' }
  }

  /**
   * The one route a router would pick for `path`, among the declared and the boarded ones and their spellings under the
   * mounts of `origin`. Source routes are recorded on the target whichever origin serves them, so any origin's count.
   */
  private wireRouteOf(
    origin: CanonicalOrigin | null,
    method: string,
    path: string,
  ): ReturnType<WireRouteReader> {
    const { operations, byOrigin, wireRoutes } = this.readLedger()
    const at = `${origin ?? ''} ${method}`
    const known = wireRoutes.get(at)
    if (known !== undefined) return known(path)
    const prefixes = (origin === null ? undefined : byOrigin.get(origin)?.prefixes) ?? []
    const mounted = (templates: readonly string[]): string[] => [
      ...templates,
      ...prefixes.flatMap(prefix => templates.map(t => joinMountPath(prefix, t))),
    ]
    const ofMethod = (parts: readonly OperationParts[]): string[] =>
      mounted(parts.filter(p => p.method === method).map(p => p.template))
    const declared = new Set(ofMethod(operations.filter(isDeclared).map(o => o.identity.operation)))
    // Declared first: of two spellings of one route the resolver names the first.
    const resolve = uniqueRouteTemplateResolverOf([
      ...declared,
      ...ofMethod([...this.boarded].map(operationPartsOf)),
    ])
    const read: WireRouteReader = concrete => {
      const route = resolve(concrete)
      return { route, isDeclared: route.kind === 'unique' && declared.has(route.template) }
    }
    wireRoutes.set(at, read)
    return read(path)
  }

  /** What the ledger shows, read again only once an answer, a mount sighting or a declared route was added. */
  private readLedger(): LedgerRead {
    const revision = this.ledger.answerRevision
    if (this.read?.revision === revision) return this.read
    const snapshot = this.ledger.snapshot()
    const { operations } = snapshot
    const byOrigin = originMountsOf(snapshot)
    return (this.read = { revision, operations, byOrigin, wireRoutes: new Map() })
  }
}

/**
 * Whether a lead and an anomaly can name one operation: they share one exact template, and either route names the other (a
 * bare URL covers each operation multiplexed on it). A lead naming no origin may be on any.
 */
export function routesMeet(
  lead: LeadPlace,
  at: { origin: CanonicalOrigin; route: CanonicalOperationKey },
) {
  const { origin, route } = lead
  if (route === null || (origin !== null && origin !== at.origin)) return false
  const covers = (r: string, operationKey: string): boolean =>
    operationMatchesLeadRoute({ origin: null, route: r }, { origin: null, operationKey })
  return covers(route, at.route) || covers(at.route, route)
}

/** Whether `recorded` is `template`, or a path of it. */
const isAt = (template: string, recorded: string): boolean =>
  recorded === template || matchesTemplate(template, recorded)

/**
 * Whether the app said `route` is served at `mounted` alone: one attested universe answered its method with `404`, or with a
 * redirect to `mounted`, as spelled, and with anything but `404` at `mounted`. While the collection of an item is served as
 * spelled, its `404` may hide a record, so it says nothing of the route.
 */
function isDisclaimedFor(
  { operations, served }: OriginMounts,
  route: CanonicalOperationKey,
  mounted: CanonicalOperationKey,
): boolean {
  const spelled = operationPartsOf(route)
  const target = operationPartsOf(mounted).template
  // As the ledger spells it: a lead may name its parameter (`:recordId`).
  const own = surfaceOperationOf(spelled.method, spelled.template, 'template')
  if (own === null) return false
  if (withCollection(own.template).some(path => served.some(t => isAt(path, t)))) return false
  const answersAt = (template: string): SurfaceAnswer[] =>
    operations.flatMap(({ identity: { operation }, answers }) =>
      operation.method === spelled.method && isAt(template, operation.template) ? answers : [],
    )
  const disclaims = ({ status, locationTemplate: to }: SurfaceAnswer): boolean =>
    status === 404 || (isRedirect(status) && to !== null && isAt(target, to))
  return isObservedPair(answersAt(spelled.template).filter(disclaims), answersAt(target))
}

function mountedSpellingsOn(
  { prefixes, mounted }: OriginMounts,
  route: CanonicalOperationKey,
): readonly CanonicalOperationKey[] {
  const known = mounted.get(route)
  if (known !== undefined) return known
  const { method, template, dispatch, opId } = operationPartsOf(route)
  const query = dispatch === '' ? '' : `?${dispatch}`
  const keys = prefixes.map(prefix =>
    serializeOperationKey(method, `${joinMountPath(prefix, template)}${query}`, opId, false),
  )
  mounted.set(route, keys)
  return keys
}

function originMountsOf({
  operations,
  mounts,
}: ReturnType<LeadRouteLedger['snapshot']>): ReadonlyMap<CanonicalOrigin, OriginMounts> {
  const { prefixes, sourceMounts, served } = observedMountsOf(
    operations,
    mounts.flatMap(mountShownBy),
  )
  const byOrigin = Map.groupBy(operations, (o: SurfaceOperationRecord) => o.identity.origin)
  return new Map(
    [...new Set([...byOrigin.keys(), ...prefixes.keys()])].map(origin => [
      origin,
      {
        prefixes: [
          ...new Set([
            ...(prefixes.get(origin) ?? []),
            ...(sourceMounts.get(origin) ?? []).map(m => m.prefix),
          ]),
        ],
        operations: byOrigin.get(origin) ?? [],
        served: [...(served.get(origin) ?? [])],
        mounted: new Map(),
      },
    ]),
  )
}
