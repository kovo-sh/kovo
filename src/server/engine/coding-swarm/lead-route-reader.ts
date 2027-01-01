/**
 * Which requests a lead is about, read against the run's surface ledger. Source spells a route as its handler file does
 * (`GET /v1/records/:id`), while the wire shows it under the app's mount (`GET /ctx/api/v1/records/:id`). A request on the
 * lead's own route always counts. One on its mounted twin may be about the lead only when the ledger observed that mount on
 * the origin that answered, the lead's path has a literal segment (`/:id` would fit anything), and that origin never answered
 * the path without the mount: an app that serves both `/users/:id` and `/api/v1/users/:id` has two routes, not one. It settles
 * the lead only once the app also said so (`isDisclaimedFor`): a path nobody asked for may be a route of its own. An origin may
 * have any number of mounts: each is shown by its own facts (`mountShownBy`, `observedMountsOf`, `sourceRouteMountsOf`), and
 * none by its share of the traffic.
 */
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import type {
  ObservedMountFact,
  SurfaceAnswer,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  operationPartsOf,
  surfaceOperationOf,
  type CanonicalOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { isMountRedirect, joinMountPath } from '../../core/url/mount-prefix.ts'
import { matchesTemplate } from '../../core/url/route-shape.ts'
import { serializeOperationKey } from '../../protocol/operation-key-serializer.ts'
import { leadOnEachRoute, leadRoutesOf } from './board-lead-key.ts'
import { leadRouteFor, type DeclaredVariants } from './lead-page-filter.ts'
import {
  hasLiteral,
  isObservedPair,
  isMountPrefix,
  isRedirect,
  observedMountsOf,
  sourceRouteMountsOf,
  withCollection,
} from './mounted-source-spelling.ts'
import { assertNever } from './seam-contracts.ts'
import { operationMatchesLeadRoute, type LeadAnchor } from './swarm-board.ts'

/** The ledger facts leads are matched on. */
export type LeadRouteLedger = DeclaredVariants &
  Pick<RunSurfaceLedger, 'answerRevision' | 'snapshot'>

/** A request as it was sent; one with no attested origin is matched to no mount. */
export interface SentOperation {
  readonly origin: CanonicalOrigin | null
  readonly operationKey: CanonicalOperationKey
}

type LeadPlace = Pick<LeadAnchor, 'origin' | 'route' | 'routes'>

interface OriginMounts {
  readonly prefixes: readonly string[]
  readonly operations: readonly SurfaceOperationRecord[]
  /** The templates the origin answered as spelled. */
  readonly served: readonly string[]
  /** The mounted spellings of each lead route already asked for. */
  readonly mounted: Map<CanonicalOperationKey, readonly CanonicalOperationKey[]>
}

/**
 * What a match is for. `settles`: the request closes the lead, so the app must have said its own path is no route.
 * `may_contest`: the request only keeps the lead open, so an unasked path is enough.
 */
type MatchUse = 'settles' | 'may_contest'

const NO_LEDGER: LeadRouteLedger = {
  declaredPairsOf: () => new Set(),
  answerRevision: 0,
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

/** Whether an answer shows a route at `template` itself: any final one but a `404` and a redirect to the path's own mount. */
const servesAsSpelled = (
  { status, locationTemplate }: SurfaceAnswer,
  template: string,
  numericMount: readonly string[],
): boolean =>
  status >= 200 &&
  status !== 404 &&
  !(
    isRedirect(status) &&
    locationTemplate !== null &&
    isMountRedirect(template, locationTemplate, numericMount)
  )

export class LeadRouteReader {
  private ledger: LeadRouteLedger = NO_LEDGER
  private read: {
    readonly revision: number
    readonly byOrigin: ReadonlyMap<CanonicalOrigin, OriginMounts>
  } | null = null

  bind(ledger: LeadRouteLedger): void {
    this.ledger = ledger
    this.read = null
  }

  clear(): void {
    this.read = null
  }

  /** The query variants source and specs declare. */
  get declared(): DeclaredVariants {
    return this.ledger
  }

  /** Whether a request was sent to an operation `at` names. */
  isOnRoute(at: LeadPlace, sent: SentOperation): boolean {
    return this.matches(at, sent, 'settles')
  }

  /** Whether a request may have been sent to one, its mounted twin included while nobody asked for the path as spelled. */
  mayBeOnRoute(at: LeadPlace, sent: SentOperation): boolean {
    return this.matches(at, sent, 'may_contest')
  }

  private matches(at: LeadPlace, sent: SentOperation, use: MatchUse): boolean {
    return leadRoutesOf(at).some(named =>
      operationMatchesLeadRoute(
        { origin: at.origin, route: this.routeFor(named, sent, use) },
        sent,
      ),
    )
  }

  /** `lead` on each route it names, spelled as `sent` is matched to it. */
  asSentBy<L extends LeadAnchor>(lead: L, sent: SentOperation): readonly L[] {
    return leadOnEachRoute(lead).map(on =>
      on.route === null ? on : { ...on, route: this.routeFor(on.route, sent, 'settles') },
    )
  }

  /** `route` as `sent` is matched to it: its mounted spelling when `sent` is on that one, else its own (`leadRouteFor`). */
  private routeFor(
    route: CanonicalOperationKey,
    sent: SentOperation,
    use: MatchUse,
  ): CanonicalOperationKey {
    const { origin, operationKey } = sent
    const named = leadRouteFor(route, operationKey, this.ledger)
    const isSent = (key: CanonicalOperationKey): boolean =>
      operationMatchesLeadRoute({ origin: null, route: key }, sent)
    if (origin === null || isSent(named)) return named
    const { method, template } = operationPartsOf(named)
    if (!operationKey.startsWith(`${method} `) || !hasLiteral(template)) return named
    const mounts = this.mountsOn(origin)
    const mounted = mounts === null ? undefined : mountedSpellingsOn(mounts, named).find(isSent)
    if (mounts === null || mounted === undefined) return named
    if (mounts.served.some(t => isAt(template, t))) return named
    return use === 'may_contest' || isDisclaimedFor(mounts, named, mounted) ? mounted : named
  }

  /** What the ledger shows of `origin`'s mounts, read again only once an answer or a mount sighting was added. */
  private mountsOn(origin: CanonicalOrigin): OriginMounts | null {
    const revision = this.ledger.answerRevision
    if (this.read?.revision !== revision)
      this.read = { revision, byOrigin: originMountsOf(this.ledger.snapshot()) }
    return this.read.byOrigin.get(origin) ?? null
  }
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

/**
 * The mount one sighting shows by itself. The base path of a served spec is one as it stands, and so is the directory
 * (`/ctx/`) a root redirect landed on. A sign-in path shows the directory it is in only below another one: `/ctx/api/auth`
 * shows `/ctx/api`, while `/auth/login` names two pages. A bare leaf (`/admin`) shows none.
 */
function mountShownBy(m: ObservedMountFact): readonly ObservedMountFact[] {
  switch (m.kind) {
    case 'served_spec':
      return [m]
    case 'root_redirect':
      return m.path.endsWith('/') && isMountPrefix(m.path) ? [m] : []
    case 'auth_path': {
      const dir = m.path.split('/').filter(Boolean).slice(0, -1)
      const path = `/${dir.join('/')}`
      return dir.length >= 2 && isMountPrefix(path) ? [{ ...m, path }] : []
    }
    default:
      return assertNever(m.kind, 'ObservedMountKind')
  }
}

function originMountsOf({
  operations,
  mounts,
}: ReturnType<LeadRouteLedger['snapshot']>): ReadonlyMap<CanonicalOrigin, OriginMounts> {
  const observed = observedMountsOf(operations, mounts.flatMap(mountShownBy))
  const byOrigin = Map.groupBy(operations, (o: SurfaceOperationRecord) => o.identity.origin)
  return new Map(
    [...new Set([...byOrigin.keys(), ...observed.prefixes.keys()])].map(origin => {
      const numericMount = observed.numericMounts.get(origin) ?? []
      const onOrigin = byOrigin.get(origin) ?? []
      const isServed = ({ identity: { operation }, answers }: SurfaceOperationRecord): boolean =>
        answers.some(a => servesAsSpelled(a, operation.template, numericMount))
      const prefixes = new Set([
        ...(observed.prefixes.get(origin) ?? []),
        ...sourceRouteMountsOf(onOrigin, isServed, numericMount),
      ])
      const served = onOrigin.filter(isServed).map(o => o.identity.operation.template)
      return [
        origin,
        {
          ...{ prefixes: [...prefixes], operations: onOrigin },
          ...{ served: [...new Set(served)], mounted: new Map() },
        },
      ]
    }),
  )
}
