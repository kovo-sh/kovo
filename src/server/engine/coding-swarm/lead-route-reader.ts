/**
 * Which requests a lead is about, read against the run's surface ledger. Source spells a route as its handler file does
 * (`GET /v1/records/:id`), while the wire shows it under the app's mount (`GET /ctx/api/v1/records/:id`). A request on the
 * lead's own route always counts. One on its mounted twin counts only when the ledger observed that mount on the origin that
 * answered, the lead's path has a literal segment (`/:id` would fit anything), and that origin never answered the path
 * without the mount: an app that serves both `/users/:id` and `/api/v1/users/:id` has two routes, not one.
 */
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import type {
  SurfaceAnswer,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { operationPartsOf, type CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import {
  inferObservedLiveMountPrefixes,
  isMountRedirect,
  joinMountPath,
  type MountPrefixEvidence,
} from '../../core/url/mount-prefix.ts'
import { matchesTemplate } from '../../core/url/route-shape.ts'
import { serializeOperationKey } from '../../protocol/operation-key-serializer.ts'
import { leadOnEachRoute, leadRoutesOf } from './board-lead-key.ts'
import { leadRouteFor, type DeclaredVariants } from './lead-page-filter.ts'
import { hasLiteral, isRedirect, observedMountsOf } from './mounted-source-spelling.ts'
import { operationMatchesLeadRoute, type LeadAnchor } from './swarm-board.ts'

/** The ledger facts leads are matched on. */
export type LeadRouteLedger = DeclaredVariants &
  Pick<RunSurfaceLedger, 'answerRevision' | 'snapshot'>

/** A request as it was sent; one with no attested origin is matched to no mount. */
export interface SentOperation {
  readonly origin: CanonicalOrigin | null
  readonly operationKey: CanonicalOperationKey
}

interface OriginMounts {
  readonly prefixes: readonly string[]
  /** The templates the origin answered as spelled. */
  readonly served: readonly string[]
  /** The mounted spellings of each lead route already asked for. */
  readonly mounted: Map<CanonicalOperationKey, readonly CanonicalOperationKey[]>
}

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
  isOnRoute(at: Pick<LeadAnchor, 'origin' | 'route' | 'routes'>, sent: SentOperation): boolean {
    return leadRoutesOf(at).some(named =>
      operationMatchesLeadRoute({ origin: at.origin, route: this.routeFor(named, sent) }, sent),
    )
  }

  /** `lead` on each route it names, spelled as `sent` is matched to it. */
  asSentBy<L extends LeadAnchor>(lead: L, sent: SentOperation): readonly L[] {
    return leadOnEachRoute(lead).map(on =>
      on.route === null ? on : { ...on, route: this.routeFor(on.route, sent) },
    )
  }

  /** `route` as `sent` is matched to it: its mounted spelling when `sent` is on that one, else its own (`leadRouteFor`). */
  private routeFor(route: CanonicalOperationKey, sent: SentOperation): CanonicalOperationKey {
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
    const isServedAsSpelled = mounts.served.some(
      t => t === template || matchesTemplate(template, t),
    )
    return isServedAsSpelled ? named : mounted
  }

  /** What the ledger shows of `origin`'s mounts, read again only once an answer or a mount sighting was added. */
  private mountsOn(origin: CanonicalOrigin): OriginMounts | null {
    const revision = this.ledger.answerRevision
    if (this.read?.revision !== revision)
      this.read = { revision, byOrigin: originMountsOf(this.ledger.snapshot()) }
    return this.read.byOrigin.get(origin) ?? null
  }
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
  // The base path of a served spec is a mount as it stands. A root redirect or a sign-in only hints at one (`/admin` names a
  // page), so those two are evidence for `inferObservedLiveMountPrefixes` and never a prefix by themselves.
  const observed = observedMountsOf(
    operations,
    mounts.filter(m => m.kind === 'served_spec'),
  )
  const evidence = new Map<CanonicalOrigin, MountPrefixEvidence[]>()
  for (const [origin, paths] of observed.livePaths)
    evidence.set(
      origin,
      paths.map(path => ({ kind: 'live_shape', path })),
    )
  for (const { kind, origin, path } of mounts)
    if (kind !== 'served_spec')
      evidence.set(origin, [...(evidence.get(origin) ?? []), { kind, path }])
  const byOrigin = Map.groupBy(operations, (o: SurfaceOperationRecord) => o.identity.origin)
  const origins = new Set([...evidence.keys(), ...observed.prefixes.keys()])
  return new Map(
    [...origins].map(origin => {
      const numericMount = observed.numericMounts.get(origin) ?? []
      const served = (byOrigin.get(origin) ?? [])
        .filter(({ identity: { operation }, answers }) =>
          answers.some(a => servesAsSpelled(a, operation.template, numericMount)),
        )
        .map(o => o.identity.operation.template)
      const prefixes = new Set([
        ...(observed.prefixes.get(origin) ?? []),
        ...inferObservedLiveMountPrefixes(evidence.get(origin) ?? []),
      ])
      return [origin, { prefixes: [...prefixes], served: [...new Set(served)], mounted: new Map() }]
    }),
  )
}
