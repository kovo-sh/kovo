/**
 * Which declared catch-all routes (`GET /dav/*path`) the open-work lists leave out: the ones nobody sent as spelled, once
 * the app showed a route on a concrete path beneath them (`GET /dav/a/b.txt`). No client ever requests the wildcard itself,
 * so its row would stay open for good while the concrete rows hold the work.
 * Display only: no ledger record is re-keyed or changed. An answer that shows no route (`404`, `429`, `5xx`) hides nothing,
 * because the lists drop such a concrete row, and both would be gone.
 */
import type {
  SurfaceAnswer,
  SurfaceOperationRecord,
  SurfaceProof,
} from '../../core/coverage/surface-ledger-types.ts'
import { isMountRedirect } from '../../core/url/mount-prefix.ts'
import { uniqueRouteTemplateResolverOf } from '../../core/url/route-shape.ts'
import { routeSegmentOf } from '../../core/url/route-template.ts'
import { assertNever } from './seam-contracts.ts'
import { isRedirect, placeOf } from './mounted-source-spelling.ts'

export interface CatchAllProjection {
  /** Whether `o` is an unsent catch-all whose concrete paths hold its open work. */
  readonly hides: (o: SurfaceOperationRecord) => boolean
}

export const is2xx = (status: number): boolean => status >= 200 && status < 300

/** The refusals that show an operation is there: of the sender (`401` / `403`), its input (`400` / `422`) or the method. */
const REFUSED_THERE: ReadonlySet<number> = new Set([400, 401, 403, 405, 422])

/** Whether an answer of this run shows a route there: `2xx` (a GraphQL refusal included), a redirect or a refusal. */
export const showsRoute = ({ phase, status }: SurfaceAnswer): boolean =>
  phase !== 'prior_run' && (is2xx(status) || isRedirect(status) || REFUSED_THERE.has(status))

/** Whether a verdict of this run settled something there; one left open may rest on a `5xx`, so it shows no route. */
function isSettled({ phase, verdict }: SurfaceProof): boolean {
  if (phase === 'prior_run') return false
  switch (verdict.kind) {
    case 'confirmed':
    case 'policy_sealed':
      return true
    case 'kernel_judged':
      return verdict.outcome === 'enforced_control'
    case 'host_unarmed':
      return false
    default:
      return assertNever(verdict, 'ProofSettlementState')
  }
}

/**
 * Whether a template ends in a catch-all below some literal segment. `/*` and `/:id/*path` take nearly every path of the
 * site, so one answer elsewhere says nothing of them. The ledger spells `[...path]` and `:path+` as `:id`, so of its
 * templates only the `*` / `*path` ones are told apart.
 */
export function isMatchableCatchAllTemplate(template: string): boolean {
  const segments = template.split('/').filter(Boolean)
  const tail = segments.pop()
  return (
    tail !== undefined &&
    routeSegmentOf(tail).kind === 'catch_all' &&
    segments.some(s => routeSegmentOf(s).kind === 'literal')
  )
}

/** What a catch-all is mounted under, whatever its parameter is called. */
const prefixOf = (template: string): string => template.slice(0, template.lastIndexOf('/'))

const isBare = ({ identity: { operation } }: SurfaceOperationRecord): boolean =>
  operation.dispatch === '' && operation.opId === ''

/** Source or a spec wrote the route; a browser frame or the host's own sign-in only names a path that was requested. */
const isDeclared = ({ sources }: SurfaceOperationRecord): boolean =>
  sources.some(s => s === 'source_attested' || s === 'declared_spec' || s === 'served_spec')

const isUnsentCatchAll = (o: SurfaceOperationRecord): boolean =>
  isBare(o) &&
  isDeclared(o) &&
  isMatchableCatchAllTemplate(o.identity.operation.template) &&
  [...o.answers, ...o.proofs].every(fact => fact.phase === 'prior_run')

/**
 * A concrete path counts for the one declared route a router would pick for it, with the same origin and method: `/files/health`
 * says nothing of `/files/*path` where the app declares it as a route of its own, there or below a mount.
 */
export function catchAllProjectionOf(
  records: readonly SurfaceOperationRecord[],
): CatchAllProjection {
  const hidden = new Set<SurfaceOperationRecord>()
  const byMethod = Map.groupBy(records, ({ identity: { origin, operation } }) =>
    placeOf(origin, operation.method),
  )
  for (const siblings of byMethod.values()) {
    const unsent = siblings.filter(isUnsentCatchAll)
    if (unsent.length === 0) continue
    const declared = siblings.filter(isDeclared).map(o => o.identity.operation.template)
    const routeOf = uniqueRouteTemplateResolverOf(declared)
    const reached = new Set<string>()
    for (const o of siblings) {
      if (!isBare(o) || !(o.answers.some(showsRoute) || o.proofs.some(isSettled))) continue
      const { template } = o.identity.operation
      const route = routeOf(template)
      if (route.kind !== 'unique' || !isMatchableCatchAllTemplate(route.template)) continue
      if (!declared.some(d => isMountRedirect(d, template))) reached.add(prefixOf(route.template))
    }
    for (const o of unsent) if (reached.has(prefixOf(o.identity.operation.template))) hidden.add(o)
  }
  return { hides: o => hidden.has(o) }
}
