/** Reads over the raw operation rows of a real `RunSurfaceAdapter` (the test's own projections, never a product one). */
import type { SurfaceDiscoverySource } from '../../src/server/core/coverage/surface-ledger-types.ts'
import type {
  RunSurfaceAdapter,
  SurfaceOperationRow,
} from '../../src/server/engine/coding-swarm/seam-surface-adapter.ts'

type Surface = Pick<RunSurfaceAdapter, 'coverage'>
type Answer = SurfaceOperationRow['authEvidence'][number]

/** Every operation something named, first-seen order, with what named it. */
export const discoveredRoutes = (
  ledger: Surface,
): { readonly op: string; readonly sources: readonly SurfaceDiscoverySource[] }[] =>
  ledger
    .coverage()
    .operations.filter(o => o.sources.length > 0)
    .map(({ op, sources }) => ({ op, sources }))

export const discoveredOps = (ledger: Surface): string[] => discoveredRoutes(ledger).map(r => r.op)

/** Every discovered operation as `[origin, op]`. */
export const placedOps = (ledger: Surface): [origin: string, op: string][] =>
  ledger
    .coverage()
    .operations.filter(o => o.sources.length > 0)
    .map(o => [o.origin, o.op])

/** Every operation a request reached, with each distinct answer it drew. */
export const sentRoutes = (
  ledger: Surface,
): {
  readonly op: string
  readonly sightings: readonly Pick<Answer, 'persona' | 'status' | 'locationTemplate'>[]
}[] =>
  ledger
    .coverage()
    .operations.filter(o => o.state !== 'unsent')
    .map(({ op, authEvidence }) => ({
      op,
      sightings: authEvidence.map(({ persona, status, locationTemplate }) => ({
        persona,
        status,
        locationTemplate,
      })),
    }))

/** Every operation the wire answered `2xx` / `3xx`: its distinct live statuses and first concrete `2xx` path. */
export const liveRoutes = (
  ledger: Surface,
): {
  readonly op: string
  readonly statuses: readonly number[]
  readonly liveExemplar: string | null
}[] =>
  ledger.coverage().operations.flatMap(({ op, authEvidence, liveExemplar }) => {
    const live = authEvidence.map(a => a.status).filter(s => s >= 200 && s < 400)
    return live.length === 0 ? [] : [{ op, statuses: [...new Set(live)], liveExemplar }]
  })

/** Every operation some persona got a `2xx` on, first-seen order. */
export const answered2xxOps = (ledger: Surface): string[] =>
  liveRoutes(ledger)
    .filter(r => r.statuses.some(s => s < 300))
    .map(r => r.op)
