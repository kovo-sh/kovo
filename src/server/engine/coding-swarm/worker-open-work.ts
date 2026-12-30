/**
 * What one sub-worker leaves open of its own, as the counts the Root reads run-wide (`OpenWorkCounts`). Its own are the
 * operations an answer on record was drawn by it, or whose handler sits in its area; the rows it claimed; the source under
 * its area; and the leads it posted or holds. Raw facts for its end notice (Harness Law 3): nothing here holds a session.
 */
import type {
  ObservedMountFact,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import type { FrontierClaim, SourceDirRow } from './board-frontier.ts'
import { dirOf } from './live-source-dirs.ts'
import { mountedSpellingsOf, placeOf } from './mounted-source-spelling.ts'
import { WHOLE_TARGET_LEASE_AREA } from './swarm-board.ts'
import { wireWorkCountsOf } from './surface-readings.ts'
import type { OpenWorkCounts, RouteLedgerTally, SurfaceWorkCounts } from './surface-rows.ts'
import { unplacedGraphqlNameOf } from './unplaced-graphql-frontier.ts'
import { openOpOf } from './unproved-operations.ts'
import type { MinimalWorkerOptions } from './worker-session-options.ts'

/** One sub-worker, as its share of the surface is told. */
export interface WorkerScope {
  readonly workerId: string
  /** The repo-relative path prefix it covers, or a label no source path sits under. */
  readonly area: string
  /** The operations, GraphQL root fields and directories it holds on the board. */
  readonly claims: readonly FrontierClaim[]
}

interface RunSurface {
  readonly tally: RouteLedgerTally
  readonly operations: readonly SurfaceOperationRecord[]
  readonly mounts: readonly ObservedMountFact[]
  readonly dirs: readonly SourceDirRow[]
}

export function workerWorkCountsOf(
  { tally, operations, mounts, dirs }: RunSurface,
  { workerId, area, claims }: WorkerScope,
): SurfaceWorkCounts {
  const claimedDirs = new Set(claims.flatMap(c => (c.kind === 'source_dir' ? [c.dir] : [])))
  const claimedFields = new Set(
    claims.flatMap(c => (c.kind === 'unplaced_graphql' ? [unplacedGraphqlNameOf(c)] : [])),
  )
  const isInArea = (path: string): boolean =>
    area === WHOLE_TARGET_LEASE_AREA || path === area || path.startsWith(`${area}/`)
  const isOwnDir = ({ dir }: { readonly dir: string }): boolean =>
    isInArea(dir) || claimedDirs.has(dir)
  const spellingsOf = mountedSpellingsOf(operations, mounts)
  const ownPlaces = new Set(
    claims.flatMap(c => (c.kind === 'operation' ? [placeOf(c.origin, c.route)] : [])),
  )
  for (const o of operations) {
    const isOwn =
      o.answers.some(a => a.phase === 'live' && a.workerId === workerId) ||
      o.handlers.some(at => isInArea(at.slice(0, at.lastIndexOf(':'))))
    if (!isOwn) continue
    for (const { key } of [o.identity.operation, ...spellingsOf(o).map(m => m.operation)])
      ownPlaces.add(placeOf(o.identity.origin, key))
  }
  const unreadSiblingDirs = tally.unreadSiblingDirs.filter(isOwnDir)
  return {
    ...wireWorkCountsOf({
      open: tally.unproved.rows.open.filter(r => ownPlaces.has(placeOf(r.origin, openOpOf(r)))),
      unsentMutating: tally.siblings.unsentMutating.filter(r =>
        ownPlaces.has(placeOf(r.origin, r.op)),
      ),
      unplacedGraphql: tally.unplacedGraphql.filter(
        r => isInArea(r.declaringFile) || claimedFields.has(unplacedGraphqlNameOf(r)),
      ),
    }),
    unreadSiblingsTotal: unreadSiblingDirs.reduce((sum, d) => sum + d.unreadCount, 0),
    unreadSiblingDirCount: unreadSiblingDirs.length,
    unreadDirsCount: dirs.filter(d => d.readFiles === 0 && d.anchoredFiles === 0 && isOwnDir(d))
      .length,
    partlyReadDirsCount: tally.partlyReadDirs.filter(dir => isOwnDir({ dir })).length,
    unreadHandlersCount: tally.unreadHandlers.filter(
      ({ path }) => isInArea(path) || claimedDirs.has(dirOf(path)),
    ).length,
  }
}

/** The session's own open work, leads included; `null` while no run surface is bound. */
export function ownOpenWorkOf({
  board: { leads },
  ledger,
  workerId,
  area,
}: Pick<MinimalWorkerOptions, 'board' | 'ledger' | 'workerId' | 'area'>): OpenWorkCounts | null {
  const claims = leads
    .frontierLeases()
    .flatMap(lease => (lease.workerId === workerId ? [lease.claim] : []))
  const surface = ledger.sourceRoutes.openWorkOf({ workerId, area, claims })
  if (surface === null) return null
  const openLeadsCount = leads
    .rows()
    .filter(({ lead, state }) =>
      state.kind === 'claimed'
        ? state.workerId === workerId
        : state.kind === 'open' && lead.workerId === workerId,
    ).length
  return { ...surface, openLeadsCount }
}
