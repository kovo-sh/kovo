/**
 * Fork-universe discovery and pairing (`layer: runtime`, shared by `lab-fork-router.ts` and `lab-attach-fork.ts`): a
 * run's candidate live DBs (each server-engine DB expanded to its sibling databases, a listing gap failing closed), the
 * index-aligned `(live_i, fork_i)` pairs of one checked-out universe tuple, and a caller-abortable wait on shared work.
 */
import { assertInvariant } from '../../core/fx/assert-invariant.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { discoverKovoLabDbConnections } from './lab-db-scope-kovo.ts'
import type { KovoLabDbScope } from './lab-db-scope-kovo.ts'
import { expandServerSiblingDatabases } from './lab-db-anchor.ts'
import { surveyDbCandidates } from './lab-db-server-candidates.ts'
import type { LabForkDbPair } from './lab-fork-db-env.ts'
import type { LabUniverseMembers } from './lab-runner-types.ts'

/**
 * Why a fork's candidate live-DB set is unattestable: a container's discovery left a candidate DB undiscovered (a
 * refused `_FILE` secret, an unreachable or unresolved SQLite path, an engine-less DSN anchor: an un-frozen live DB
 * a fork could still write), or a DB server's sibling databases could not all be listed.
 */
export type LabForkDiscoveryGapReason = 'db_discovery_incomplete' | 'db_sibling_discovery_gap'

/** The run's candidate live DBs, or the discovery gaps that make the candidate set unattestable (refuse the fork). */
export type LabForkLiveDbDiscovery =
  | { readonly kind: 'discovered'; readonly conns: readonly DbConnection[] }
  | {
      readonly kind: 'gaps'
      readonly reason: LabForkDiscoveryGapReason
      readonly gaps: readonly string[]
    }

/**
 * A fork's candidate live DBs in `scope`: a booted run's own lab DBs (`kovo_lab`: every container stamped
 * `dev.kovo.run=<runId>`) or an attached stack's (`attach_origin`), each DB server expanded to its sibling
 * databases (`expandServerSiblingDatabases`); any discovery gap fails closed before any sibling listing. A listing gap
 * is a DB server's only: candidates of an app container that merely dials one are dropped (`surveyDbCandidates`), and
 * any gap left, or no candidate left, fails closed.
 * `excludeContainerIds` (host-attested bridge sidecars) are never anchored as DBs, so they leave no discovery gap.
 */
export async function discoverLabForkLiveDbs(
  exec: DbPlantExecutor,
  scope: KovoLabDbScope,
  signal: AbortSignal,
  excludeContainerIds: ReadonlySet<string> = new Set(),
): Promise<LabForkLiveDbDiscovery> {
  const found = await discoverKovoLabDbConnections(exec, scope, signal, excludeContainerIds)
  if (found.gaps.length > 0) {
    const gaps = found.gaps.map(gap => `${gap.reason}: ${gap.detail}`)
    return { kind: 'gaps', reason: 'db_discovery_incomplete', gaps }
  }
  const expanded = await expandServerSiblingDatabases(found.conns, exec, signal)
  if (expanded.gaps.length === 0) return { kind: 'discovered', conns: expanded.conns }
  const reason = 'db_sibling_discovery_gap'
  const candidates = await surveyDbCandidates(found.conns, exec, signal)
  if (candidates.length === 0) return { kind: 'gaps', reason, gaps: expanded.gaps }
  const conns = candidates.map(c => c.conn)
  const served = await expandServerSiblingDatabases(conns, exec, signal)
  return served.gaps.length > 0
    ? { kind: 'gaps', reason, gaps: served.gaps }
    : { kind: 'discovered', conns: served.conns }
}

/**
 * Index-aligned `(live_i, fork_i)` pairs of one universe tuple, or null when the tuple shapes differ (a violated host
 * invariant: the pool mints one fork member per live member).
 */
export function forkDbPairs(
  live: LabUniverseMembers,
  forks: LabUniverseMembers,
): readonly [LabForkDbPair, ...LabForkDbPair[]] | null {
  assertInvariant(live.length === forks.length, 'lab_fork.universe_tuple_aligned', {
    live: live.length,
    forks: forks.length,
  })
  if (live.length !== forks.length) return null
  const [liveHead, ...liveRest] = live
  const [forkHead, ...forkRest] = forks
  const rest: LabForkDbPair[] = []
  for (const [at, conn] of liveRest.entries()) {
    const fork = forkRest[at]
    if (fork === undefined) return null
    rest.push({ live: conn, fork })
  }
  return [{ live: liveHead, fork: forkHead }, ...rest]
}
