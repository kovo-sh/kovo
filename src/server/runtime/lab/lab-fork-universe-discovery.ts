/**
 * Fork-universe discovery and pairing (`layer: runtime`, shared by `lab-fork-router.ts` and `lab-attach-fork.ts`): a
 * run's candidate live DBs (each server-engine DB expanded to its sibling databases, a listing gap failing closed), the
 * index-aligned `(live_i, fork_i)` pairs of one fork's databases, and a caller-abortable wait on shared work.
 */
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { discoverKovoLabDbConnections } from './lab-db-scope-kovo.ts'
import type { KovoLabDbScope } from './lab-db-scope-kovo.ts'
import { expandServerSiblingDatabases, unlistedGaps } from './lab-db-anchor.ts'
import { surveyDbCandidates } from './lab-db-server-candidates.ts'
import { checkUniverseTupleAligned } from './lab-fork-contracts.ts'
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
 * any gap left, or no candidate left, fails closed. A server only its app login lists (`app_login_only`) still forks: the
 * clone replaces the whole server, so a database that login cannot see is absent from the fork, never written live.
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
  const unlisted = unlistedGaps(expanded.gaps)
  if (unlisted.length === 0) return { kind: 'discovered', conns: expanded.conns }
  const reason = 'db_sibling_discovery_gap'
  const candidates = await surveyDbCandidates(found.conns, exec, signal, new Map())
  if (candidates.length === 0) return { kind: 'gaps', reason, gaps: unlisted.map(g => g.detail) }
  const conns = candidates.map(c => c.conn)
  const served = await expandServerSiblingDatabases(conns, exec, signal)
  const refused = unlistedGaps(served.gaps)
  return refused.length > 0
    ? { kind: 'gaps', reason, gaps: refused.map(g => g.detail) }
    : { kind: 'discovered', conns: served.conns }
}

/** Index-aligned `(live_i, fork_i)` pairs of one universe tuple; a tuple of another shape is a host bug and throws. */
export function forkDbPairs(
  live: LabUniverseMembers,
  forks: LabUniverseMembers,
): readonly [LabForkDbPair, ...LabForkDbPair[]] {
  checkUniverseTupleAligned(live.length, forks.length)
  const [liveHead, ...liveRest] = live
  const [forkHead, ...forkRest] = forks
  const rest = liveRest.flatMap((conn, at): LabForkDbPair[] => {
    const fork = forkRest[at]
    return fork === undefined ? [] : [{ live: conn, fork }]
  })
  return [{ live: liveHead, fork: forkHead }, ...rest]
}
