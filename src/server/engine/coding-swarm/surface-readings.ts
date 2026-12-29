/**
 * The two full reads of the run's surface: the footer's counts and the `route-coverage.json` rows. Pure functions over
 * what `RunSurfaceAdapter` read off its own state at that moment; nothing is kept here.
 */
import type {
  RunSurfaceSnapshot,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import type { SourceDirRow } from './board-frontier.ts'
import type { UnreadSource, UnvisitedCodeGraph } from './code-graph-frontier.ts'
import type { DeclaredGraphqlRow } from './declared-graphql-surface.ts'
import { wasSent, type MethodSiblings } from './method-sibling-frontier.ts'
import type { RouteLedgerTally, SurfaceCoverage } from './surface-rows.ts'
import { unprovedOperationsOf, unprovedTallyOf } from './unproved-operations.ts'

/** One moment of the run's surface, as its owner read it. */
interface SurfaceReading {
  readonly snapshot: RunSurfaceSnapshot
  /** `null`: the run has no ready graph. */
  readonly graph: UnvisitedCodeGraph | null
  readonly siblings: MethodSiblings
  /** Declared GraphQL root fields no answered request has shown a path for yet. */
  readonly unplaced: readonly DeclaredGraphqlRow[]
}

/** The counts of `RunSurfaceAdapter.tally`. */
export function surfaceTallyOf({
  snapshot,
  graph,
  siblings,
  unplaced,
  unread,
  verbsSent,
}: SurfaceReading & {
  /** `null`: the run has no ready graph. */
  readonly unread: UnreadSource | null
  readonly verbsSent: ReadonlyMap<string, number>
}): RouteLedgerTally {
  const { operations, mounts, declaredSpecOps, unanchoredSiblingFiles } = snapshot
  const count = (is: (o: SurfaceOperationRecord) => boolean): number => operations.filter(is).length
  const unproved = unprovedTallyOf(unprovedOperationsOf(operations, mounts))
  const unreadSiblingDirs = unread?.siblingDirs ?? []
  return {
    unproved,
    discovered: count(o => o.sources.length > 0),
    wireSent: count(wasSent),
    unsent: count(o => !wasSent(o)),
    live: count(o => o.answers.some(a => a.status >= 200 && a.status < 400)),
    verbsSent: Object.fromEntries(verbsSent),
    getOnlyPaths: siblings.getOnlyPaths.length,
    unsentAllowedPaths: siblings.unsentAllowed.length,
    siblings,
    declaredSpecOps: declaredSpecOps + unplaced.length,
    unanchoredSiblingFiles: unanchoredSiblingFiles.length,
    codeGraph:
      graph === null
        ? null
        : {
            unvisitedDirs: graph.dirs.length,
            indexedDirs: graph.indexedDirs,
            unvisitedFiles: graph.files.length,
            indexedFiles: graph.indexedFiles,
          },
    openWork: {
      untriedWritesCount: unproved.rows.untriedWrites.length,
      unreadSiblingsTotal: unreadSiblingDirs.reduce((sum, d) => sum + d.unreadCount, 0),
      unreadSiblingDirCount: unreadSiblingDirs.length,
      unreadDirsCount: unread?.dirCount ?? 0,
    },
    unreadSiblingDirs,
  }
}

/** The rows of `RunSurfaceAdapter.coverage`. */
export function surfaceCoverageOf({
  snapshot,
  graph,
  siblings,
  unplaced,
  sourceDirs,
}: SurfaceReading & { readonly sourceDirs: readonly SourceDirRow[] | null }): SurfaceCoverage {
  const { operations, mounts, declaredSpecOps, unanchoredSiblingFiles } = snapshot
  const unproved = unprovedOperationsOf(operations, mounts)
  const { unsentMutating, getOnlyPaths, unsentAllowed } = siblings
  return {
    operations: operations.map(o => ({
      op: o.identity.operation.key,
      origin: o.identity.origin,
      state: wasSent(o) ? 'sent' : 'unsent',
      sources: o.sources,
      authEvidence: o.answers,
      proofs: o.proofs,
      liveExemplar: o.liveExemplar,
    })),
    mounts,
    unproved_source_routes: unproved.sourceRoutes,
    unproved_cross_persona_2xx: unproved.crossPersona2xx,
    unproved_single_persona_2xx: unproved.singlePersona2xx,
    unproved_redirect_only: unproved.redirectOnly,
    unproved_delete_beside_collection_403: unproved.deleteBesideCollection403,
    partly_judged: unproved.partlyJudged,
    open_operations: unproved.open,
    unsent_mutating_ops: unsentMutating,
    get_only_paths: getOnlyPaths,
    unsent_allowed_methods: unsentAllowed,
    declared_spec_ops: declaredSpecOps + unplaced.length,
    unplaced_graphql_operations: unplaced,
    unanchored_sibling_files: unanchoredSiblingFiles,
    unvisited_graph_dirs: graph?.dirs ?? null,
    unvisited_graph_files: graph?.files ?? null,
    source_dirs: sourceDirs,
  }
}
