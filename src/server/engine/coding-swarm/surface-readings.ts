/**
 * The two full reads of the run's surface: the footer's counts and the `route-coverage.json` rows. Pure functions over
 * what `RunSurfaceAdapter` read off its own state at that moment; nothing is kept here.
 */
import type {
  ObservedMountFact,
  RunSurfaceSnapshot,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import type { SourceDirRow } from './board-frontier.ts'
import type { UnreadSource, UnvisitedCodeGraph } from './code-graph-frontier.ts'
import type { DeclaredGraphqlRow } from './declared-graphql-surface.ts'
import { dirOf } from './live-source-dirs.ts'
import { wasSent, type MethodSiblings } from './method-sibling-frontier.ts'
import { mountedSpellingsOf, placeOf } from './mounted-source-spelling.ts'
import { declaredNamesReader, type ParamFrontier } from './param-frontier.ts'
import type {
  RouteLedgerTally,
  SurfaceCoverage,
  SurfaceWorkCounts,
  UnreadHandlerRow,
} from './surface-rows.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import {
  is2xx,
  openActedOf,
  openRedirectedOf,
  openServedOf,
  unprovedOperationsOf,
  unprovedTallyOf,
  untriedWritesOf,
  type AskedProofFamily,
  type OpenOperationRow,
} from './unproved-operations.ts'

/** One moment of the run's surface, as its owner read it. */
interface SurfaceReading {
  readonly snapshot: RunSurfaceSnapshot
  readonly params: ParamFrontier
  /** `null`: the run has no ready graph. */
  readonly graph: UnvisitedCodeGraph | null
  readonly siblings: MethodSiblings
  /** Every persona id of the run. */
  readonly personas: readonly string[]
  /** Declared GraphQL root fields no answered request has shown a path for yet. */
  readonly unplaced: readonly DeclaredGraphqlRow[]
}

/**
 * The distinct operations this run saw answered `2xx`, by the directory of a handler registered for them. A route the
 * source spells without its mount counts by the mounted operation that answered, so both spellings are one.
 */
function servedByDir(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
): ReadonlyMap<string, ReadonlySet<string>> {
  const spellingsOf = mountedSpellingsOf(operations, mounts)
  const served = new Map<string, Set<string>>()
  for (const o of operations) {
    if (o.handlers.length === 0) continue
    const answered = [o, ...spellingsOf(o).flatMap(m => m.record ?? [])]
      .filter(r => r.answers.some(a => a.phase !== 'prior_run' && is2xx(a.status)))
      .map(r => placeOf(r.identity.origin, r.identity.operation.key))
    if (answered.length === 0) continue
    // `dirOf` drops the last path segment, and the `:line` with it.
    for (const dir of new Set(o.handlers.map(dirOf)))
      served.set(dir, new Set([...(served.get(dir) ?? []), ...answered]))
  }
  return served
}

/** The rows the wire and spec half of the open-work counts stand for. */
export interface OpenWireRows {
  /** `UnprovedOperations.open`: each family's counts are read off it, whatever another family's verdict was. */
  readonly open: readonly OpenOperationRow[]
  readonly unsentMutating: MethodSiblings['unsentMutating']
  readonly unplacedGraphql: readonly DeclaredGraphqlRow[]
}

type SourceCountKey =
  | 'unreadSiblingsTotal'
  | 'unreadSiblingDirCount'
  | 'unreadDirsCount'
  | 'partlyReadDirsCount'
  | 'unreadHandlersCount'

export function wireWorkCountsOf(r: OpenWireRows): Omit<SurfaceWorkCounts, SourceCountKey> {
  const served = openServedOf(r.open)
  const redirected = openRedirectedOf(r.open)
  const untried = untriedWritesOf(r.open)
  const owing = (rows: readonly OpenOperationRow[], family: AskedProofFamily) =>
    rows.filter(row => row.outstandingProofFamilies.includes(family))
  const untriedCount = (family: AskedProofFamily): number =>
    untried.filter(row => row.untriedProofFamilies.includes(family)).length
  const access = owing(served, 'authz')
  const writes = access.filter(row => isStateChangingMethod(row.method)).length
  return {
    untriedWritesCount: untriedCount('authz'),
    unsentMutatingCount: r.unsentMutating.length,
    unsettledWritesCount: writes,
    unprovedReadsCount: access.length - writes,
    unprovedRedirectsCount: owing(redirected, 'authz').length,
    unprovedInputExecutionCount: owing(openActedOf(r.open), 'input_execution').length,
    // An open redirect answers `3xx` and never `2xx`: the `Location` is the header to prove.
    unprovedHeaderContractCount: owing([...served, ...redirected], 'header_contract').length,
    untriedInputExecutionWritesCount: untriedCount('input_execution'),
    untriedHeaderContractWritesCount: untriedCount('header_contract'),
    unplacedGraphqlCount: r.unplacedGraphql.length,
  }
}

/** The counts of `RunSurfaceAdapter.tally`. */
export function surfaceTallyOf({
  snapshot,
  params,
  graph,
  siblings,
  personas,
  unplaced,
  unread,
  verbsSent,
  tracedSinks,
}: SurfaceReading & {
  readonly tracedSinks: RouteLedgerTally['tracedSinks']
  /** `null`: the run has no ready graph. */
  readonly unread: UnreadSource | null
  readonly verbsSent: ReadonlyMap<string, number>
}): RouteLedgerTally {
  const { operations, mounts, declaredSpecOps, unanchoredSiblingFiles } = snapshot
  const count = (is: (o: SurfaceOperationRecord) => boolean): number => operations.filter(is).length
  const unproved = unprovedTallyOf(unprovedOperationsOf(operations, mounts, params, personas))
  const siblingDirs = unread?.siblingDirs ?? []
  const served = siblingDirs.length === 0 ? null : servedByDir(operations, mounts)
  const unreadSiblingDirs = siblingDirs.map(d => ({
    ...d,
    served2xxRoutes: served?.get(d.dir)?.size ?? 0,
  }))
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
    unplacedGraphql: unplaced,
    tracedSinks,
    openWork: {
      ...wireWorkCountsOf({
        open: unproved.rows.open,
        unsentMutating: siblings.unsentMutating,
        unplacedGraphql: unplaced,
      }),
      unreadSiblingsTotal: unreadSiblingDirs.reduce((sum, d) => sum + d.unreadCount, 0),
      unreadSiblingDirCount: unreadSiblingDirs.length,
      unreadDirsCount: unread?.dirCount ?? 0,
      partlyReadDirsCount: unread?.partlyReadDirs.length ?? 0,
      unreadHandlersCount: unread?.handlers.length ?? 0,
    },
    unreadSiblingDirs,
    partlyReadDirs: unread?.partlyReadDirs ?? [],
    unreadHandlers: unread?.handlers ?? [],
  }
}

/** The rows of `RunSurfaceAdapter.coverage`. */
export function surfaceCoverageOf({
  snapshot,
  params,
  graph,
  siblings,
  personas,
  unplaced,
  sourceDirs,
  unreadHandlers,
}: SurfaceReading & {
  readonly sourceDirs: readonly SourceDirRow[] | null
  readonly unreadHandlers: readonly UnreadHandlerRow[] | null
}): SurfaceCoverage {
  const { operations, mounts, declaredSpecOps, unanchoredSiblingFiles } = snapshot
  const unproved = unprovedOperationsOf(operations, mounts, params, personas)
  const { unsentMutating, getOnlyPaths, unsentAllowed } = siblings
  const declaredNamesOf = declaredNamesReader(operations)
  return {
    operations: operations.map(o => ({
      op: o.identity.operation.key,
      origin: o.identity.origin,
      state: wasSent(o) ? 'sent' : 'unsent',
      sources: o.sources,
      paramSlots: o.paramSlots,
      authEvidence: o.answers,
      proofs: declaredNamesOf(o).proofs,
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
    unread_handlers: unreadHandlers,
  }
}
