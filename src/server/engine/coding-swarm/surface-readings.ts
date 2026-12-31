/**
 * The two full reads of the run's surface: the footer's counts and the `route-coverage.json` rows. Pure functions over
 * what `RunSurfaceAdapter` read off its own state at that moment; nothing is kept here.
 */
import {
  isServedAnswer,
  type RunSurfaceSnapshot,
  type SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import type { DeclaredGraphqlRow } from './declared-graphql-surface.ts'
import { wasSent, type MethodSiblings } from './method-sibling-frontier.ts'
import { declaredNamesReader, type ParamFrontier } from './param-frontier.ts'
import { fileOfAnchor, type SourceReadRanges } from './source-read-ranges.ts'
import type {
  RouteFileRow,
  RouteLedgerTally,
  SurfaceCoverage,
  SurfaceWorkCounts,
} from './surface-rows.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import {
  openActedOf,
  openOperationsOf,
  openRedirectedOf,
  openServedOf,
  untriedWritesOf,
  type AskedProofFamily,
  type OpenOperationRow,
} from './unproved-operations.ts'

/** One moment of the run's surface, as its owner read it. */
interface SurfaceReading {
  readonly snapshot: RunSurfaceSnapshot
  readonly params: ParamFrontier
  readonly siblings: MethodSiblings
  /** Every persona id of the run. */
  readonly personas: readonly string[]
  /** Declared GraphQL root fields no answered request has shown a path for yet. */
  readonly unplaced: readonly DeclaredGraphqlRow[]
  readonly sourceReads: SourceReadRanges
}

/** Each file a registered route is anchored in: its distinct operations and the lines served, by path. */
function routeFilesOf(
  operations: readonly SurfaceOperationRecord[],
  reads: SourceReadRanges,
): RouteFileRow[] {
  const registered = new Map<string, number>()
  for (const { handlers } of operations)
    for (const file of new Set(handlers.map(fileOfAnchor)))
      registered.set(file, (registered.get(file) ?? 0) + 1)
  return [...registered]
    .map(([path, registeredOperations]) => ({ path, registeredOperations, read: reads.of(path) }))
    .sort((a, b) => (a.path < b.path ? -1 : 1))
}

/** The rows the open-work counts stand for. */
interface OpenWireRows {
  /** `openOperationsOf`: each family's counts are read off it, whatever another family's verdict was. */
  readonly open: readonly OpenOperationRow[]
  readonly unsentMutating: MethodSiblings['unsentMutating']
  readonly unsentSourceReads: MethodSiblings['unsentSourceReads']
  readonly unplacedGraphql: readonly DeclaredGraphqlRow[]
}

function openWorkCountsOf(r: OpenWireRows): SurfaceWorkCounts {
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
    unsentSourceReadsCount: r.unsentSourceReads.length,
    unsettledWritesCount: writes,
    unprovedReadsCount: access.length - writes,
    unprovedRedirectsCount: owing(redirected, 'authz').length,
    unprovedInputExecutionCount: owing(openActedOf(r.open), 'input_execution').length,
    // An open redirect answers `3xx` and never `2xx`: the `Location` is the header to prove.
    unprovedHeaderContractCount: owing([...served, ...redirected], 'header_contract').length,
    // Asked on the answer that issued the credential alone, so every row that owes one was answered.
    unprovedCrossSiteCount: owing(r.open, 'cross_site').length,
    unprovedProtocolStateCount: owing(r.open, 'protocol_state').length,
    untriedInputExecutionWritesCount: untriedCount('input_execution'),
    untriedHeaderContractWritesCount: untriedCount('header_contract'),
    unplacedGraphqlCount: r.unplacedGraphql.length,
  }
}

/** The counts of `RunSurfaceAdapter.tally`. */
export function surfaceTallyOf({
  snapshot,
  params,
  siblings,
  personas,
  unplaced,
  sourceReads,
  verbsSent,
  tracedSinks,
}: SurfaceReading & {
  readonly tracedSinks: RouteLedgerTally['tracedSinks']
  readonly verbsSent: ReadonlyMap<string, number>
}): RouteLedgerTally {
  const { operations, mounts, declaredSpecOps, unanchoredSiblingFiles } = snapshot
  const count = (is: (o: SurfaceOperationRecord) => boolean): number => operations.filter(is).length
  const open = openOperationsOf(operations, mounts, params, personas)
  return {
    open,
    discovered: count(o => o.sources.length > 0),
    wireSent: count(wasSent),
    unsent: count(o => !wasSent(o)),
    live: count(o => o.answers.some(a => isServedAnswer(a) || (a.status >= 300 && a.status < 400))),
    verbsSent: Object.fromEntries(verbsSent),
    getOnlyPaths: siblings.getOnlyPaths.length,
    unsentAllowedPaths: siblings.unsentAllowed.length,
    siblings,
    declaredSpecOps: declaredSpecOps + unplaced.length,
    unanchoredSiblingFiles: unanchoredSiblingFiles.length,
    routeFiles: routeFilesOf(operations, sourceReads),
    unplacedGraphql: unplaced,
    tracedSinks,
    openWork: openWorkCountsOf({
      open,
      unsentMutating: siblings.unsentMutating,
      unsentSourceReads: siblings.unsentSourceReads,
      unplacedGraphql: unplaced,
    }),
  }
}

/** The rows of `RunSurfaceAdapter.coverage`. */
export function surfaceCoverageOf({
  snapshot,
  params,
  siblings,
  personas,
  unplaced,
  sourceReads,
}: SurfaceReading): SurfaceCoverage {
  const { operations, mounts, declaredSpecOps, unanchoredSiblingFiles } = snapshot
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
    open_operations: openOperationsOf(operations, mounts, params, personas),
    unsent_mutating_ops: unsentMutating,
    get_only_paths: getOnlyPaths,
    unsent_allowed_methods: unsentAllowed,
    declared_spec_ops: declaredSpecOps + unplaced.length,
    unplaced_graphql_operations: unplaced,
    unanchored_sibling_files: unanchoredSiblingFiles,
    route_files: routeFilesOf(operations, sourceReads),
  }
}
