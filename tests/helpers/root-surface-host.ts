/** The surface half of a `RootSurfaceHost` on a run that has recorded nothing, for tests of the Root's other facts. */
import type { RootSurfaceHost } from '../../src/server/engine/coding-swarm/root-surface-facts.ts'
import type { RouteCoverageFacts } from '../../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import type {
  RouteLedgerTally,
  SurfaceOperationRow,
} from '../../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { toCanonicalOrigin } from '../../src/server/core/ports/floor-and-load.ts'

export const EMPTY_TALLY: RouteLedgerTally = {
  unproved: {
    sourceRoutes: 0,
    deleteBesideCollection403: 0,
    rows: {
      sourceRoutes: [],
      crossPersona2xx: [],
      singlePersona2xx: [],
      redirectOnly: [],
      deleteBesideCollection403: [],
      partlyJudged: [],
      open: [],
    },
  },
  discovered: 0,
  wireSent: 0,
  unsent: 0,
  live: 0,
  verbsSent: {},
  getOnlyPaths: 0,
  unsentAllowedPaths: 0,
  siblings: { unsentMutating: [], getOnlyPaths: [], unsentAllowed: [], unsentForms: [] },
  declaredSpecOps: 0,
  unanchoredSiblingFiles: 0,
  codeGraph: null,
  unplacedGraphql: [],
  tracedSinks: [],
  openWork: {
    untriedWritesCount: 0,
    unsentMutatingCount: 0,
    unsettledWritesCount: 0,
    unprovedReadsCount: 0,
    unprovedRedirectsCount: 0,
    unprovedInputExecutionCount: 0,
    unprovedHeaderContractCount: 0,
    untriedInputExecutionWritesCount: 0,
    untriedHeaderContractWritesCount: 0,
    unplacedGraphqlCount: 0,
    unreadSiblingsTotal: 0,
    unreadSiblingDirCount: 0,
    unreadDirsCount: 0,
    partlyReadDirsCount: 0,
    unreadHandlersCount: 0,
  },
  unreadSiblingDirs: [],
  partlyReadDirs: [],
  unreadHandlers: [],
}

export const EMPTY_COVERAGE: RouteCoverageFacts = {
  operations: [],
  mounts: [],
  unproved_source_routes: [],
  unproved_cross_persona_2xx: [],
  unproved_single_persona_2xx: [],
  unproved_redirect_only: [],
  unproved_delete_beside_collection_403: [],
  partly_judged: [],
  open_operations: [],
  unsent_mutating_ops: [],
  get_only_paths: [],
  unsent_allowed_methods: [],
  declared_spec_ops: 0,
  unplaced_graphql_operations: [],
  unanchored_sibling_files: [],
  unvisited_graph_dirs: null,
  unvisited_graph_files: null,
  source_dirs: null,
  unread_handlers: null,
  anchoredDirs: [],
  unvisitedDirs: [],
}

/** Has no `wait_for_workers` stub on purpose: the Root is pushed worker events, so the host has no wait method. */
export const emptySurfaceHost = (): Pick<
  RootSurfaceHost,
  | 'workerLeases'
  | 'labCopy'
  | 'refusedWrites'
  | 'anchoredDirs'
  | 'liveSourceDirs'
  | 'surfaceTally'
  | 'servedLeads'
  | 'routeCoverage'
> => ({
  workerLeases: () => ({ containerless: 0, opensIn: 'sticky_workspace' }),
  labCopy: () => ({ kind: 'idle' }),
  refusedWrites: () => [],
  anchoredDirs: () => [],
  liveSourceDirs: () => ({ kind: 'black_box' }),
  surfaceTally: () => EMPTY_TALLY,
  servedLeads: () => [],
  routeCoverage: () => EMPTY_COVERAGE,
})

/** One `route-coverage.json` operation row on a fixture target, unsent unless `facts` says otherwise. */
export const surfaceRow = (
  op: string,
  facts: Partial<SurfaceOperationRow> = {},
): SurfaceOperationRow => ({
  op,
  origin: toCanonicalOrigin('http://app-a.test')!,
  state: 'unsent',
  sources: [],
  paramSlots: [],
  authEvidence: [],
  proofs: [],
  liveExemplar: null,
  ...facts,
})
