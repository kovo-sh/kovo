/** The surface half of a `RootSurfaceHost` on a run that has recorded nothing, for tests of the Root's other facts. */
import type { RootSurfaceHost } from '../../src/server/engine/coding-swarm/root-surface-facts.ts'
import type { RootOrchestrationHost } from '../../src/server/engine/coding-swarm/root-orchestration.ts'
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
      untriedWrites: [],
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
  openWork: {
    untriedWritesCount: 0,
    unreadSiblingsTotal: 0,
    unreadSiblingDirCount: 0,
    unreadDirsCount: 0,
  },
  unreadSiblingDirs: [],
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
  anchoredDirs: [],
  unvisitedDirs: [],
}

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

/** A `wait_for_workers` delivery with no reports and no leads, for tests that never exercise the wait. */
export const defaultWaitForWorkersStub: RootOrchestrationHost['waitForWorkers'] = async () => ({
  text: '{}',
  reports: 0,
  openLeads: 0,
})

/**
 * `emptySurfaceHost` plus the default wait stub. Kept separate because hosts with their own `waitForWorkers` spread
 * `emptySurfaceHost()` last, so a stub inside it would silently replace theirs.
 */
export const idleSurfaceHost = (): ReturnType<typeof emptySurfaceHost> &
  Pick<RootOrchestrationHost, 'waitForWorkers'> => ({
  ...emptySurfaceHost(),
  waitForWorkers: defaultWaitForWorkersStub,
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
  authEvidence: [],
  proofs: [],
  liveExemplar: null,
  ...facts,
})
