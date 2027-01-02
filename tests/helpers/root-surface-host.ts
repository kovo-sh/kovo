/** The surface half of a `RootSurfaceHost` on a run that has recorded nothing, for tests of the Root's other facts. */
import type { RootSurfaceHost } from '../../src/server/engine/coding-swarm/root-surface-facts.ts'
import type {
  OracleClassSplit,
  RouteCoverageFacts,
} from '../../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import type {
  RouteLedgerTally,
  SurfaceOperationRow,
} from '../../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { toCanonicalOrigin } from '../../src/server/core/ports/floor-and-load.ts'

/** A run that proved nothing, and the line every Root turn states it on. */
export const NO_PROVES: OracleClassSplit = { authz: 0, nonAuthz: 0 }
export const NO_PROVES_LINE = '[host facts] proves by class: authz=0, non_authz=0'

export const EMPTY_TALLY: RouteLedgerTally = {
  open: [],
  discovered: 0,
  wireSent: 0,
  probedUnserved: [],
  unsent: 0,
  live: 0,
  verbsSent: {},
  siblings: {
    unsentMutating: [],
    unsentSourceReads: [],
    getOnlyPaths: [],
    unsentAllowed: [],
    unsentForms: [],
  },
  declaredSpecOps: 0,
  unanchoredSiblingFiles: 0,
  routeFiles: [],
  unplacedGraphql: [],
  tracedSinks: [],
  openWork: {
    untriedWritesCount: 0,
    unsentMutatingCount: 0,
    unsentSourceReadsCount: 0,
    unsettledWritesCount: 0,
    unprovedReadsCount: 0,
    unprovedRedirectsCount: 0,
    unprovedInputExecutionCount: 0,
    unprovedHeaderContractCount: 0,
    unprovedCrossSiteCount: 0,
    unprovedProtocolStateCount: 0,
    unprovedDisclosureCount: 0,
    untriedInputExecutionWritesCount: 0,
    untriedHeaderContractWritesCount: 0,
    unplacedGraphqlCount: 0,
  },
}

export const EMPTY_COVERAGE: RouteCoverageFacts = {
  operations: [],
  mounts: [],
  open_operations: [],
  unsent_mutating_ops: [],
  unsent_source_reads: [],
  get_only_paths: [],
  unsent_allowed_methods: [],
  declared_spec_ops: 0,
  unplaced_graphql_operations: [],
  unanchored_sibling_files: [],
  route_files: [],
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
  workerLeases: () => ({ containerless: 0, unopened: 0 }),
  labCopy: () => ({ kind: 'idle' }),
  refusedWrites: () => [],
  anchoredDirs: () => [],
  liveSourceDirs: () => ({ kind: 'listed', dirs: new Set() }),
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
