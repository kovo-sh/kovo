/**
 * The ONE canonical test factory for the coding-swarm required seam ADTs (`seam-contracts.ts`, Council #43 W0-06).
 *
 * Every default is an explicit, legal variant (`unbounded_test` horizon, `blackbox` target, `unit_test`-unavailable
 * browser, `live` LLM) and the defaults object is typed against the full contract with no spread, so adding a new
 * required seam member breaks compilation HERE — once — instead of silently falling back across test files. The repo
 * port is derived from the target mode, so a test cannot build a white-box target over an absent repo (or vice versa).
 *
 * Lives under `tests/` (never `src/`): no production module may import a test factory.
 */
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import type {
  CodingSwarmSeamContract,
  RunLlmBinding,
  RunRepoPort,
  TargetMode,
} from '../../src/server/engine/coding-swarm/seam-contracts.ts'
import { assertNever } from '../../src/server/engine/coding-swarm/seam-contracts.ts'
import type { SeamBridgeState } from '../../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { V9Option7ExecutionSeam, V9Option7StorageSeam } from '../../src/server/engine/index.ts'

/** The `frontierStore` member of a seam whose test reads no checkpoint. */
export const NO_FRONTIER_STORE: V9Option7ExecutionSeam['frontierStore'] = {
  kind: 'unbound',
  reason: 'unit_test',
}

/** The `getMetrics` member of a seam whose test meters nothing (a run that spent and sent nothing). */
export const ZERO_SEAM_METRICS: V9Option7ExecutionSeam['getMetrics'] = () => ({
  probesSent: 0,
  costUsd: 0,
  tokens: 0,
  confirmedPersisted: 0,
  elapsedMs: 0,
  terminationReason: 'completed',
})

/** The run controls and callbacks of a seam whose test drives none of them (spread first; override what it reads). */
export const NO_SEAM_RUN_CONTROLS: Pick<
  V9Option7ExecutionSeam,
  'deadlineMs' | 'signal' | 'onEvent' | 'onTurn' | 'onComplete' | 'onError'
> = {
  deadlineMs: null,
  signal: null,
  onEvent: null,
  onTurn: null,
  onComplete: null,
  onError: null,
}

export const TEST_LIVE_BASE_URL = 'http://127.0.0.1:9'

export interface TestCodingSwarmSeam extends CodingSwarmSeamContract {
  readonly llm: RunLlmBinding
}

export type TestCodingSwarmSeamOverrides = Partial<Omit<TestCodingSwarmSeam, 'repo'>>

function repoFor(mode: TargetMode): RunRepoPort {
  switch (mode.kind) {
    case 'whitebox':
    case 'hybrid':
      return { kind: 'mounted', repoRoot: mode.repoRoot, containerPath: '/repos' }
    case 'blackbox':
      return { kind: 'absent_blackbox' }
    default:
      return assertNever(mode, 'TargetMode')
  }
}

export function createTestCodingSwarmSeam(
  overrides: TestCodingSwarmSeamOverrides = {},
): TestCodingSwarmSeam {
  const targetMode: TargetMode = overrides.targetMode ?? {
    kind: 'blackbox',
    liveBaseUrl: TEST_LIVE_BASE_URL,
  }
  const seam: TestCodingSwarmSeam = {
    horizon: overrides.horizon ?? { kind: 'unbounded_test', reason: 'unit_test' },
    targetMode,
    browser: overrides.browser ?? { kind: 'unavailable', reason: 'unit_test' },
    repo: repoFor(targetMode),
    llm: overrides.llm ?? { kind: 'live' },
  }
  return seam
}

/** The live-seam fields a contract projects from (`resolveCodingSwarmSeamContract`'s input). */
export function seamFieldsFor(
  contract: CodingSwarmSeamContract,
): Pick<V9Option7ExecutionSeam, 'deadlineMs' | 'signal' | 'browser' | 'v9RepoDir'> {
  const { horizon, browser, repo } = contract
  return {
    ...(horizon.kind === 'bounded'
      ? { deadlineMs: horizon.deadlineMs, signal: horizon.signal }
      : { deadlineMs: null, signal: null }),
    browser: browser.kind === 'available' ? browser.browser : null,
    v9RepoDir: repo.kind === 'mounted' ? repo.repoRoot : null,
  }
}

/** A run storage seam that records no events and reads every run as approved for no persona. */
export const INERT_TEST_SEAM_STORAGE: V9Option7StorageSeam = {
  event: () => undefined,
  run: id => ({ id, approvedPersonaIds: [] }),
}

/**
 * The ONE canonical typed test `V9Option7ExecutionSeam`: every required member is an explicit, legal binding (an
 * inert storage seam, no browser / cross-site reads, a refusing adjudicator egress, `unavailable` lab ports), so a
 * test overrides exactly the members its subject reads and never forges a partial seam through `unknown`. Adding a
 * required seam member breaks compilation HERE, once.
 */
export function createTestExecutionSeam(
  overrides: Partial<V9Option7ExecutionSeam> = {},
): V9Option7ExecutionSeam {
  const defaults: V9Option7ExecutionSeam = {
    ...NO_SEAM_RUN_CONTROLS,
    storage: INERT_TEST_SEAM_STORAGE,
    hostRuntime: liveHostRuntime,
    frontierStore: NO_FRONTIER_STORE,
    getMetrics: ZERO_SEAM_METRICS,
    browser: null,
    v9CrossOriginRead: null,
    v9CrossSiteOrigin: null,
    hostPassiveIntrospect: { kind: 'unavailable' },
    v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
    v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
    v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
    v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
    v9LabCopy: { state: () => ({ kind: 'idle' }) },
    v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
    v9FsSentinel: { kind: 'host_local_tmp', reason: 'test_loopback_fixture' },
  }
  return { ...defaults, ...overrides }
}

/** The seam bridge's run-scoped state (`SeamBridgeState`) over `seam`, counting every bump into `counters`. */
export function createTestSeamBridgeState(
  runId: string,
  seam: V9Option7ExecutionSeam,
  counters: Map<string, number> = new Map(),
): SeamBridgeState {
  return {
    runId,
    seam,
    counters,
    refusals: new Map(),
    visited: new Set(),
    bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  }
}
