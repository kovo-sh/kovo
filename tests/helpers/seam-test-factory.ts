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
import type {
  CodingSwarmSeamContract,
  RunLlmBinding,
  RunRepoPort,
  TargetMode,
} from '../../src/server/engine/coding-swarm/seam-contracts.ts'
import { assertNever } from '../../src/server/engine/coding-swarm/seam-contracts.ts'
import type { V9Option7ExecutionSeam } from '../../src/server/engine/index.ts'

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
      : {}),
    browser: browser.kind === 'available' ? browser.browser : null,
    v9RepoDir: repo.kind === 'mounted' ? repo.repoRoot : null,
  }
}
