/**
 * The ONE canonical test factory for the `KovoScanRuntime['kernel']` port: every member is required, so a fake runtime
 * spreads `testKernelPort({...})` and overrides only the members its test drives. Members a test does not override fail
 * loudly when called (never a silent `confirmed: false` that could mask a wiring bug). `runExploreScript` answers a
 * failed round (`ok: false`, reason `test_kernel_port_unwired`) instead of throwing: every engine run starts the
 * host's depth-0 landing seed, which counts a failed visit and moves on, while a test that reads a Root explore round
 * still sees the unwired failure in its outcome.
 *
 * Lives under `tests/` (never `src/`): no production module may import a test factory.
 */
import { NO_AUTO_SETTLE } from '../../src/server/core/ports/explore-auto-settle.ts'
import type {
  ExploreScriptOutcome,
  KovoScanRuntime,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'

type KernelPort = KovoScanRuntime['kernel']

const unwired = (member: string) => (): never => {
  throw new Error(`test kernel port: ${member} is not wired in this test`)
}

const UNWIRED_EXPLORE_ROUND: ExploreScriptOutcome = {
  ok: false,
  exitCode: 1,
  consoleLines: [],
  notes: [],
  exchanges: [],
  browserExchanges: 0,
  autoSettle: NO_AUTO_SETTLE,
  error: {
    name: 'TestKernelPortUnwired',
    message: 'test kernel port: runExploreScript is not wired in this test',
    errorClass: 'script_error',
    reasonCode: 'test_kernel_port_unwired',
  },
}

/** The `queryRbacPremise` member of a hand-rolled fake kernel port that never serves a `--premise` query. */
export const unwiredPremiseQuery: KernelPort['queryRbacPremise'] = () =>
  unwired('queryRbacPremise')()

export function testKernelPort(overrides: Partial<KernelPort> = {}): KernelPort {
  return {
    prove: async () => unwired('prove')(),
    listOracles: () => [],
    runProofScript: async () => unwired('runProofScript')(),
    runExploreScript: async () => UNWIRED_EXPLORE_ROUND,
    // An explicit no-op sink: any worker final reply posts a source lead, and these fakes have no durable board.
    postSourceLead: () => {},
    queryRbacPremise: unwiredPremiseQuery,
    ...overrides,
  }
}
