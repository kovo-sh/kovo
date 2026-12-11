/**
 * The ONE canonical test factory for the `KovoScanRuntime['kernel']` port: every member is required, so a fake runtime
 * spreads `testKernelPort({...})` and overrides only the members its test drives. Members a test does not override fail
 * loudly when called (never a silent `confirmed: false` that could mask a wiring bug).
 *
 * Lives under `tests/` (never `src/`): no production module may import a test factory.
 */
import type { KovoScanRuntime } from '../../src/server/core/ports/kovo-scan-runtime.ts'

type KernelPort = KovoScanRuntime['kernel']

const unwired = (member: string) => (): never => {
  throw new Error(`test kernel port: ${member} is not wired in this test`)
}

export function testKernelPort(overrides: Partial<KernelPort> = {}): KernelPort {
  return {
    prove: async () => unwired('prove')(),
    listOracles: () => [],
    runProofScript: async () => unwired('runProofScript')(),
    runExploreScript: async () => unwired('runExploreScript')(),
    // An explicit no-op sink: any worker final reply posts a source lead, and these fakes have no durable board.
    postSourceLead: () => {},
    ...overrides,
  }
}
