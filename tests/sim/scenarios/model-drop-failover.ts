import { goHttp } from '../fault-apps/go-http.ts'
import type { LoopbackScenario } from '../sim-loopback-scenario.ts'

/**
 * The lead model's first stream is reset mid-frame and the peer takes the turn over. Longer bursts run on the virtual
 * clock (`sim-loopback-model.test.ts`): the product's backoff between drops is real time here.
 */
export const scenario: LoopbackScenario = {
  app: goHttp,
  faults: [{ edge: 'model', from: 1, count: 1, plan: { sse: { kind: 'tcp_reset' } } }],
}
