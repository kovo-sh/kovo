import { nodeSqlite } from '../fault-apps/node-sqlite.ts'
import type { LoopbackScenario } from '../sim-loopback-scenario.ts'

/** An export proof that must release its one slot each round, scripted over a throttled, then byte-split stream. */
export const scenario: LoopbackScenario = {
  app: nodeSqlite,
  faults: [
    {
      edge: 'model',
      from: 1,
      count: 1,
      plan: { http: { kind: 'http_429', retryAfter: 'numeric', seconds: 1 } },
    },
    { edge: 'model', from: 2, count: 2, plan: { sse: { kind: 'split_frames', mode: 'utf8' } } },
  ],
}
