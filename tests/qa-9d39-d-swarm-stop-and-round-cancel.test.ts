/**
 * QA-9D39-D (< 5s, $0): a worker's own round cancel (`roundCancelOf`) ends an
 * in-flight origin-recovery wait on its explore send even while the run signal is still live.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { BrokerCircuitOpen } from '../src/server/boundary/transport/broker-types.ts'
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import {
  createSeamSend,
  type SeamBridgeState,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { withEnv } from './helpers/with-env.ts'

const ORIGIN = 'http://127.0.0.1:9'

describe('createSeamSend: a worker round cancel aborts an origin-recovery wait', () => {
  it('the explore send settles at once on the caller signal while the run signal stays live', async () => {
    let calls = 0
    const counters = new Map<string, number>()
    const caller = new AbortController()
    const transport = async (): Promise<never> => {
      calls += 1
      // The worker is stopped while its send meets an open origin circuit.
      queueMicrotask(() => caller.abort())
      throw new BrokerCircuitOpen(ORIGIN, 'Observed 5 HTTP 502 responses within 30s.', 'unsent')
    }
    const st: SeamBridgeState = {
      runId: 'run-qa-9d39-d',
      seam: {
        hostRuntime: liveHostRuntime,
        v9Transport: transport,
        signal: new AbortController().signal,
      } as unknown as V9Option7ExecutionSeam,
      counters,
      refusals: new Map(),
      visited: new Set(),
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    }
    const restore = withEnv({ KOVO_ORIGIN_RESTART_GRACE_MS: '3000' })
    let sends: ReturnType<typeof createSeamSend>
    try {
      sends = createSeamSend(st, new Set(), () => {}, transport)
    } finally {
      restore[Symbol.dispose]()
    }
    await assert.rejects(
      sends.send('anonymous', {
        round: { kind: 'no_round', reason: 'test' },
        method: 'GET',
        url: `${ORIGIN}/x`,
        caller: {
          kind: 'swarm_worker',
          workerId: 'worker-1',
          signal: caller.signal,
          sessionEnd: new AbortController().signal,
          refusedWrites: { refusedWrite: () => assert.fail('a circuit refusal is no write') },
        },
      }),
      e => e instanceof SeamBrokerRefusal && e.error === 'BROKER_CIRCUIT_OPEN',
    )
    assert.equal(calls, 1, 'the cancelled round never re-dials')
  })
})
