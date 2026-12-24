/**
 * QA-9D39-D (< 5s, $0): (1) a floor stop signaled mid-operation ends the whole floor — the half-probed operation is
 * neither tallied nor proved and no later operation is sent; (2) a worker's own round cancel (`roundCancelOf`) ends an
 * in-flight origin-recovery wait on its explore send even while the run signal is still live.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { BrokerCircuitOpen } from '../src/server/boundary/transport/broker-types.ts'
import type {
  KovoScanRuntime,
  RuntimeProveInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import {
  createSeamSend,
  type SeamBridgeState,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import {
  EXCHANGE_ID_HEADER,
  runSwarmDeterministicFloor,
  swarmFloorPersonasOf,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { withEnv } from './helpers/with-env.ts'

const ORIGIN = 'http://127.0.0.1:9'

describe('swarm floor: shouldStop() mid-operation breaks the outer ops loop', () => {
  it('no prove, no tally and no further op after the stop', async () => {
    const personas = swarmFloorPersonasOf([
      { id: 'principal_a', authenticated: true, tenant: 'principal_a', role: null },
      { id: 'principal_b', authenticated: true, tenant: 'principal_b', role: null },
      { id: 'principal_c', authenticated: true, tenant: 'principal_c', role: null },
    ])
    const sent: string[] = []
    const proves: RuntimeProveInput[] = []
    const counters = new Map<string, number>()
    let stop = false
    const rt = {
      hostRuntime: liveHostRuntime,
      broker: {
        async send(persona: string, req: { url: string }) {
          sent.push(`${persona} ${req.url}`)
          // Two personas reach the first op with distinct 2xx bodies, then the operator stops.
          if (sent.length === 2) stop = true
          return {
            status: 200,
            headers: { [EXCHANGE_ID_HEADER]: `x${sent.length}` },
            body: `{"owner":"${persona}"}`,
          }
        },
      },
      kernel: {
        async prove(input: RuntimeProveInput) {
          proves.push(input)
          return { confirmed: true, oracle: input.oracle, reasonCode: 'confirmed' }
        },
      },
      vault: {
        listTemplates: () => [
          { method: 'GET', pathTemplate: '/a' },
          { method: 'GET', pathTemplate: '/b' },
        ],
        listConcreteGets: () => [],
      },
      surface: { read: () => null },
      telemetry: {
        recordCounter: (n: string, d = 1) => counters.set(n, (counters.get(n) ?? 0) + d),
      },
    } as unknown as KovoScanRuntime
    const r = await runSwarmDeterministicFloor({
      rt,
      personas,
      target: `${ORIGIN}/`,
      ledger: {
        sends: 0,
        sends2xx: 0,
        sends403: 0,
        sendsByPersona: new Map(),
        ok2xxOps: new Set(),
        confirmedByOracle: {},
      },
      shouldStop: () => stop,
      counterPrefix: 't',
    })
    assert.equal(sent.length, 2, 'no send after the stop')
    assert.equal(proves.length, 0, 'the half-probed op is never proved')
    assert.equal(r.proveCalls, 0)
    assert.equal(r.opsProbed, 0, 'the half-probed op is never tallied')
    assert.deepEqual(r.completion, { kind: 'stopped', reason: 'operator_stop' })
    assert.equal(counters.get('t.floor.stopped'), 1)
  })
})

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
        caller: { kind: 'post_worker_adjudicator', leadId: 'lead-1', signal: caller.signal },
      }),
      e => e instanceof SeamBrokerRefusal && e.error === 'BROKER_CIRCUIT_OPEN',
    )
    assert.equal(calls, 1, 'the cancelled round never re-dials')
  })
})
