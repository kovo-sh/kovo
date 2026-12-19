/**
 * Phase-0 `Phase0OriginReachability` (< 5s, $0): the host acts ONLY on `transport_dead` (no HTTP response on any
 * sampled path). 401 / 403 roots, uniform edge walls and 52x origin-down answers stay `reachable` with their raw wire
 * samples: they stay in the active-discovery hand-off, never seed the v9 breaker and never trip the `$0` preflight.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import { OriginBudgetBreaker } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import {
  classifyOriginLiveness,
  phase0TransportDeadReason,
  type Phase0LivenessSample,
} from '../src/server/discovery/providers/phase0/edge-wall.ts'
import {
  seedV9BreakerFromTransportDeadOrigins,
  v9TransportDeadOrigins,
  type V9PriorQuarantine,
} from '../src/server/engine/live-seam-helpers.ts'
import { classifyPreflightTargetHealth } from '../src/server/orchestration/preflight-target-health.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://app.example.test'
const PATHS = ['/', '/n1', '/n1/n2'] as const

const answered = (status: number, body = 'same'): Phase0LivenessSample[] =>
  PATHS.map(path => ({ kind: 'response', path, status, finalOrigin: ORIGIN, bodySha256: body }))
const failed = (errorName: string): Phase0LivenessSample[] =>
  PATHS.map(path => ({ kind: 'transport_error', path, errorName }))

describe('classifyOriginLiveness: reachability is the host-acted fact', () => {
  for (const status of [401, 403, 407]) {
    test(`a uniform ${status} root is reachable with its raw samples (legacy edge wall only)`, () => {
      const v = classifyOriginLiveness(ORIGIN, answered(status), PATHS.length)
      assert.equal(v.kind, 'edge_wall')
      assert.equal(v.reachability.kind, 'reachable')
      assert.deepEqual(
        v.reachability.samples.map(s => s.status),
        [status, status, status],
      )
    })
  }

  test('an all-52x origin answered: reachable, and its legacy code is never a transport-dead code', () => {
    const v = classifyOriginLiveness(ORIGIN, answered(502), PATHS.length)
    assert.equal(v.reachability.kind, 'reachable')
    assert.deepEqual(v.kind === 'dead' && v.reason, 'origin_down_http_502')
    const mixed = [...answered(503).slice(0, 2), failed('TimeoutError')[2]!]
    const m = classifyOriginLiveness(ORIGIN, mixed, PATHS.length)
    assert.equal(m.reachability.kind, 'reachable')
    assert.deepEqual(m.kind === 'dead' && m.reason, 'origin_down_http_503')
    assert.equal(m.kind === 'dead' && phase0TransportDeadReason(m.reason), null)
  })

  for (const errorName of ['TimeoutError', 'Error', 'TypeError']) {
    test(`TCP / DNS / timeout failures on every path are transport_dead (${errorName})`, () => {
      const v = classifyOriginLiveness(ORIGIN, failed(errorName), PATHS.length)
      assert.equal(v.reachability.kind, 'transport_dead')
      assert.equal(v.kind === 'dead' && v.reason, `transport_error:${errorName}`)
      assert.equal(
        v.reachability.kind === 'transport_dead' && v.reachability.reason,
        `transport_error:${errorName}`,
      )
    })
  }

  test('too few distinct sampled paths never yield a transport_dead verdict', () => {
    const v = classifyOriginLiveness(ORIGIN, failed('TimeoutError').slice(0, 2), PATHS.length)
    assert.deepEqual(v.reachability, { kind: 'reachable', samples: [] })
  })

  test('phase0TransportDeadReason reads only the minted transport code', () => {
    assert.equal(
      phase0TransportDeadReason('transport_error:TimeoutError'),
      'transport_error:TimeoutError',
    )
    assert.equal(phase0TransportDeadReason('origin_down_http_502'), null)
    assert.equal(phase0TransportDeadReason('edge_wall_identical_body_http_401'), null)
    assert.equal(phase0TransportDeadReason('transport_error:'), null)
  })
})

const TARPIT = 'https://tarpit.example.test'
const REFUSED = 'https://refused.example.test'
const WALLED = 'https://walled.example.test'
const DOWN = 'https://down.example.test'

const PRIOR: readonly V9PriorQuarantine[] = [
  {
    origin: TARPIT,
    source: 'phase0_dead_host',
    cause: 'transport_timeout',
    detail: 'transport_error:TimeoutError',
  },
  {
    origin: REFUSED,
    source: 'phase0_dead_host',
    cause: 'fast_fail',
    detail: 'transport_error:Error',
  },
  {
    origin: WALLED,
    source: 'phase0_edge_protected',
    cause: 'edge_protected',
    detail: 'edge_wall_identical_body_http_401',
  },
  { origin: DOWN, source: 'phase0_dead_host', cause: 'fast_fail', detail: 'origin_down_http_502' },
  {
    origin: WALLED,
    source: 'telemetry_401_wall',
    cause: 'edge_protected',
    detail: 'transport_error:Spoofed',
  },
]

describe('v9 breaker seeding from transport_dead origins only', () => {
  test('the projection keeps only phase0_dead_host rows with a transport code', () => {
    assert.deepEqual(
      v9TransportDeadOrigins(PRIOR).map(d => [d.origin, d.cause, d.reason]),
      [
        [TARPIT, 'transport_timeout', 'transport_error:TimeoutError'],
        [REFUSED, 'fast_fail', 'transport_error:Error'],
      ],
    )
  })

  test('only the transport_dead tarpit pre-trips; 401 walls, 52x and refused origins stay probeable', () => {
    const approved = [TARPIT, REFUSED, WALLED, DOWN]
    const breaker = new OriginBudgetBreaker()
    const events: string[] = []
    seedV9BreakerFromTransportDeadOrigins(
      breaker,
      v9TransportDeadOrigins(PRIOR),
      approved,
      (_m, d) => events.push(String(d.origin)),
    )
    assert.deepEqual(events, [TARPIT])
    for (const o of [REFUSED, WALLED, DOWN]) assert.equal(breaker.check(o).quarantined, false, o)
    assert.equal(breaker.check(TARPIT).quarantined, true)

    const direct = new OriginBudgetBreaker()
    seedV9BreakerFromTransportDeadOrigins(direct, v9TransportDeadOrigins(PRIOR), [REFUSED], () => {
      throw new Error('an out-of-scope tarpit never emits')
    })
    assert.equal(direct.check(TARPIT).quarantined, false)
  })
})

describe('$0 preflight refuses only an all-transport_dead target', () => {
  test('an all-52x or 401-walled target is healthy; an all-refused target is unreachable', () => {
    assert.equal(classifyPreflightTargetHealth([DOWN], PRIOR).kind, 'healthy')
    assert.equal(classifyPreflightTargetHealth([WALLED], PRIOR).kind, 'healthy')
    assert.equal(classifyPreflightTargetHealth([DOWN, REFUSED], PRIOR).kind, 'healthy')
    const refused = classifyPreflightTargetHealth([REFUSED, TARPIT], PRIOR)
    assert.equal(refused.kind, 'origin_unreachable')
    assert.deepEqual(refused.kind === 'origin_unreachable' && refused.origins, [
      { origin: REFUSED, detail: 'transport_error:Error' },
      { origin: TARPIT, detail: 'transport_error:TimeoutError' },
    ])
  })
})

type Handler = (req: IncomingMessage, res: ServerResponse) => void

async function serve(t: TestContext, handler: Handler): Promise<string> {
  const server = createServer(handler)
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

async function closedOrigin(): Promise<string> {
  const server = createServer()
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  await new Promise<void>(resolve => server.close(() => resolve()))
  return `http://127.0.0.1:${port}`
}

describe('runPhase0Recon loopback: the active-discovery hand-off excludes only transport_dead', () => {
  test('401 and 502 roots stay in the hand-off; a refused origin leaves it', async t => {
    using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const walled = await serve(t, (_req, res) => res.writeHead(401).end('denied'))
    const down = await serve(t, (_req, res) => res.writeHead(502).end('bad gateway'))
    const refused = await closedOrigin()
    const origins = [walled, down, refused]
    const { storage } = makeStore(t, 'phase0-reachability-db-')
    const setup = await setupApprovedRun(storage, { seeds: origins, tier: 1 })
    t.after(() => runAllRunDisposers(setup.runId))
    const allowed = new Set(origins)
    const grant = {
      runId: setup.runId,
      scopeRevision: 1,
      tier: 1,
      allowLocalLab: true,
      origin: walled,
      maxRpsPerOrigin: 1000,
      canRead: (o: string) => allowed.has(o),
      canWrite: () => false,
      canUseAuth: () => false,
      audit: () => undefined,
    } as unknown as Grant
    const result = await runPhase0Recon({
      storage,
      runId: setup.runId,
      scopeRevision: setup.run.scopeRevision,
      tier: 1,
      origins,
      reposDir: undefined,
      broker: new RequestBroker({ rejectUnauthorized: false }),
      browser: null,
      personas: [],
      assignmentId: 'asg-phase0-reachability',
      grant,
      signal: AbortSignal.timeout(4_000),
      budgetRequests: 400,
      requestTimeoutMs: 1_000,
      onExchange: () => 'ex',
    })
    assert.deepEqual([...result.activeDiscovery.liveOrigins].sort(), [walled, down].sort())
    assert.deepEqual(
      result.skippedDeadHosts
        .map(d => [d.origin, phase0TransportDeadReason(d.reason) !== null])
        .sort(),
      [
        [down, false],
        [refused, true],
      ].sort(),
    )
  })
})
