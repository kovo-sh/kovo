/**
 * An outage of the live target explains no verdict of a proof round that ran on lab copies alone (real prove host, real
 * loopback copies): such a rejection keeps its own reason, while a round that used the live target reads
 * `infra_unavailable`.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { OriginLivenessMonitor } from '../src/server/engine/coding-swarm/origin-liveness.ts'
import {
  newRoundForkLedger,
  ranOnCopiesOnly,
  type RaceTwinReplay,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { On } from '../src/server/verify/coding-prove/prove-round-universe-machine.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0, remoteForkUniverse } from './helpers/forkable-at-s0.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'

async function app(t: TestContext) {
  const hits: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    hits.push(req.url ?? '')
    if (req.url === '/reset') return void req.socket.destroy()
    res.setHeader('content-type', 'application/json')
    res.end('{}')
  })
  return { origin, hits }
}

/** One proof of `path` while the live target is suspect: the host's verdict, and what liveness makes of it. */
async function proveDuringOutage(t: TestContext, lab: 'copies' | 'no_lab', path: string) {
  const [live, copy] = await Promise.all([app(t), app(t)])
  const copies: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => ({
        kind: 'forked',
        fork: {
          ...{ forkId: 'fork-1', origin: copy.origin, dispose: async () => {} },
          ...{ fsSentinel: { kind: 'not_armed' }, dbSnapshots: NO_FORK_DB },
          ...FRESH_FORK_POD,
          ...FORK_IDLE,
        },
      }),
    },
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    forkUniverse: lab === 'copies' ? copies : remoteForkUniverse(),
    ...{ runId: 'copy-round', targetOrigin: live.origin },
    personas: attestedPersonas([
      testProvePersona('alice', 'tenant-a'),
      testProvePersona('bob', 'tenant-b'),
    ]),
    send: async (_persona, req) => {
      const url = new URL(req.url)
      const res = await fetch(new URL(url.pathname, req.forkDial?.loopbackOrigin ?? url.origin))
      const headers = Object.fromEntries(res.headers.entries())
      return { status: res.status, headers, body: await res.text() }
    },
  })
  const monitor = new OriginLivenessMonitor({
    ...{ target: live.origin, onLost: () => {}, counter: () => {} },
    awaitRecovery: () => new Promise(() => {}),
  })
  t.after(() => monitor.dispose())
  monitor.observe({
    ...{ kind: 'broker.origin_breaker_open', runId: 'copy-round', origin: live.origin },
    ...{ from: 'live_target', statusClass: 'origin_down', consecutiveOpens: 2 },
    ...{ reason: 'refused', timestamp: 0 },
  })
  const verdict = await host.runProofScript({
    oracle: 'bola',
    script: `await kovo.user('alice').fetch('${path}')`,
  })
  assert.equal(verdict.confirmed, false)
  assert.notEqual(verdict.preflightRefused, true)
  return { live, copy, verdict, settled: monitor.classifyProve(verdict) }
}

describe('a live-target outage and the round it can explain', () => {
  for (const path of ['/ok', '/reset'])
    it(`a round wholly on a copy keeps its own verdict (${path})`, async t => {
      const r = await proveDuringOutage(t, 'copies', path)
      assert.ok(r.copy.hits.includes(path))
      assert.deepEqual(r.live.hits, [])
      assert.equal(r.settled, r.verdict)
    })

  it('a round on the live target still reads infra_unavailable', async t => {
    const r = await proveDuringOutage(t, 'no_lab', '/ok')
    assert.ok(r.live.hits.includes('/ok'))
    assert.equal(r.settled.reasonCode, 'infra_unavailable')
  })
})

describe('ranOnCopiesOnly', () => {
  const raceOf = (secondOrigin: 'live' | 'refused'): RaceTwinReplay => ({
    ...{ kind: 'replaying', secondOrigin, pass: null, runs: [], plan: null },
  })
  const scoped = (raceTwins: RaceTwinReplay, copies: number) => {
    const fork = newRoundForkLedger({ kind: 'fork_on_first_hop' })
    fork.send(On.ScopeOpened())
    fork.raceTwins = raceTwins
    for (let i = 0; i < copies; i += 1) fork.served.push(FRESH_FORK_POD.entropy)
    return ranOnCopiesOnly(fork)
  }

  it('is false for a race whose passes reach a second origin live, and for a round no copy was served to', () => {
    assert.equal(scoped(raceOf('refused'), 1), true)
    assert.equal(scoped(raceOf('live'), 1), false)
    assert.equal(scoped(raceOf('refused'), 0), false)
  })

  it('is false once a hop took the live dial', () => {
    const fork = newRoundForkLedger({ kind: 'fork_on_first_hop' })
    fork.send(On.DialedLive())
    fork.served.push(FRESH_FORK_POD.entropy)
    assert.equal(ranOnCopiesOnly(fork), false)
  })
})
