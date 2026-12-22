/**
 * QA-4F35-C (Rung 1, hermetic, `$0`): concurrent explore rounds calling `SwarmRouteLedger.probeMountSpecs` for the same
 * observed mount prefixes share ONE in-flight probe walk (zero duplicate sends, every caller awaits full settlement),
 * and a prefix retires only after the walk that probed it settles: never while in flight, never on an `unsettled` walk.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import { MountPrefixSingleFlight } from '../src/server/engine/coding-swarm/mount-prefix-single-flight.ts'
import {
  mountSpecProbePortOf,
  type MountSpecProbePort,
} from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'

const TARGET = 'http://127.0.0.1:9'
const AUTH_PATH = '/app-ctx/api/v1/auth/login'

/** A gated loopback broker: every send parks until `release()`; `failOnce` paths throw one transport error. */
function gatedBroker(failOnce: ReadonlySet<string>) {
  const sent: string[] = []
  const failed = new Set<string>()
  let open = false
  let wake: () => void = () => {}
  let gate = new Promise<void>(r => (wake = r))
  const send: MountSpecProbePort['send'] = async (_persona, req) => {
    const path = new URL(req.url).pathname
    sent.push(path)
    if (!open) await gate
    if (failOnce.has(path) && !failed.has(path)) {
      failed.add(path)
      throw new Error('ECONNRESET')
    }
    return { status: 404, headers: {}, body: 'not found' }
  }
  const release = () => {
    open = true
    wake()
    gate = Promise.resolve()
  }
  return { sent, send, release }
}

function harness(failOnce: ReadonlySet<string> = new Set()) {
  const counters = new Map<string, number>()
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter: (n, d = 1) => counters.set(n, (counters.get(n) ?? 0) + d),
    personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: null }],
    onAnomaly: () => {},
  })
  const b = gatedBroker(failOnce)
  const port = mountSpecProbePortOf(
    { broker: { send: b.send, factLogCount: () => 0 }, personas: [], authPaths: [AUTH_PATH] },
    new AbortController().signal,
  )
  const plane = mkdtempSync(join(tmpdir(), 'qa-4f35-c-plane-'))
  return { ledger, port, plane, broker: b, counters }
}

const settledFlag = (p: Promise<void>) => {
  const s = { done: false }
  void p.then(() => (s.done = true))
  return s
}

const tick = () => new Promise<void>(r => setImmediate(r))

describe('QA-4F35-C: single-flight mount-prefix spec probing', () => {
  it('concurrent rounds share one in-flight walk: zero duplicate sends, both await full settlement', async t => {
    const h = harness()
    t.after(() => rmSync(h.plane, { recursive: true, force: true }))
    const a = h.ledger.probeMountSpecs(h.port, h.plane)
    const b = h.ledger.probeMountSpecs(h.port, h.plane)
    const aDone = settledFlag(a)
    const bDone = settledFlag(b)
    await tick()
    await tick()
    assert.equal(aDone.done, false, 'first caller parked on the gated walk')
    assert.equal(bDone.done, false, 'second caller awaits the in-flight walk, never resolves early')
    assert.equal(
      h.counters.get('route_ledger.mount_spec_probe_prefixes'),
      4,
      'one walk launched, not two',
    )
    h.broker.release()
    await Promise.all([a, b])
    assert.equal(new Set(h.broker.sent).size, h.broker.sent.length, 'each path sent once')
    const sends = h.broker.sent.length
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.equal(h.broker.sent.length, sends, 'a settled walk retires its prefixes')
    assert.equal(h.counters.get('route_ledger.mount_spec_probe_prefixes'), 4)
  })

  it('a walk left unsettled by a transport error retires nothing, even with a concurrent joiner', async t => {
    const h = harness(new Set(['/app-ctx/v3/api-docs']))
    t.after(() => rmSync(h.plane, { recursive: true, force: true }))
    const a = h.ledger.probeMountSpecs(h.port, h.plane)
    const b = h.ledger.probeMountSpecs(h.port, h.plane)
    await tick()
    h.broker.release()
    await Promise.all([a, b])
    assert.equal(h.counters.get('route_ledger.mount_spec_probe_send_failed'), 1)
    assert.equal(
      h.counters.get('route_ledger.mount_spec_probe_prefixes'),
      4,
      'the joiner launched no second walk',
    )
    const sends = h.broker.sent.length
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.deepEqual(
      h.broker.sent.slice(sends),
      ['/app-ctx/v3/api-docs'],
      'only the unanswered path is retried',
    )
    assert.equal(
      h.counters.get('route_ledger.mount_spec_probe_prefixes'),
      8,
      'prefixes stayed open after unsettled',
    )
    const after = h.broker.sent.length
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.equal(h.broker.sent.length, after, 'retired once the retry walk settled')
  })
})

describe('MountPrefixSingleFlight', () => {
  it('never retires a prefix while in flight; a later caller joins instead of relaunching', async () => {
    const flights = new MountPrefixSingleFlight()
    const launched: string[][] = []
    const resolvers: Array<(s: 'settled' | 'unsettled') => void> = []
    const probe = (fresh: readonly string[]) => {
      launched.push([...fresh])
      return new Promise<'settled' | 'unsettled'>(r => resolvers.push(r))
    }
    const a = flights.run(['/a', '/a/b'], probe)
    await tick()
    const b = flights.run(['/a/b', '/c'], probe)
    await tick()
    assert.deepEqual(
      launched,
      [['/a', '/a/b'], ['/c']],
      'only the not-in-flight prefix launches a walk',
    )
    assert.equal(resolvers.length, 2)
    resolvers[0]('settled')
    await tick()
    const bDone = settledFlag(b)
    await tick()
    assert.equal(bDone.done, false, 'joiner still awaits its own fresh walk')
    resolvers[1]('unsettled')
    await Promise.all([a, b])
    const last = flights.run(['/a', '/a/b', '/c'], probe)
    await tick()
    resolvers[2]('settled')
    await last
    assert.deepEqual(
      launched.at(-1),
      ['/c'],
      'settled prefixes retired, the unsettled one reprobed',
    )
  })

  it('a failing walk propagates to every awaiting caller and leaves its prefixes open', async () => {
    const flights = new MountPrefixSingleFlight()
    let calls = 0
    const boom = async () => {
      calls++
      throw new Error('walk failed')
    }
    const a = flights.run(['/x'], boom)
    const b = flights.run(['/x'], boom)
    await assert.rejects(a, /walk failed/)
    await assert.rejects(b, /walk failed/)
    assert.equal(calls, 1)
    await assert.rejects(flights.run(['/x'], boom), /walk failed/)
    assert.equal(calls, 2, 'a failed walk never retires its prefix')
  })
})
