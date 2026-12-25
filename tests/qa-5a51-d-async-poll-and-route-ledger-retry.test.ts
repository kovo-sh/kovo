/**
 * QA-5A51-D (Rung 1, hermetic, `$0`): route-ledger mount-spec probe retry hygiene. A walk stopped by a broker refusal or
 * left with a transport error is `unsettled`, so its prefixes stay open and the next round resends exactly the
 * locations that never drew a response.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import {
  mountSpecProbePortOf,
  probeObservedMountSpecs,
  type MountSpecProbePort,
} from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SPEC = JSON.stringify({
  openapi: '3.0.3',
  info: { title: 'app-a', version: '1' },
  servers: [{ url: '/app-ctx/api/v1' }],
  paths: { '/items/{id}': { get: {} } },
})
const SPEC_PATH = '/app-ctx/v3/api-docs'

type Mode = 'serve' | 'refuse' | 'fail'

/**
 * A real seam scan runtime (production in-process broker) over a loopback target that 404s every location but the
 * spec, which it serves (`serve`) or answers with a socket reset (`fail`). `refuse` is fault injection on the wire
 * edge: the send throws the circuit-open refusal before any byte leaves (a real breaker needs its cooldown clock).
 */
async function ledgerHarness() {
  const sent: string[] = []
  let mode: (path: string) => Mode = () => 'serve'
  const server = createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    sent.push(path)
    if (mode(path) === 'fail') return void req.socket.destroy()
    if (path !== SPEC_PATH) return void res.writeHead(404).end('not found')
    res.writeHead(200, { 'content-type': 'application/json' }).end(SPEC)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const rt = await createSeamScanRuntime({ target })
  const counters = new Map<string, number>()
  const ledger = new SwarmRouteLedger({
    target,
    counter: (n, d = 1) => counters.set(n, (counters.get(n) ?? 0) + d),
    personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: null }],
    onAnomaly: () => {},
  })
  const live = mountSpecProbePortOf(
    { ...rt, authPaths: ['/app-ctx/api/v1/auth/login'] },
    new AbortController().signal,
  )
  let refused = 0
  const port: MountSpecProbePort = {
    ...live,
    send: async (persona, req) => {
      if (mode(new URL(req.url).pathname) === 'refuse') {
        refused += 1
        throw new SeamBrokerRefusal('BROKER_CIRCUIT_OPEN', target, null)
      }
      return live.send(persona, req)
    },
  }
  const plane = mkdtempSync(join(tmpdir(), 'qa-5a51-d-plane-'))
  return {
    target,
    ledger,
    port,
    plane,
    sent,
    refused: () => refused,
    counters,
    setMode: (m: typeof mode) => {
      mode = m
    },
    dispose: async () => {
      rmSync(plane, { recursive: true, force: true })
      await rt.dispose()
      server.closeAllConnections()
      server.close()
    },
  }
}

describe('mount-spec probe retry hygiene (unsettled walks stay open)', () => {
  it('a broker refusal leaves the prefixes open; the next round resumes and finds the spec', async t => {
    const h = await ledgerHarness()
    t.after(h.dispose)
    h.setMode(() => 'refuse')
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.equal(h.refused(), 1, 'the refusal stops the walk at its first location')
    assert.equal(h.sent.length, 0, 'a refused send leaves no byte on the wire')
    assert.equal(h.counters.get('route_ledger.mount_spec_probe_stopped.BROKER_CIRCUIT_OPEN'), 1)
    h.setMode(() => 'serve')
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.ok(h.sent.includes(SPEC_PATH), `spec location never retried: ${h.sent}`)
    assert.equal(h.counters.get('route_ledger.served_spec_documents'), 1)
  })

  it('a transport error retries only the failed location; answered locations are never resent', async t => {
    const h = await ledgerHarness()
    t.after(h.dispose)
    h.setMode(path => (path === SPEC_PATH ? 'fail' : 'serve'))
    await h.ledger.probeMountSpecs(h.port, h.plane)
    const firstRound = [...h.sent]
    assert.ok(firstRound.includes(SPEC_PATH))
    assert.equal(h.counters.get('route_ledger.mount_spec_probe_send_failed'), 1)
    assert.equal(h.counters.get('route_ledger.served_spec_documents'), undefined)
    h.setMode(() => 'serve')
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.deepEqual(h.sent.slice(firstRound.length), [SPEC_PATH])
    assert.equal(h.counters.get('route_ledger.served_spec_documents'), 1)
    const settled = h.sent.length
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.equal(h.sent.length, settled, 'a settled walk retires its prefixes')
  })

  it('probeObservedMountSpecs reports found / absent / unsettled explicitly', async t => {
    const h = await ledgerHarness()
    t.after(h.dispose)
    const scan = () => ({
      target: h.target,
      wireOrigins: new Set([new URL(h.target).origin]),
      digests: new Set<string>(),
      mountProbed: new Map<string, string>(),
      counter: () => {},
    })
    const found = await probeObservedMountSpecs(h.port, ['/app-ctx'], scan() as never)
    assert.equal(found.kind, 'found')
    h.setMode(path => (path === SPEC_PATH ? 'fail' : 'serve'))
    const failed = await probeObservedMountSpecs(h.port, ['/app-ctx'], scan() as never)
    assert.deepEqual(failed, { kind: 'unsettled', reason: 'send_failed', rows: [] })
    h.setMode(() => 'serve')
    const absent = await probeObservedMountSpecs(h.port, ['/other-ctx'], scan() as never)
    assert.deepEqual(absent, { kind: 'absent' })
  })
})
