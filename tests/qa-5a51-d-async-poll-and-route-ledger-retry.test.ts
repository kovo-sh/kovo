/**
 * QA-5A51-D (Rung 1, hermetic, `$0`): read-once / retry hygiene siblings of the patch-retest OOB drain fix.
 *
 * 1. Patch retest async poll records: a converged poll_convergence edge is timed by the trigger hop's recorded exchange
 *    and this hop's real `2xx` read, never by the host clock; an edge whose trigger carries no host timestamp fails
 *    closed as `inconclusive` (`ASYNC_POLL_UNATTESTED`) instead of minting a signed record from invented times.
 * 2. Route-ledger mount-spec probing: a walk stopped by a broker refusal or left with a transport error is `unsettled`,
 *    so its prefixes stay open and the next round resends exactly the locations that never drew a response.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type {
  CausalEdgeBinding,
  CompositeProofReceipt,
  HopReceipt,
  HostSignedTranscript,
} from '../src/server/composite-receipt.ts'
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import {
  mountSpecProbePortOf,
  probeObservedMountSpecs,
  type MountSpecProbePort,
} from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import '../src/server/remediation/patch-workflow.ts'
import { replayBrokerCompositeHop } from '../src/server/remediation/patch-workflow-generate.ts'
import { createBrokerReplayRunnerState } from '../src/server/remediation/patch-workflow-replay-state.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

// ---- 1. patch retest async poll records ----

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** Loopback job API: `GET /jobs/42` answers `{"state":"done"}` with the status the current case scripts. */
const jobRequests: string[] = []
let jobStatus = 200
const jobServer = createServer((req, res) => {
  jobRequests.push(`${req.method} ${req.url}`)
  res.writeHead(jobStatus, { 'content-type': 'application/json' }).end('{"state":"done"}')
})
jobServer.listen(0, '127.0.0.1')
await once(jobServer, 'listening')
after(() => {
  jobServer.closeAllConnections()
  jobServer.close()
})
const origin = `http://127.0.0.1:${(jobServer.address() as AddressInfo).port}`
const grant = {
  origin,
  tier: 2,
  allowLocalLab: true,
  canRead: (o: string) => o === origin,
  audit: () => {},
  personas: new Map(),
} as unknown as Grant

const pollHop = {
  hopId: 'hop-poll',
  surface: 'http',
  target: { origin, method: 'GET', pathAndQuery: '/jobs/42' },
  exchangeIds: [],
  oobEventIds: [],
  browserTraceIds: [],
  consumedCapabilities: [],
  emittedCapabilities: [],
} as unknown as HopReceipt

const pollEdge = {
  kind: 'async_pivot_binding',
  fromHopId: 'hop-trigger',
  toHopId: 'hop-poll',
  correlationId: 'corr-42',
  channel: 'poll_convergence',
  pollRecordId: 'poll-orig',
} as unknown as CausalEdgeBinding

const receipt = {
  chainId: 'chain-qa-5a51-d',
  hops: [pollHop],
  causalEdges: [pollEdge],
  terminalImpact: { terminalHopId: 'hop-poll', preChainControlExchangeIds: [] },
} as unknown as CompositeProofReceipt

async function replayPollHop(status: number, triggerTs: number | undefined) {
  jobStatus = status
  const broker = new SealedRunBroker({})
  let clock = 1_800_000_000_000
  const s = createBrokerReplayRunnerState(
    { broker, grant, runId: 'run-qa-5a51-d' },
    'proof-signing-key',
    () => (clock += 1000),
  )
  const trigger = {
    exchangeId: 'ex-trigger',
    ...(triggerTs !== undefined ? { timestampMs: triggerTs } : {}),
  }
  const before = jobRequests.length
  const res = await replayBrokerCompositeHop(s, {
    receipt,
    hop: pollHop,
    hopIndex: 1,
    topoOrder: ['hop-trigger', 'hop-poll'],
    incomingEdges: [pollEdge],
    outgoingEdges: [],
    availableCapabilities: [],
    priorHopResults: {
      'hop-trigger': { outcome: 'succeeded', exchangeIds: ['ex-trigger'] },
    } as never,
    transcriptSoFar: { entries: [trigger] } as unknown as HostSignedTranscript,
  })
  await broker.closeTransport()
  // The poll hop's read reaches the loopback target exactly once, at the receipt's recorded location.
  assert.deepEqual(jobRequests.slice(before), ['GET /jobs/42'])
  return res
}

describe('patch retest async poll records (host-timed, never invented)', () => {
  it('times the record by the trigger exchange and the real 2xx read', async () => {
    const triggerTs = 1_700_000_000_000
    const res = await replayPollHop(200, triggerTs)
    assert.equal(res.outcome, 'succeeded', JSON.stringify(res))
    const [poll] = res.asyncPollRecords ?? []
    assert.ok(poll, 'a converged edge carries one host-signed poll record')
    assert.equal(poll.tTriggerMs, triggerTs)
    assert.equal(poll.triggerExchangeId, 'ex-trigger')
    const read = res.entries?.find(e => e.step.arm === 'probe')
    assert.equal(
      poll.tObservedMs,
      read?.timestampMs,
      'observed time is the probe read, not a later clock tick',
    )
    assert.deepEqual(Object.values(res.replayedPollRecordIds ?? {}), [poll.id])
  })

  it('fails closed when the trigger exchange carries no host timestamp', async () => {
    const res = await replayPollHop(200, undefined)
    assert.equal(res.outcome, 'inconclusive')
    assert.equal(res.errorCode, 'ASYNC_POLL_UNATTESTED')
    assert.equal(res.asyncPollRecords, undefined)
  })

  it('fails closed when the observing read precedes the trigger', async () => {
    const res = await replayPollHop(200, 9_000_000_000_000)
    assert.equal(res.outcome, 'inconclusive')
    assert.equal(res.errorCode, 'ASYNC_POLL_UNATTESTED')
  })

  it('mints no convergence record for a non-2xx read (its wire status carries the verdict)', async () => {
    const res = await replayPollHop(403, 1_700_000_000_000)
    assert.equal(res.outcome, 'succeeded')
    assert.equal(res.asyncPollRecords, undefined)
  })
})

// ---- 2. route-ledger mount-spec probe retry hygiene ----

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
