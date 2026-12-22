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
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import type { Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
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

// ---- 1. patch retest async poll records ----

const origin = 'http://127.0.0.1:4595'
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
  const broker = {
    executeHttp: async (req: { method: string; pathAndQuery: string }) => ({
      method: req.method,
      pathAndQuery: req.pathAndQuery,
      status,
      body: '{"state":"done"}',
      bodyBytes: 16,
      reqHeaders: {},
      respHeaders: {},
      durationMs: 1,
    }),
  } as unknown as RequestBroker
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
  return replayBrokerCompositeHop(s, {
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

const TARGET = 'http://127.0.0.1:9'
const SPEC = JSON.stringify({
  openapi: '3.0.3',
  info: { title: 'app-a', version: '1' },
  servers: [{ url: '/app-ctx/api/v1' }],
  paths: { '/items/{id}': { get: {} } },
})
const SPEC_PATH = '/app-ctx/v3/api-docs'

type Send = MountSpecProbePort['send']

function ledgerHarness() {
  const counters = new Map<string, number>()
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter: (n, d = 1) => counters.set(n, (counters.get(n) ?? 0) + d),
    personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: null }],
    onAnomaly: () => {},
  })
  const sent: string[] = []
  let mode: (path: string) => 'serve' | 'refuse' | 'fail' = () => 'serve'
  const send: Send = async (_persona, req) => {
    const path = new URL(req.url).pathname
    sent.push(path)
    const m = mode(path)
    if (m === 'refuse') throw new SeamBrokerRefusal('BROKER_CIRCUIT_OPEN', TARGET, null)
    if (m === 'fail') throw new Error('ECONNRESET')
    const none: Record<string, string> = {}
    if (path !== SPEC_PATH) return { status: 404, headers: none, body: 'not found' }
    return {
      status: 200,
      headers: { 'content-length': String(Buffer.byteLength(SPEC)) },
      body: SPEC,
    }
  }
  const port = mountSpecProbePortOf(
    {
      broker: { send, factLogCount: () => 0 },
      personas: [],
      authPaths: ['/app-ctx/api/v1/auth/login'],
    },
    new AbortController().signal,
  )
  const plane = mkdtempSync(join(tmpdir(), 'qa-5a51-d-plane-'))
  return {
    ledger,
    port,
    plane,
    sent,
    counters,
    setMode: (m: typeof mode) => {
      mode = m
    },
  }
}

describe('mount-spec probe retry hygiene (unsettled walks stay open)', () => {
  it('a broker refusal leaves the prefixes open; the next round resumes and finds the spec', async t => {
    const h = ledgerHarness()
    t.after(() => rmSync(h.plane, { recursive: true, force: true }))
    h.setMode(() => 'refuse')
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.equal(h.sent.length, 1)
    assert.equal(h.counters.get('route_ledger.mount_spec_probe_stopped.BROKER_CIRCUIT_OPEN'), 1)
    h.setMode(() => 'serve')
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.ok(h.sent.includes(SPEC_PATH), `spec location never retried: ${h.sent}`)
    assert.equal(h.counters.get('route_ledger.served_spec_documents'), 1)
  })

  it('a transport error retries only the failed location; answered locations are never resent', async t => {
    const h = ledgerHarness()
    t.after(() => rmSync(h.plane, { recursive: true, force: true }))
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

  it('probeObservedMountSpecs reports found / absent / unsettled explicitly', async () => {
    const scan = () => ({
      target: TARGET,
      wireOrigins: new Set([new URL(TARGET).origin]),
      digests: new Set<string>(),
      mountProbed: new Set<string>(),
      counter: () => {},
    })
    const h = ledgerHarness()
    const found = await probeObservedMountSpecs(h.port, ['/app-ctx'], scan() as never)
    assert.equal(found.kind, 'found')
    h.setMode(path => (path === SPEC_PATH ? 'fail' : 'serve'))
    const failed = await probeObservedMountSpecs(h.port, ['/app-ctx'], scan() as never)
    assert.deepEqual(failed, { kind: 'unsettled', reason: 'send_failed' })
    h.setMode(() => 'serve')
    const absent = await probeObservedMountSpecs(h.port, ['/other-ctx'], scan() as never)
    assert.deepEqual(absent, { kind: 'absent' })
    rmSync(h.plane, { recursive: true, force: true })
  })
})
