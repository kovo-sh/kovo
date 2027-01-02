/**
 * Single authoritative OOB ingest gate (< 5s loopback twin, no Docker / LLM). A warm-farm relay delivers callbacks over
 * a host AF_UNIX socket; the broker's AF_UNIX listener attests that transport, so the durable `OobRelay` admits it as
 * the reserved relay source class and the broker's in-memory hits (prove drains) and the durable store agree.
 *
 *   positive twin: an attested AF_UNIX relay callback — also when its input `sourceIp` is the loopback `127.0.0.1` the
 *     bridge would have shown — is accepted, read back, and promotes a `pending_oob` subscription with a deny-all
 *     allowlist.
 *   negative twin (0 FP): an unattested loopback TCP callback, a bare reserved-class claim, and a structurally forged
 *     attestation all reject `source_not_allowlisted`; a broker hit the durable relay refuses emits an
 *     `oob_ingest_divergence` stage event.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, request } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { readCanaryRowId } from '../src/server/core/ids/canary-row-id.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { OobRelay } from '../src/server/storage/oob-relay.ts'
import {
  AF_UNIX_RELAY_SOURCE,
  attestAfUnixRelayListener,
  type OobAfUnixRelayAttestation,
} from '../src/server/storage/oob-relay-ip.ts'

const RUN_ID = 'run-ingest-gate'

interface StageEvent {
  readonly runId: string | null
  readonly kind: string
  readonly detail: { failures?: Array<{ code?: string }> }
}

function eventStore(events: StageEvent[]) {
  return {
    insertSecondOrderCanary: () => assert.fail('no second-order mint in this test'),
    event: (runId: string | null, kind: string, _message: string, detail: StageEvent['detail']) => {
      events.push({ runId, kind, detail })
    },
  }
}

function get(target: { socketPath: string } | { port: number }, path: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = request(
      { ...('port' in target ? { host: '127.0.0.1', port: target.port } : target), path },
      res => {
        res.resume()
        res.on('end', () => resolve(res.statusCode ?? 0))
      },
    )
    req.on('error', reject)
    req.end()
  })
}

function divergenceCodes(events: readonly StageEvent[]): string[] {
  return events.flatMap(e =>
    e.kind === 'canary.stage_degraded' ? (e.detail.failures ?? []).map(f => f.code ?? '') : [],
  )
}

test('positive twin: AF_UNIX relay callback is attested, durably accepted, and agrees with the prove drain', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-oob-gate-'))
  const events: StageEvent[] = []
  const broker = new CanaryBroker({ storage: eventStore(events) })
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
    rmSync(dir, { recursive: true, force: true })
  })
  const socketPath = join(dir, 'canary.sock')
  await broker.startListener({ host: '127.0.0.1', port: 0, relaySocketPath: socketPath })
  const canary = broker.mintCanary(RUN_ID, 'relay-ssrf')
  const sub = broker.subscribe({
    runId: RUN_ID,
    assignmentId: 'canary-broker',
    canaryId: canary.id,
    token: canary.token,
    artifact: '',
    allowlist: [],
  })

  assert.equal(await get({ socketPath }, `/c/${canary.token}`), 200)

  const drained = broker.checkCanary(canary.token, { runId: RUN_ID }).hits
  assert.equal(drained.length, 1, 'prove drain sees the broker hit')
  assert.equal(drained[0]?.remoteIp, AF_UNIX_RELAY_SOURCE)
  const durable = broker.oob.callbacksForToken(canary.token)
  assert.equal(durable.length, 1, 'durable relay accepted the attested relay callback')
  assert.equal(durable[0]?.sourceIp, AF_UNIX_RELAY_SOURCE)
  assert.deepEqual(divergenceCodes(events), [], 'no broker/durable divergence')

  const promoted = broker.promoteLate({ runId: RUN_ID })
  assert.equal(promoted.length, 1, 'deny-all subscription still claims the attested relay callback')
  assert.equal(promoted[0]?.subscription.id, sub.id)
})

test('positive twin: relay attestation admits a callback whose bridged peer reads as 127.0.0.1', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-oob-gate-'))
  const relay = new OobRelay()
  const unixServer = createServer()
  t.after(async () => {
    unixServer.closeAllConnections()
    await new Promise<void>(resolve => unixServer.close(() => resolve()))
    relay.close()
    rmSync(dir, { recursive: true, force: true })
  })
  unixServer.listen(join(dir, 'canary.sock'))
  await once(unixServer, 'listening')
  const attestation = relay.attestRelayListener(unixServer)
  assert.ok(attestation, 'an AF_UNIX-bound listener is attested')
  const token = 'kovo-canary-0123456789abcdef0123456701234567'
  relay.registerCanary({ token, canaryId: readCanaryRowId('canary-1'), runId: RUN_ID })
  const out = relay.recordCallback(
    { token, sourceIp: '127.0.0.1', path: `/c/${token}` },
    { relayAttestation: attestation },
  )
  assert.equal(out.accepted, true, JSON.stringify(out))
  if (out.accepted) assert.equal(out.callback.sourceIp, AF_UNIX_RELAY_SOURCE)
})

test('negative twin: unattested loopback TCP callback rejects and surfaces the broker/durable divergence', async t => {
  const events: StageEvent[] = []
  const broker = new CanaryBroker({ storage: eventStore(events) })
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  const info = await broker.startListener({ host: '127.0.0.1', port: 0 })
  const canary = broker.mintCanary(RUN_ID, 'tcp-ssrf')

  assert.equal(await get({ port: info.port ?? 0 }, `/c/${canary.token}`), 200)

  assert.equal(broker.checkCanary(canary.token, { runId: RUN_ID }).hits.length, 1)
  assert.equal(broker.oob.callbacksForToken(canary.token).length, 0)
  assert.deepEqual(divergenceCodes(events), ['oob_ingest_divergence'])
})

test('negative twin: bare reserved-class claims and forged attestations fail closed', () => {
  const relay = new OobRelay({ allowlist: ['127.0.0.1'] })
  try {
    const token = 'kovo-canary-0123456789abcdef0123456701234567'
    relay.registerCanary({ token, canaryId: readCanaryRowId('canary-1'), runId: RUN_ID })
    const forged: OobAfUnixRelayAttestation = {
      kind: 'af_unix_relay',
      sourceClass: AF_UNIX_RELAY_SOURCE,
      socketPath: '/tmp/forged.sock',
    }
    const attempts = [
      relay.recordCallback({ token, sourceIp: '203.0.113.9', path: '/a' }),
      relay.recordCallback({ token, sourceIp: AF_UNIX_RELAY_SOURCE, path: '/b' }),
      relay.recordCallback(
        { token, sourceIp: '203.0.113.9', path: '/c' },
        { relayAttestation: forged },
      ),
    ]
    for (const out of attempts) {
      assert.equal(out.accepted, false)
      if (!out.accepted) assert.equal(out.rejection.reason, 'source_not_allowlisted')
    }
    assert.equal(relay.recordCallback({ token, sourceIp: '127.0.0.1', path: '/d' }).accepted, true)
    assert.equal(relay.callbacksForToken(token).length, 1)
    assert.equal(attestAfUnixRelayListener({ listening: true, address: () => ({ port: 1 }) }), null)
  } finally {
    relay.close()
  }
})
