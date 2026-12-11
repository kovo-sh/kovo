/**
 * Single authoritative OOB ingest gate (< 5s loopback twin, no Docker / LLM).
 *
 * The broker records every callback hit in memory (prove drains) and forwards it to the durable `OobRelay` source
 * allowlist gate (`pending_oob` promotion). When the durable gate refuses a hit the two views diverge; that divergence
 * is surfaced as an `oob_ingest_divergence` `canary.stage_degraded` event, never silently dropped.
 *
 * The AF_UNIX relay attestation path (`CanaryBroker.startRelaySocketListener` -> `OobRelay.attestRelayListener` ->
 * `recordCallback({ relayAttestation })`) had no production caller (pmr-47be6b21c8e2, R1 hollow wiring) and was
 * removed: the warm-farm bridge still delivers relay callbacks as loopback TCP peers, which stay unattested and
 * surface the divergence below until a stream wires an attested relay transport end to end.
 */
import assert from 'node:assert/strict'
import { request } from 'node:http'
import { test } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { OobRelay } from '../src/server/storage/oob-relay.ts'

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

function get(port: number, path: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port, path }, res => {
      res.resume()
      res.on('end', () => resolve(res.statusCode ?? 0))
    })
    req.on('error', reject)
    req.end()
  })
}

function divergenceCodes(events: readonly StageEvent[]): string[] {
  return events.flatMap(e =>
    e.kind === 'canary.stage_degraded' ? (e.detail.failures ?? []).map(f => f.code ?? '') : [],
  )
}

test('no hollow AF_UNIX relay attestation surface without a production caller', () => {
  assert.equal('startRelaySocketListener' in CanaryBroker.prototype, false)
  assert.equal('attestRelayListener' in OobRelay.prototype, false)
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

  assert.equal(await get(info.port ?? 0, `/c/${canary.token}`), 200)

  assert.equal(broker.checkCanary(canary.token, { runId: RUN_ID }).hits.length, 1)
  assert.equal(broker.oob.callbacksForToken(canary.token).length, 0)
  assert.deepEqual(divergenceCodes(events), ['oob_ingest_divergence'])
})

test('source allowlist gate: non-IP source labels and off-allowlist peers fail closed', () => {
  const relay = new OobRelay({ allowlist: ['127.0.0.1'] })
  try {
    const token = 'kovo-canary-0123456789abcdef01234567'
    relay.registerCanary({ token, canaryId: 'canary-1', runId: RUN_ID })
    for (const sourceIp of ['203.0.113.9', 'af_unix-relay', '']) {
      const out = relay.recordCallback({ token, sourceIp, path: `/${sourceIp || 'none'}` })
      assert.equal(out.accepted, false, sourceIp)
      if (!out.accepted) assert.equal(out.rejection.reason, 'source_not_allowlisted')
    }
    assert.equal(relay.recordCallback({ token, sourceIp: '127.0.0.1', path: '/ok' }).accepted, true)
    assert.equal(relay.callbacksForToken(token).length, 1)
  } finally {
    relay.close()
  }
})
