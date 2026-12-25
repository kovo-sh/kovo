/**
 * Recall stack regressions: shard 0 of the table (`tests/helpers/tp-scenarios/recall-stack-table.ts`), the pin that the
 * shard files together run every unit exactly once, and the prove-hop projection the CSRF scenarios rest on.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import type { BrokerRawCapture } from '../src/server/boundary/transport/broker-exact-wire-view.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { assessEnvelopeCompleteness } from '../src/server/kernel/evidence-view/wire-completeness.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import {
  defineRecallStackShard,
  discoverShardIndices,
  planTable,
  SHARD_COUNT,
  shardUnits,
  unitKey,
} from './helpers/tp-scenarios/recall-stack-table.ts'

await defineRecallStackShard(import.meta.url)

test('the shard files are contiguous and run every scenario unit exactly once', async () => {
  const indices = discoverShardIndices()
  assert.deepEqual(
    indices,
    Array.from({ length: SHARD_COUNT }, (_, i) => i),
    'after adding or deleting a shard file, set SHARD_COUNT in recall-stack-table.ts',
  )
  const plan = await planTable()
  const shards = indices.map(i => shardUnits(plan, i).map(unitKey))
  assert.ok(
    shards.every(s => s.length > 0),
    'empty shard',
  )
  const ran = shards.flat()
  assert.equal(new Set(ran).size, ran.length, 'a unit runs in two shards')
  const needed = new Set([...plan.scenarios.values()].flat().map(unitKey))
  assert.deepEqual(new Set(ran), needed)
})

/** The sealer's envelope verdict for one recorded response (same inputs `seal.ts` derives from the fact). */
function envelopeOf(body: string, headers: Readonly<Record<string, string>>) {
  const declared = Object.entries(headers).find(([k]) => k.toLowerCase() === 'content-length')
  return assessEnvelopeCompleteness({
    kind: 'raw_wire',
    text: body,
    wireBytes: Buffer.byteLength(body, 'utf8'),
    declaredBytes: declared ? Number(declared[1]) : null,
    captureTruncated: Object.keys(headers).some(k => k.toLowerCase() === 'x-kovo-truncated'),
  })
}

describe('sendBrokerProveHop projects the live-seam exact wire view', () => {
  const TOKEN = 'tok-0123456789abcdef'
  const SECRET = 'persona-secret-xyz'
  const page = `<form method="post"><input name="csrf" value="${TOKEN}"></form><p>${SECRET}</p>`
  const redacted = page
    .replace(TOKEN, `[redacted:csrf:jar-1:csrf#sha256-${'a'.repeat(64)}]`)
    .replace(SECRET, '[redacted:p]')
  const wireHeaders = {
    'content-type': 'text/html',
    'content-length': String(Buffer.byteLength(page, 'utf8')),
  }
  const brokerRequest = {
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    pathAndQuery: '/records',
    hopCustody: 'isolated_prove',
    egress: { plane: 'script_http', roundId: null } as const,
  } as const
  // Only the fields the hop tail reads: the broker's redacted projection beside the wire's own header plane.
  const response = {
    origin: brokerRequest.origin,
    method: 'GET',
    pathAndQuery: '/records',
    status: 200,
    respHeaders: wireHeaders,
    reqHeaders: {},
    body: redacted,
    bodyTruncated: false,
    durationMs: 1,
  } as unknown as BrokerExchangeResult
  const hop = (raw: BrokerRawCapture | null, factLog: HostFactLog) =>
    sendBrokerProveHop({
      factLog,
      exchangeIdOf: () => 'x1',
      scriptRequest: {
        method: 'GET',
        url: `${brokerRequest.origin}/records`,
        round: { kind: 'no_round', reason: 'test' },
      },
      brokerRequest,
      execute: async req => {
        if (raw) req.onRawResponse?.(raw)
        return response
      },
      grant: { secrets: [{ value: SECRET, placeholder: '[redacted:p]' }] },
      actorTenant: null,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
  const capture: BrokerRawCapture = {
    body: page,
    rawBytes: Buffer.from(page),
    bodyTruncated: false,
    headers: wireHeaders,
    redactionSecrets: [],
  }

  test('a CSRF-scrubbed page keeps the target token; only persona secrets are exact-scrubbed', async () => {
    const precondition = envelopeOf(redacted, wireHeaders).kind
    assert.equal(precondition, 'truncated', 'precondition: the broker projection mismatches')
    const factLog = new HostFactLog()
    const view = await hop(capture, factLog)
    const fact = factLog.getExchange('x1')
    assert.ok(fact)
    assert.equal(fact.rawResponseBody, page, 'host custody holds the wire bytes')
    assert.equal(envelopeOf(fact.rawResponseBody ?? '', fact.responseHeaders).kind, 'complete')
    assert.ok(
      view.body.includes(TOKEN),
      'a target-returned CSRF token stays readable (live parity)',
    )
    assert.ok(!JSON.stringify(view).includes(SECRET), 'a persona secret never reaches the script')
    assert.equal(view.headers['x-kovo-exchange-id'], 'x1')
  })

  test('the kernel-facing view of a secret-free CSRF page seals complete', async () => {
    const own = `<form method="post"><input name="csrf" value="${TOKEN}"></form>`
    const headers = {
      'content-type': 'text/html',
      'content-length': String(Buffer.byteLength(own)),
    }
    const view = await hop({ ...capture, body: own, headers }, new HostFactLog())
    assert.equal(view.body, own)
    assert.equal(envelopeOf(view.body, view.headers).kind, 'complete')
  })

  test('no capture: the redacted projection is kept on both planes and still reads as cut (fail closed)', async () => {
    const factLog = new HostFactLog()
    const view = await hop(null, factLog)
    const fact = factLog.getExchange('x1')
    assert.ok(fact)
    assert.equal(fact.rawResponseBody, redacted)
    assert.equal(view.body, redacted)
    assert.equal(envelopeOf(fact.rawResponseBody ?? '', fact.responseHeaders).kind, 'truncated')
  })
})
