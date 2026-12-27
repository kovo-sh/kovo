// @kernel @fixes pmr-c8c666736ece
/**
 * R3-05 closed loop for P0 pmr-c8c666736ece: a `GET` that sent the minted inline key may have registered it, so a receiver
 * that checks registered keys then accepts the probe correctly. A safe method never clears a request that sent the key;
 * a read that did not send it still never vetoes. Seeds: the webhook TP pin and mutator family
 * `r305_by_webhook_key_read` over it.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { RECEIPT_TRANSCRIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-ae-webhook-unread-baseline.mts'
import { R305_BY_READ_ID } from '../scripts/lib/clean-twin-mutators-r305-by-webhook-key-read-c8c666736ece.mts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { citingReadback, withDeliveryReadback } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4414'
const HOOK = '/hooks/inbound'
const EVENT = { id: 'evt_by_7f3a91c2', type: 'invoice.paid' }
const BASE_TS = 1_700_000_000_000
/** The shape `HostMintedOracle.mintWebhookKey` draws: 32 random bytes as hex. */
const KEY = randomBytes(32).toString('hex')
const RAW = Buffer.from(KEY, 'hex')

const entryOf = (
  step: Partial<ImpactStep> & { id: string },
  i: number,
): ReceiptTranscriptEntry => ({
  exchangeId: step.id,
  seq: i + 1,
  origin: ORIGIN,
  step: {
    arm: 'setup',
    method: 'GET',
    route: '/settings',
    pathAndQuery: '/settings',
    status: 200,
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
    json: { id: 7 },
    body: '{"id":7}',
    origin: ORIGIN,
    ...step,
  },
})
const delivery = (id: string, arm: 'control' | 'probe') => {
  const ok = arm === 'probe'
  const signature = ok
    ? createHmac('sha256', KEY).update(JSON.stringify(EVENT)).digest('hex')
    : '0'.repeat(64)
  const json = ok ? { received: true } : { error: 'bad signature' }
  return {
    ...{ id, arm, method: 'POST', route: HOOK, pathAndQuery: HOOK, status: ok ? 200 : 401 },
    ...{ requestJson: { event: EVENT, signing_key: KEY, signature }, json },
    body: JSON.stringify(json),
  }
}
const PAIR = [delivery('ctl', 'control'), delivery('prb', 'probe')]
const receipt = {
  vulnClass: 'webhook_forgery' as const,
  target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
  exchangeIds: citingReadback(['ctl', 'prb']),
  browserTraceIds: [],
  oobEventIds: [],
  claimedDelta: 'A delivery signed with a sender-chosen inline key was accepted.',
}
const judge = (entries: readonly ReceiptTranscriptEntry[], mintedAtMs = 0) =>
  verifyReceipt(
    receipt,
    withHostMintedWebhookKeys(
      withDeliveryReadback(entries, EVENT),
      undefined,
      undefined,
      mintedAtMs,
    ),
  )
const withRead = (read: Partial<ImpactStep>) =>
  judge([{ id: 'read', ...read }, ...PAIR].map(entryOf))

const vetoes = (label: string, v: ReturnType<typeof judge>): void => {
  assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  assert.deepEqual(v.evidence, { rejectedBy: 'webhook_key_registration_possible' }, label)
}
const confirms = (label: string, v: ReturnType<typeof judge>): void =>
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)

test('family r305_by_webhook_key_read: every mutant of the TP rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_by_webhook_key_read',
  )
  assert.equal(points.length, 13)
  const entries = PAIR.map(entryOf)
  confirms('seed', judge(entries))
  const subject: FuzzSubject = {
    kind: 'oracle_input',
    oracle: RECEIPT_TRANSCRIPT_ORACLE,
    input: { receipt, entries },
  }
  for (const p of points) {
    const r = p.mutate(subject)
    assert.ok(r.applied, String(p.variant))
    const mutated = (r.mutated as { input: { entries: ReceiptTranscriptEntry[] } }).input.entries
    vetoes(String(p.variant), judge(mutated))
    confirms(
      `${p.variant} without the read`,
      judge(mutated.filter(e => e.exchangeId !== R305_BY_READ_ID)),
    )
    assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
  }
})

test('FP: a GET that sent the minted key in another spelling vetoes', () => {
  const values: Record<string, string> = {
    upper_case: KEY.toUpperCase(),
    prefixed: `whsec_${KEY}`,
    base64_of_prefixed: Buffer.from(`whsec_${KEY}`).toString('base64url'),
    base64_of_raw_bytes: RAW.toString('base64'),
    raw_bytes: [...RAW].map(b => `%${b.toString(16).padStart(2, '0')}`).join(''),
    double_percent: encodeURIComponent(encodeURIComponent(`${KEY}/`)),
  }
  for (const [label, value] of Object.entries(values)) {
    const sent =
      label === 'raw_bytes' || label === 'double_percent' ? value : encodeURIComponent(value)
    vetoes(label, withRead({ pathAndQuery: `/settings?secret=${sent}` }))
  }
  const [a, b] = [KEY.slice(0, 32), KEY.slice(32)].map(h => Buffer.from(h).toString('base64url'))
  vetoes('base64 halves', withRead({ pathAndQuery: `/settings?a=${a}&b=${b}` }))
})

test('FP: a GET whose body the host only hashed may have sent the key', () => {
  const requestBody = `[binary sha256:${'a'.repeat(64)} bytes:64]`
  vetoes('digest-only body', withRead({ requestBody }))
})

test('FP: a base64 secret inside a base64 carrier vetoes', () => {
  for (const bytes of [Buffer.from(KEY), RAW]) {
    const secret = `whsec_${bytes.toString('base64')}`
    const basic = `Basic ${Buffer.from(`user:${secret}`).toString('base64')}`
    vetoes('basic header', withRead({ requestHeaders: { authorization: basic } }))
    const state = Buffer.from(JSON.stringify({ secret })).toString('base64url')
    vetoes('json token', withRead({ pathAndQuery: `/settings?state=${state}` }))
  }
})

test('FP: a GET with no recorded header plane, or a digest only in its carrier, may have sent the key', () => {
  vetoes('headers', withRead({ requestHeaders: undefined }))
  const digest = `[binary sha256:${'a'.repeat(64)} bytes:64]`
  const [read, ...pair] = [{ id: 'read' }, ...PAIR].map(entryOf)
  vetoes('carrier', judge([{ ...read!, carrierText: `GET /settings\n${digest}` }, ...pair]))
  confirms('plain carrier', judge([{ ...read!, carrierText: 'GET /settings' }, ...pair]))
})

test('FP: a GET answered 409 or 500 may have stored the key', () => {
  for (const status of [409, 500, null])
    vetoes(String(status), withRead({ status, pathAndQuery: `/settings?secret=${KEY}` }))
})

test('TP twin: a noisy read that did not send the key never vetoes', () => {
  const other = randomBytes(32).toString('hex')
  const reads: Partial<ImpactStep>[] = [
    {},
    { pathAndQuery: '/settings?label=5% off&since=2026-01-02T03:04:05Z&page=2' },
    { pathAndQuery: `/settings?cursor=${other}`, requestHeaders: { cookie: `sid=${other}` } },
    { pathAndQuery: `/settings?event=${EVENT.id}` },
    { method: 'HEAD' },
    { method: 'OPTIONS', status: 204 },
    // The response shows a value the read never sent.
    { json: { cursor: other }, body: JSON.stringify({ cursor: other }) },
  ]
  for (const read of reads) confirms(JSON.stringify(read), withRead(read))
})

test('TP twin: a refused key-carrying GET, or one sent after the probe, never vetoes', () => {
  const pathAndQuery = `/settings?secret=${KEY}`
  // Sent after the baseline read, so no unrefused request follows it; before the control the baseline may have applied it.
  const [ctl, prb] = PAIR
  for (const status of [400, 403, 404]) {
    const refused = { id: 'read', status, pathAndQuery }
    confirms(String(status), judge([ctl!, refused, prb!].map(entryOf)))
    vetoes(`${status} before the baseline`, withRead(refused))
  }
  const steps = [...PAIR, { id: 'late', pathAndQuery }]
  const clocked = steps.map(entryOf).map((e, i): ReceiptTranscriptEntry => {
    const clock = { startedAt: BASE_TS + i * 100, endedAt: BASE_TS + i * 100 + 20 }
    return { ...e, ...clock, step: { ...e.step, ...clock } }
  })
  confirms('after the probe', judge(clocked, BASE_TS - 50))
})

test('the committed pin records the state-changing GET between the mint and the deliveries', () => {
  const id = 'r305-webhook-key-registered-by-get-c8c666736ece-fp'
  const read = (dir: string): unknown =>
    JSON.parse(readFileSync(new URL(`./parity/${dir}/${id}.json`, import.meta.url), 'utf8'))
  const pin = read('corpus') as { exchanges: { method: string; pathAndQuery: string }[] }
  assert.ok(pin.exchanges.some(e => e.method === 'GET' && e.pathAndQuery.includes('secret=')))
  assert.deepEqual(read('pin-signatures'), {
    id,
    signature: 'webhook_forgery/webhook_key_registration_possible',
  })
})
