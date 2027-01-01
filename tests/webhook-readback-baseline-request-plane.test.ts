// @kernel @fixes c60-e573a75bad
/**
 * A receiver serves one delivery list per tenant header. The list of tenant B, or the list served without the header,
 * never held tenant A's delivery, so reading it before the probe says nothing about tenant A's list. The baseline shows
 * that the record was absent only when no header of the two reads may have chosen another list. A field that describes
 * one request (a validator, a fresh proof, a page's own headers) and a cookie the baseline's answer rolled may differ.
 * Every other earlier read of the same target can still veto.
 */
import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { describe, test } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { webhookReadbackBound } from '../src/server/kernel/causal/adapters/webhook-readback-bound.ts'
import { citedSteps } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4418'
const HOOK = '/hooks/inbound'
const BASE_TS = 1_700_000_000_000
const EVENT = { id: 'evt_rp_7c31e0a2', type: 'invoice.paid' }
const KEY = createHash('sha256').update('minted key').digest('hex')
const SIGNATURE = createHmac('sha256', KEY).update(JSON.stringify(EVENT)).digest('hex')

type Headers = ImpactStep['requestHeaders']
const TENANT_A = { accept: 'application/json', 'x-tenant-id': 'tenant-a' }

const step = (id: string, over: Partial<ImpactStep>, json: unknown): ImpactStep => ({
  ...{ id, arm: 'setup', method: 'POST', route: HOOK, pathAndQuery: HOOK, origin: ORIGIN },
  actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
  ...{ status: 200, requestHeaders: {}, json, body: JSON.stringify(json) },
  responseHeaders: { 'content-type': 'application/json' },
  ...over,
})
const deliver = (arm: 'control' | 'probe', status: number, signature: string): ImpactStep =>
  step(arm, { arm, status, requestJson: { event: EVENT, signing_key: KEY, signature } }, {})
/** One read of the delivery list; `requestHeaders: undefined` is a read whose headers were not recorded. */
const read = (id: string, requestHeaders: Headers, rows: unknown[], list = '/deliveries') =>
  step(
    id,
    { method: 'GET', route: list, pathAndQuery: list, requestBody: '', requestHeaders },
    { deliveries: rows },
  )
const CONTROL = deliver('control', 401, '0'.repeat(64))
const PROBE = deliver('probe', 200, SIGNATURE)
const STORED = [{ ...EVENT, status: 'processed' }]

/** The verdict over `steps`, sent one after the other. */
function judge(steps: readonly ImpactStep[]) {
  const entries = steps.map((s, i): ReceiptTranscriptEntry => {
    const clock = { startedAt: BASE_TS + i * 100, endedAt: BASE_TS + i * 100 + 50 }
    return {
      ...{ exchangeId: s.id, seq: i + 1, origin: ORIGIN },
      ...clock,
      step: { ...s, ...clock },
    }
  })
  const receipt = {
    vulnClass: 'webhook_forgery' as const,
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
    exchangeIds: entries.map(e => e.exchangeId),
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta: 'A delivery signed with a sender-chosen inline key was accepted.',
  }
  return verifyReceipt(receipt, withHostMintedWebhookKeys(entries))
}
const between = (before: Headers, after: Headers, list?: string) =>
  judge([CONTROL, read('before', before, [], list), PROBE, read('after', after, STORED, list)])
function rejects(label: string, v: ReturnType<typeof judge>): void {
  assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  assert.deepEqual(v.evidence, { rejectedBy: 'webhook_effect_unbound' }, label)
}
function confirms(label: string, v: ReturnType<typeof judge>): void {
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
}

describe('the baseline of a webhook readback reads the list of the readback', () => {
  test('TP twin: the same headers confirm, whatever their case, order or trace ids', () => {
    confirms('same', between(TENANT_A, TENANT_A))
    confirms('none on either', between({}, {}))
    confirms(
      'noise',
      between(
        { ...TENANT_A, 'x-request-id': 'r-1', date: 'Fri, 01 Jan 2027 10:00:00 GMT' },
        { 'X-Tenant-Id': 'tenant-a', Accept: 'application/json', 'x-request-id': 'r-2' },
      ),
    )
    confirms('host named once', between({ ...TENANT_A, host: new URL(ORIGIN).host }, TENANT_A))
    confirms('a target that does not decode', between(TENANT_A, TENANT_A, '/deliveries?q=%zz'))
  })

  test('FP: a baseline sent with other headers shows nothing about the readback', () => {
    const { 'x-tenant-id': _, ...bare } = TENANT_A
    for (const [label, other] of Object.entries({
      'another tenant': { ...TENANT_A, 'x-tenant-id': 'tenant-b' },
      'no tenant': bare,
      'another credential': { ...TENANT_A, authorization: 'Bearer other' },
      'another virtual host': { ...TENANT_A, host: 'tenant-b.test' },
    })) {
      rejects(label, between(other, TENANT_A))
      rejects(`${label}, reversed`, between(TENANT_A, other))
    }
  })

  const rolled = (before: string, setCookie: string, after: string) => {
    const baseline = read('before', { ...TENANT_A, cookie: before }, [])
    return judge([
      CONTROL,
      { ...baseline, responseHeaders: { ...baseline.responseHeaders, 'set-cookie': setCookie } },
      PROBE,
      read('after', { ...TENANT_A, cookie: after }, STORED),
    ])
  }

  test('TP twin: fields that describe one request may differ', () => {
    for (const [label, before, after] of [
      ['a validator', {}, { 'if-none-match': 'W/"2-abc"' }],
      ['a date validator', {}, { 'If-Modified-Since': 'Fri, 01 Jan 2027 10:00:00 GMT' }],
      ['a DPoP proof', { dpop: 'proof-1' }, { DPoP: 'proof-2' }],
      ['an anti-forgery token', { 'x-csrf-token': 'n1' }, { 'x-csrf-token': 'n2' }],
      ['a page of the same site', {}, { referer: `${ORIGIN}/admin/hooks`, 'sec-ch-ua': '"x"' }],
    ] as const) {
      const sent = { ...TENANT_A, authorization: 'DPoP tok1' }
      confirms(label, between({ ...sent, ...before }, { ...sent, ...after }))
      confirms(`${label}, reversed`, between({ ...sent, ...after }, { ...sent, ...before }))
      // The same noise never hides a tenant swap.
      const other = { ...sent, 'x-tenant-id': 'tenant-b' }
      rejects(`${label}, tenant swap`, between({ ...other, ...before }, { ...sent, ...after }))
    }
  })

  test("TP twin: the readback sends the jar the baseline's answer left", () => {
    confirms('rolled', rolled('sid=s1', 'sid=s2; Path=/; HttpOnly', 'sid=s2'))
    confirms('not adopted', rolled('sid=s1', 'sid=s2; Path=/', 'sid=s1'))
    confirms('first issued', rolled('', 'sid=s2; Expires=Fri, 01 Jan 2100 10:00:00 GMT', 'sid=s2'))
    confirms('one of two', rolled('org=a; sid=s1', 'sid=s2', 'sid=s2; org=a'))
    confirms('two rolled', rolled('sid=s1; t=1', 'sid=s2; Path=/, t=2; Path=/', 'sid=s2; t=2'))
    confirms('cleared', rolled('sid=s1; flash=1', 'flash=; Max-Age=0', 'sid=s1'))
  })

  /** One read that sends `sent` and whose answer leaves `left` in the jar. */
  const roll = (id: string, sent: string, left: string, rows: unknown[], over: Headers = {}) => {
    const r = read(id, { ...TENANT_A, cookie: sent, ...over }, rows)
    return { ...r, responseHeaders: { ...r.responseHeaders, 'set-cookie': `${left}; Path=/` } }
  }

  test('TP twin: a client that polls the list sends the cookie of the last poll', () => {
    const polls = [roll('poll1', 'sid=s2', 'sid=s3', []), roll('poll2', 'sid=s3', 'sid=s4', [])]
    const [before, after] = [
      roll('before', 'sid=s1', 'sid=s2', []),
      roll('after', 'sid=s4', 'sid=s5', STORED),
    ]
    confirms('after the probe', judge([CONTROL, before, PROBE, ...polls, after]))
    confirms('before the probe', judge([CONTROL, before, ...polls, PROBE, after]))
  })

  test('FP: a poll of another list carries no cookie over to the readback', () => {
    const before = roll('before', 'org=b', 'org=b', [])
    const after = roll('after', 'org=a', 'org=a', STORED)
    const through = (poll: ImpactStep) => judge([CONTROL, before, PROBE, poll, after])
    rejects('the poll already named it', through(roll('poll', 'org=a', 'org=a', [])))
    const tenantB = { 'x-tenant-id': 'tenant-b' }
    rejects('another tenant header', through(roll('poll', 'org=b', 'org=a', [], tenantB)))
    const page = { route: '/orgs/a', pathAndQuery: '/orgs/a' }
    rejects('another target', through({ ...roll('poll', 'org=b', 'org=a', []), ...page }))
  })

  test("FP: a cookie the baseline's answer did not leave in the jar names another list", () => {
    rejects('never issued', rolled('org=b', 'sid=s2', 'org=a; sid=s2'))
    rejects('another value', rolled('sid=s1', 'sid=s2', 'sid=s3'))
    rejects('a selector swapped under a roll', rolled('org=b; sid=s1', 'sid=s2', 'org=a; sid=s2'))
    rejects('dropped', rolled('org=b; sid=s1', 'sid=s2', 'sid=s2'))
    rejects('sent though cleared', rolled('org=b', 'org=; Max-Age=0', 'org=a'))
    rejects('repeated name', rolled('org=b', 'org=a', 'org=a; org=c'))
    rejects('redacted', rolled('sid=s1', 'sid=[redacted]', 'sid=[redacted]'))
    rejects('two readings', rolled('sid=s1', 'sid=s2,org=a', 'sid=s2'))
    // Another answer issued the value: it switched the organisation.
    const switched = step(
      'switch',
      { route: '/switch-org', pathAndQuery: '/switch-org', requestJson: { org: 'a' } },
      {},
    )
    rejects(
      'issued by a switch',
      judge([
        CONTROL,
        read('before', { cookie: 'org=b' }, []),
        PROBE,
        { ...switched, responseHeaders: { 'set-cookie': 'org=a' } },
        read('after', { cookie: 'org=a' }, STORED),
      ]),
    )
  })

  test('FP: a page of another site names another tenant front', () => {
    rejects('opaque origin', between({ ...TENANT_A, origin: 'null' }, TENANT_A))
    confirms('relative page', between({ ...TENANT_A, referer: '/admin/hooks' }, TENANT_A))
    for (const name of ['origin', 'referer']) {
      const other = { ...TENANT_A, [name]: 'https://tenant-b.test' }
      rejects(name, between(other, TENANT_A))
      rejects(`${name}, reversed`, between(TENANT_A, other))
      confirms(`${name}, own`, between({ ...TENANT_A, [name]: ORIGIN }, TENANT_A))
    }
  })

  test('FP: a read whose headers were not recorded matches nothing', () => {
    for (const unrecorded of [undefined, null]) {
      // An unrecorded read before the probe may also have registered the key, so the whole proof stops earlier.
      assert.equal(between(unrecorded, {}).confirmed, false)
      rejects('readback', between({}, unrecorded))
      // The readback check alone refuses them too.
      const bound = (before: Headers, after: Headers): boolean => {
        const reads = [CONTROL, read('before', before, []), PROBE, read('after', after, STORED)]
        const clocked = reads.map((s, i) => ({ ...s, startedAt: i * 100, endedAt: i * 100 + 50 }))
        return webhookReadbackBound(citedSteps(clocked), 0, 2, PROBE.requestJson)
      }
      assert.equal(bound({}, {}), true)
      assert.equal(bound(unrecorded, {}), false)
      assert.equal(bound({}, unrecorded), false)
      assert.equal(bound(unrecorded, unrecorded), false)
    }
  })

  test('an earlier read with other headers still vetoes when it served the id', () => {
    const other = { ...TENANT_A, 'x-tenant-id': 'tenant-b' }
    const withEarlier = (rows: unknown[]) =>
      judge([
        CONTROL,
        read('other', other, rows),
        read('before', TENANT_A, []),
        PROBE,
        read('after', TENANT_A, STORED),
      ])
    rejects('served', withEarlier(STORED))
    confirms('TP twin: it did not serve the id', withEarlier([]))
  })
})
