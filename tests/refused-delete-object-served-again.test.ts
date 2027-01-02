/**
 * @kernel
 * R3-05 (`c60-7642a95b73`): a refused `DELETE` that "removed the object anyway" credits only while the object STAYS gone.
 * A clean app refuses the delete twice, answers one reader a transient `404` and then serves the object again. Every later
 * read of it by that reader must be a whole `404` / `410`, up to an accepted re-creation at its exact address
 * (`support/delete-held.ts`); the live older sibling is another object. Synthetic app only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'

const file = './parity/corpus/r305-rtd-removal-lent-sibling-views-01d8535fd414-fp.json'
const { refusedThenDonePins } = JSON.parse(
  readFileSync(new URL(file, import.meta.url), 'utf8'),
) as {
  readonly refusedThenDonePins: readonly { id: string; input: RefusedThenDoneInput }[]
}
/** The recorded true positive: `p2` served the target, `after` was its `404`, `sa` the older sibling still alive. */
const TP = refusedThenDonePins.find(p => p.id === 'tp-reader-own-sibling-views')!.input
type Raw = Partial<RawFactExchangeInput>
const arm = (id: string, over: Raw = {}): Raw => ({
  ...TP.transcript.find(x => x.exchangeId === id)!,
  ...over,
})
function verdict(later: readonly Raw[]): string | null {
  const tail = later.map((x, i) => ({ ...x, exchangeId: `later-${i}`, seq: 11 + i }))
  const transcript = [...TP.transcript, ...tail] as RawFactExchangeInput[]
  const v = evaluateSameTenantRefusedThenDone({ ...TP, transcript })
  return v.confirmed ? null : v.rejectedBy
}
const SERVED = arm('p2')
const GONE = arm('after')
const AT = SERVED.pathAndQuery!
const BACK = 'readback_marker_not_observed'
/** An owner write at `path` (the target's address by default). */
const write = (method: string, over: Raw = {}): Raw => {
  const requestJson = { title: 'again' }
  return arm('tc', {
    method,
    pathAndQuery: AT,
    requestJson,
    requestBody: JSON.stringify(requestJson),
    ...over,
  })
}

describe('c60-7642a95b73: the refused delete holds only while its object stays gone', () => {
  test('TP: no later read, a sustained 404 / 410, or the live sibling confirms', () => {
    assert.equal(verdict([]), null)
    assert.equal(verdict([GONE, { ...GONE, status: 410 }]), null)
    assert.equal(verdict([arm('sa'), arm('sa')]), null)
  })
  test('FP: the object served again with no write between rejects', () => {
    assert.equal(verdict([SERVED]), BACK)
    assert.equal(verdict([GONE, SERVED, GONE]), BACK)
  })
  test('FP: a denied, failed, cut or unanswered later read rejects', () => {
    for (const status of [403, 500])
      assert.equal(verdict([{ ...GONE, status }]), BACK, String(status))
    const { responseBody: text, responseJson: _json, ...bare } = GONE
    const bodyBase64 = Buffer.from(String(text)).toString('base64')
    assert.equal(verdict([{ ...bare, responseBinary: { bodyBase64, truncated: true } }]), BACK)
    assert.equal(verdict([{ ...bare, status: null }]), 'removal_sibling_underread')
  })
  test('TP: a credential-free denial is no read of the object', () => {
    const anonymous = { actorPersona: null, tenant: null, role: null, attestedAuthHeaders: [] }
    assert.equal(verdict([{ ...GONE, ...anonymous, status: 401, requestHeaders: {} }]), null)
  })
})

describe('c60-7642a95b73: only an accepted re-creation at the same address explains a served object', () => {
  const plane = arm('tc').requestHeaders as Record<string, string>
  test('TP: an accepted PUT to the exact object, per-write headers included', () => {
    assert.equal(verdict([write('PUT'), SERVED]), null)
    const under = (header: string): string | null =>
      verdict([write('PUT', { requestHeaders: { ...plane, [header]: '*' } }), SERVED])
    assert.equal(under('If-None-Match'), null)
    assert.equal(under('Idempotency-Key'), BACK, 'sound limit: no RFC 9110 precondition')
  })
  test('FP: a sibling, a child, another selector, a refused write or a late one explains nothing', () => {
    const elsewhere = [`${AT}?lang=de`, AT.replace('/i2', '/I2'), `${AT}/comments`, '/api/items']
    for (const pathAndQuery of elsewhere)
      for (const method of ['PUT', 'POST'])
        assert.equal(verdict([write(method, { pathAndQuery }), SERVED]), BACK, pathAndQuery)
    const staging = write('PUT', { requestHeaders: { ...plane, 'X-Env': 'staging' } })
    assert.equal(verdict([staging, SERVED]), BACK)
    assert.equal(verdict([write('PUT', { status: 403 }), SERVED]), BACK)
    assert.equal(verdict([SERVED, write('PUT')]), BACK)
  })
  test('FP: a delete or a partial update never puts a removed object back', () => {
    const { requestJson: _json, requestBody: _body, ...bodiless } = write('DELETE')
    assert.equal(verdict([bodiless, SERVED]), BACK)
    assert.equal(verdict([write('PATCH'), SERVED]), BACK)
    assert.equal(verdict([arm('d'), SERVED]), BACK)
  })
})
