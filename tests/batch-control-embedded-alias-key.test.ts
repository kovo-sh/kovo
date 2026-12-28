// @kernel @fixes kernel-r305-qa-recall-337b09-4194cb44cd5c-p0-9c043c5bfb
/**
 * Independent R3-05 review: an earlier request binds a keyed control's `Idempotency-Key` wherever it holds that key, also
 * inside a longer text (a path segment, a cookie pair, a member name), and only then.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

type Exchange = CorpusCase['exchanges'][number]
const PIN = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'r305-review-batch-embedded-alias-key-6b15d8210db6-fp',
)!
const JSON_TYPE = { 'content-type': 'application/json' }
const confirms = (over: Partial<Exchange>): boolean =>
  replayCase({
    ...PIN,
    exchanges: PIN.exchanges.map((x, i) =>
      i === 0 ? { ...x, requestHeaders: JSON_TYPE, ...over } : x,
    ),
  }).confirmed

const holding: Record<string, (key: string) => Partial<Exchange>> = {
  'a path segment': k => ({ pathAndQuery: `/api/v1/operations/${k}` }),
  'a percent-encoded path segment': k => ({
    pathAndQuery: `/api/v1/operations/${k.replace('-', '%2D')}`,
  }),
  'a bare query name': k => ({ pathAndQuery: `/api/v1/invoices/batch-get?${k}` }),
  'a cookie pair': k => ({ requestHeaders: { ...JSON_TYPE, cookie: `a=b; request_token=${k}` } }),
  'a prefixed header': k => ({ requestHeaders: { ...JSON_TYPE, 'x-request-token': `token ${k}` } }),
  'a header parameter': k => ({ requestHeaders: { ...JSON_TYPE, 'x-request-token': `${k};v=1` } }),
  'a member name': k => ({ requestJson: { action: 'delete', operations: { [k]: {} } } }),
  'an embedded document': k => ({ requestJson: { action: 'delete', meta: `{"token":"${k}"}` } }),
}
for (const [name, held] of Object.entries(holding))
  test(`${name} holding the control key refuses; the same plane holding another key confirms`, () => {
    assert.equal(confirms(held('op-7f31c2')), false)
    assert.equal(confirms(held('op-19ab44')), true)
  })

test('the pinned round rejects; without its cookie it confirms', () => {
  assert.equal(replayCase(PIN).confirmed, false)
  assert.equal(confirms({}), true)
})
