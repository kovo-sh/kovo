/**
 * @kernel C60-FINAL-SECONDARY-FK-HELPERS: the six shared `tenancy-secondary-fk.ts` exchange helpers read request bodies,
 * response bodies and host order only through a sealed legacy host-window EvidenceView of the pre-seal oracle fact
 * adapter's projection, never raw `seq` / `query` / `requestBody` / `requestJson` / `responseBody` custody fields:
 *   - a response the view cannot show whole (a cut capture) is `unobserved`: it vetoes (`rawResponseContainsCanary`,
 *     `dataPayloadMayContainCanary`) but never credits (`dataPayloadContainsCanary`, `responseCanaryPresence`);
 *   - `seqOrderValid` needs completion order that stamped host order never contradicts (a concurrent pair fails);
 *   - a window arm the view places only as overlapping may veto (`isBetweenSeq`) but never credits
 *     (`creditsBetweenSeq`); an exchange that is itself a window arm lies outside it;
 *   - `targetsExactObject` / `hasEmptyQuery` see the query record through the adapter's merged fact target and the body
 *     through the sealed request plane.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  dataPayloadContainsCanary,
  dataPayloadMayContainCanary,
  hasEmptyQuery,
  hasEmptyReqBody,
  rawResponseContainsCanary,
  responseCanaryPresence,
  targetsExactObject,
} from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const CANARY = 'kovo_tc_3f9a1c7e5b2d4f6a8c0e2b4d6f8a1c3e'
const OBJ = 'rec_7q2w9e4r1t6y'

const ex = (
  over: Partial<TenancyCanaryExchange> & { exchangeId: string },
): TenancyCanaryExchange => ({
  origin: 'http://127.0.0.1:4410',
  method: 'GET',
  path: '/api/records',
  status: 200,
  actorPersona: 'org-a:owner',
  actorTenant: 'org-a',
  ...over,
})
const factOf = (x: TenancyCanaryExchange) => {
  const f = buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))
  assert.ok(f)
  return f
}

test('response presence: a cut capture is unobserved (vetoes, never credits)', () => {
  const body = JSON.stringify({ items: [{ id: OBJ, note: CANARY }] }).slice(0, -3)
  const cut = ex({
    exchangeId: 'cut',
    seq: 1,
    responseBody: body,
    responseHeaders: { 'x-kovo-truncated': '1' },
  })
  assert.equal(responseCanaryPresence(cut, CANARY), 'unobserved')
  assert.equal(rawResponseContainsCanary(cut, CANARY), true)
  assert.equal(rawResponseContainsCanary(cut, 'kovo_tc_absentabsentabsentabsent00'), true)
  assert.equal(dataPayloadContainsCanary(cut, factOf(cut), CANARY), false)
  assert.equal(dataPayloadMayContainCanary(cut, factOf(cut), CANARY), true)
  const whole = ex({ exchangeId: 'whole', seq: 2, responseBody: `<li>${CANARY}</li>` })
  assert.equal(responseCanaryPresence(whole, CANARY), 'present')
  assert.equal(dataPayloadContainsCanary(whole, factOf(whole), CANARY), true)
  const none = ex({ exchangeId: 'none', seq: 3, responseBody: '<li>other</li>' })
  assert.equal(responseCanaryPresence(none, CANARY), 'absent')
  assert.equal(rawResponseContainsCanary(none, CANARY), false)
  assert.equal(dataPayloadMayContainCanary(none, factOf(none), CANARY), false)
})

test('targetsExactObject and empty-request checks read the merged target and the sealed body', () => {
  const byQueryRecord = ex({ exchangeId: 'q', seq: 1, query: { record: OBJ } })
  assert.equal(targetsExactObject(byQueryRecord, OBJ, factOf(byQueryRecord)), true)
  assert.equal(targetsExactObject(byQueryRecord, OBJ), true)
  assert.equal(hasEmptyQuery(byQueryRecord, factOf(byQueryRecord)), false)
  const byJsonBody = ex({
    exchangeId: 'j',
    seq: 2,
    method: 'POST',
    requestBody: { ref: { id: OBJ } },
  })
  assert.equal(targetsExactObject(byJsonBody, OBJ), true)
  assert.equal(hasEmptyReqBody(factOf(byJsonBody)), false)
  const byTextBody = ex({ exchangeId: 't', seq: 3, method: 'POST', requestBody: `ref=${OBJ}` })
  assert.equal(targetsExactObject(byTextBody, OBJ), true)
  const plain = ex({ exchangeId: 'p', seq: 4, requestBody: '   ' })
  assert.equal(targetsExactObject(plain, OBJ), false)
  assert.equal(hasEmptyQuery(plain, factOf(plain)), true)
  assert.equal(hasEmptyReqBody(factOf(plain)), true)
})
