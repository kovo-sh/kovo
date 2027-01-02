/**
 * P1 candidate 8 (proof): `bodyNamesId` reads the fact graph's double-parsed `responseJson` and compares leaves with
 * `String(l.value) === id`. A raw JSON number id past 2^53 (snowflake ids) rounds on parse, and a duplicate-key body
 * keeps only its last value, so a response that names the id on the sealed wire reads as `'absent'` — the only verdict
 * that lifts a counter-evidence veto. Correct behavior: such a body is `'names'` or `'unknown'`, never `'absent'`.
 * Clean twins (exact-precision ids, bodies that never name the id) keep their verdicts.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { bodyNamesId } from '../src/server/kernel/support/response-body-names.ts'

const ORIGIN = 'http://127.0.0.1:4561'
const JSON_HDR = { 'content-type': 'application/json' }
const SNOWFLAKE = '1234567890123456789'

function raw(id: string, seq: number, body: string): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: `/app/${id}`,
    actorPersona: 'principal_a',
    tenant: 'org-a',
    status: 200,
    requestHeaders: { cookie: 'sid=a' },
    attestedAuthHeaders: ['cookie'],
    responseHeaders: JSON_HDR,
    responseBody: body,
  }
}
function sealed(raws: readonly RawFactExchangeInput[]) {
  const g = buildEvidenceFactGraph({ exchanges: [...raws] })
  assert.equal(g.integrity.ok, true)
  const v = sealFactCustodyView(g.exchanges)
  assert.ok(v, 'sealed')
  return { v, fx: (id: string) => g.exchangesById.get(id)! as FactExchange }
}

describe('bodyNamesId: lossy JSON decode never proves absence', () => {
  const { v, fx } = sealed([
    raw('snowflake', 1, `{"id":${SNOWFLAKE}}`),
    raw('dupKey', 2, '{"id":"X","id":"Y"}'),
    raw('exactNum', 3, '{"id":42}'),
    raw('otherSnowflake', 4, '{"id":"9999999999999999999"}'),
    raw('otherStr', 5, '{"id":"Z"}'),
  ])

  test('clean twins: exact-precision ids name, bodies without the id stay absent', () => {
    assert.equal(bodyNamesId(v, fx('exactNum'), '42'), 'names')
    assert.equal(bodyNamesId(v, fx('dupKey'), 'Y'), 'names')
    assert.equal(bodyNamesId(v, fx('otherSnowflake'), SNOWFLAKE), 'absent')
    assert.equal(bodyNamesId(v, fx('otherStr'), 'X'), 'absent')
  })

  test('a JSON number id past 2^53 on the wire is not read as absent', () => {
    assert.notEqual(
      String(JSON.parse(`{"id":${SNOWFLAKE}}`).id),
      SNOWFLAKE,
      'premise: the double parse rounds',
    )
    assert.notEqual(bodyNamesId(v, fx('snowflake'), SNOWFLAKE), 'absent')
  })

  test('a duplicate-key body whose first value is the id is not read as absent', () => {
    assert.notEqual(bodyNamesId(v, fx('dupKey'), 'X'), 'absent')
  })
})
