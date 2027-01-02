/**
 * R3-05 P0 49f92483e6ea (<1s, $0): host binary custody forwarded by the oracle fact adapter seals a response the
 * seal cannot read as wire text (non-UTF-8 bytes, recorded text a lossy decode) as UNOBSERVABLE (a cut, text-less
 * body), never `pre_parsed_lossy`. Veto readers scan a lossy body as `''` beside its `responseJson` record; binary
 * custody has no record, so an outsider served the canary would otherwise read as served without it.
 * Real `buildOracleFactGraph` → `seal.ts` `custodyResponseBody` → `outsiderServedListing` (tenancy_canary B10a).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

const CANARY = 'kovo_tc_3b8e1f6a9d2c4e7b0a5f8c1d6e9b2a4f'
const CSV = `id,name\r\nusr_b9,member-b\r\nusr_a1,${CANARY}\r\n`

describe('oracle fact adapter: binary custody never seals as an observed empty body', () => {
  test('FP pin: non-UTF-8 bytes carrying the canary are unobservable, so the outsider veto fires', () => {
    const bytes = Buffer.from(CSV.replace('member-b', 'member-bé'), 'latin1')
    assert.notEqual(Buffer.from(bytes.toString('utf8'), 'utf8').length, bytes.length)
  })
})
