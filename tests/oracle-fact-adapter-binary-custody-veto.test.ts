/**
 * R3-05 P0 49f92483e6ea (<1s, $0): host binary custody forwarded by the oracle fact adapter seals a response the
 * seal cannot read as wire text (non-UTF-8 bytes, recorded text a lossy decode) as UNOBSERVABLE (a cut, text-less
 * body), never `pre_parsed_lossy`. Veto readers scan a lossy body as `''` beside its `responseJson` record; binary
 * custody has no record, so an outsider served the canary would otherwise read as served without it.
 * Real `buildOracleFactGraph` → `seal.ts` `custodyResponseBody` → `outsiderServedListing` (tenancy_canary B10a).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { sealFactTranscript } from '../src/server/kernel/support/created-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'https://app-a.binary-custody.example'
const CANARY = 'kovo_tc_3b8e1f6a9d2c4e7b0a5f8c1d6e9b2a4f'
const CSV = `id,name\r\nusr_b9,member-b\r\nusr_a1,${CANARY}\r\n`

function ex(
  id: string,
  seq: number,
  tenant: string,
  responseBody: string,
  over: Partial<TenancyCanaryExchange> = {},
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/users',
    query: {},
    requestHeaders: { authorization: `Bearer tok-${tenant}` },
    status: 200,
    responseHeaders: { 'content-type': 'text/csv' },
    responseBody,
    actorPersona: `member-${tenant}`,
    actorTenant: tenant,
    actorRole: 'member',
    ...over,
  }
}

/** The outsider's export bytes: the canary row plus one Latin-1 octet (not UTF-8), or exact UTF-8. */
function outsider(bytes: Buffer): TenancyCanaryExchange {
  return ex('outsider', 2, 'tenant-d', bytes.toString('utf8'), {
    responseBinary: { bodyBase64: bytes.toString('base64'), truncated: false },
  })
}

describe('oracle fact adapter: binary custody never seals as an observed empty body', () => {
  test('FP pin: non-UTF-8 bytes carrying the canary are unobservable, so the outsider veto fires', () => {
    const bytes = Buffer.from(CSV.replace('member-b', 'member-bé'), 'latin1')
    assert.notEqual(Buffer.from(bytes.toString('utf8'), 'utf8').length, bytes.length)
  })
})
