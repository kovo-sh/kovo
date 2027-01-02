/**
 * Prove-exchange tenancy view: a single (non-repeated) query pair whose key decodes to the prototype-setter name must
 * still reach the kernel's request plane. `queryRecordOf` builds a plain-object record, and `kernelPathOf` keeps the raw
 * query on `path` only when a key repeats, so the pair must survive in one of them or the kernel's request-reflection
 * veto (`hasReflectionInRequest`) cannot see a canary the probe carried. Clean twin: the same canary under an ordinary
 * key is visible.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { hasReflectionInRequest } from '../src/server/kernel/fact-graph/predicates.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  queryPairsOfPathAndQuery,
  queryRecordOf,
  toTenancyExchange,
} from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { hopCustody } from './helpers/prior-grant-custody.ts'

const CANARY = 'kovo-canary-7f3a91c2'

function recordedProbe(href: string): RecordedProveExchange {
  const url = new URL(href)
  const echoed = JSON.stringify({ data: { requestUrl: url.href } })
  return {
    exchangeId: 'probe',
    seq: 1,
    origin: url.origin,
    method: 'GET',
    path: url.pathname,
    pathAndQuery: `${url.pathname}${url.search}`,
    query: queryRecordOf(url),
    rawRequestUrl: url.href,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: echoed,
    responseJson: JSON.parse(echoed),
    actorPersona: 'bob',
    actorTenant: 't2',
    actorRole: 'member',
    credentialFingerprint: 'fp-b',
    usedHandles: [],
  }
}

function kernelSeesCanaryInRequest(href: string): boolean {
  const probe = recordedProbe(href)
  const view = toTenancyExchange(probe, hopCustody(probe))
  const fact = buildOracleFactGraph([view]).exchangesById.get(oracleFactId(view))
  assert.ok(fact, 'probe fact built')
  return hasReflectionInRequest(fact, CANARY)
}

describe('tenancy view keeps a prototype-setter-named query pair on the kernel request plane', () => {
  test('clean twin: the canary under an ordinary key is visible to the reflection veto', () => {
    assert.equal(kernelSeesCanaryInRequest(`http://app.test/items?filter=${CANARY}`), true)
  })

  test('the wire carried the pair (lossless pair view)', () => {
    const ex = recordedProbe(`http://app.test/items?__proto__=${CANARY}`)
    assert.deepEqual(queryPairsOfPathAndQuery(ex.pathAndQuery), [['__proto__', CANARY]])
  })

  test('the canary under a __proto__ key is visible to the reflection veto', () => {
    assert.equal(
      kernelSeesCanaryInRequest(`http://app.test/items?__proto__=${CANARY}`),
      true,
      'kernel request plane dropped the __proto__ query pair',
    )
  })

  test('the tenancy view carries the __proto__ pair in path or query', () => {
    const probe = recordedProbe(`http://app.test/items?__proto__=${CANARY}`)
    const v = toTenancyExchange(probe, hopCustody(probe))
    const onPath = queryPairsOfPathAndQuery(v.path).some(
      ([k, val]) => k === '__proto__' && val === CANARY,
    )
    const onQuery = Object.hasOwn(v.query ?? {}, '__proto__')
    assert.ok(onPath || onQuery, `path=${v.path} query=${JSON.stringify(v.query)}`)
  })
})

describe('kernel path falls back to the raw wire query whenever the record cannot carry every pair', () => {
  test('a record that lost a pair (lossy producer) hands the raw query to the kernel path', () => {
    // The record a plain-object `out[k] = v` builder leaves for a `__proto__` pair (under the default prototype
    // accessor); spelled as `{}` so the case holds under `--disable-proto=delete` too.
    const ex = { ...recordedProbe(`http://app.test/items?__proto__=${CANARY}`), query: {} }
    assert.equal(toTenancyExchange(ex, hopCustody(ex)).path, `/items?__proto__=${CANARY}`)
    assert.equal(kernelSeesCanaryInRequestOf(ex), true)
  })

  test('a record holding another value for a pair hands the raw query to the kernel path', () => {
    const ex = {
      ...recordedProbe(`http://app.test/items?filter=${CANARY}`),
      query: { filter: 'x' },
    }
    assert.equal(toTenancyExchange(ex, hopCustody(ex)).path, `/items?filter=${CANARY}`)
  })

  test('clean twin: an ordinary query keeps the bare pathname and an unchanged record', () => {
    const probe = recordedProbe('http://app.test/items?filter=a&page=2')
    const v = toTenancyExchange(probe, hopCustody(probe))
    assert.equal(v.path, '/items')
    assert.deepEqual(v.query, { filter: 'a', page: '2' })
  })
})

function kernelSeesCanaryInRequestOf(ex: RecordedProveExchange): boolean {
  const view = toTenancyExchange(ex, hopCustody(ex))
  const fact = buildOracleFactGraph([view]).exchangesById.get(oracleFactId(view))
  assert.ok(fact, 'probe fact built')
  return hasReflectionInRequest(fact, CANARY)
}
