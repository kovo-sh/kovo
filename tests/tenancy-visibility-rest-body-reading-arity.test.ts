/**
 * Post-merge R1 (pmr-c653944758e6, pmr-f9c051aca43e): `sameBodyReading` / `vetoBodyMayAlias` have exactly one REST
 * policy and no caller-selectable option. The landed `compareRest` / `checkRestBody` flags had no production caller, so
 * they were deleted: a REST credit binds distinct unambiguous bodies (the object is addressed by path/query), and a
 * REST veto always may alias. A stray third argument is a type error and never re-arms a hidden REST body comparison.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  sameBodyReading,
  vetoBodyMayAlias,
} from '../src/server/kernel/support/tenancy-visibility-helpers.ts'

const rest = (id: string, seq: number, requestBody: string): OracleExchangeLike => ({
  exchangeId: id,
  seq,
  sentOrder: seq * 2 - 1,
  doneOrder: seq * 2,
  origin: 'http://127.0.0.1:4432',
  method: 'POST',
  path: '/api/v1/docs/doc_1/export',
  requestHeaders: { authorization: `Bearer tok-${id}`, 'content-type': 'application/json' },
  requestBody,
  status: 403,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"error":"forbidden"}',
  responseJson: { error: 'forbidden' },
  actorPersona: id,
  actorTenant: `tenant-${id}`,
})

const facts = (...xs: OracleExchangeLike[]): FactExchange[] => {
  const g = buildOracleFactGraph(xs)
  return xs.map(x => g.exchangesById.get(oracleFactId(x))!)
}

describe('tenancy-visibility REST body reading has one policy (no dead option flags)', () => {
  it('REST credit binds distinct unambiguous bodies; ambiguous duplicate-key bodies still fail closed', () => {
    const [a, b, dup] = facts(
      rest('a', 1, '{"format":"pdf"}'),
      rest('b', 2, '{"format":"csv"}'),
      rest('dup', 3, '{"format":"pdf","format":"csv"}'),
    )
    assert.equal(a!.transport, 'rest')
    assert.equal(sameBodyReading(a!, b!), true)
    assert.equal(sameBodyReading(a!, dup!), false)
    // @ts-expect-error -- no caller-selectable REST body comparison exists
    assert.equal(sameBodyReading(a!, b!, true), true)
  })

  it('REST veto always may alias, regardless of body text', () => {
    const [a, b] = facts(rest('a', 1, '{"format":"pdf"}'), rest('b', 2, '{"format":"csv"}'))
    assert.equal(vetoBodyMayAlias(a!, b!), true)
    // @ts-expect-error -- no caller-selectable REST body veto check exists
    assert.equal(vetoBodyMayAlias(a!, b!, true), true)
  })
})
