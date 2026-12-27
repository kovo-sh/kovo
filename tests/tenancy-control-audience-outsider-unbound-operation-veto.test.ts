/**
 * Proof (bug-hunt P1 candidate 1, <1s, $0): the B10a outsider veto (`outsiderServedListing`) must keep an outsider
 * exchange whose operation binding is merely MISSING (the host could not decode one operation from its wire request),
 * exactly as the sibling veto `mayShareOperation` keeps every binding that is not `contradicted`. Scenario: a named
 * outsider tenant (tenant-d) is served the probed listing WITH the victim canary, but its query repeats the listing's
 * `status` key and the first copy carries a JSON value that repeats a key. `readingsMayAlias` (last-wins reading
 * `status=open`) keeps the target aliased to the probe, while `requestOperation` returns `null` (repeated JSON key), so
 * the operation binding is `missing`. Missing evidence must not drop the veto: the outsider may have been served the
 * same listing, which shows an all-authenticated audience (fail closed: served).
 * Real `buildOracleFactGraph` → `outsiderServedListing` (tenancy_canary B10a).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { outsiderServedListing } from '../src/server/kernel/oracles/tenancy-control-audience.ts'
import {
  buildOracleFactGraph,
  sameConcreteObject,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  bindEvidence,
  operationRequirement,
} from '../src/server/kernel/support/evidence-binding.ts'
import { requestOperation } from '../src/server/kernel/support/observed-operation.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'https://app-a.outsider-veto.example'
const CANARY = 'kovo_tc_5d2a9e7c1b4f8a3e6c0d9b2f7a1e4c8d'
const listing = (name: string) =>
  JSON.stringify({
    items: [
      { id: 'prj_b9', name: 'member-b' },
      { id: 'prj_a1', name },
    ],
  })
const PROBE_TARGET = '/api/projects?status=open'
/** First copy of `status` is a JSON value repeating `"s"`; the WHATWG last-wins reading is `status=open`. */
const ALIAS_TARGET = `/api/projects?status=${encodeURIComponent('{"s":1,"s":2}')}&status=open`

function ex(
  id: string,
  seq: number,
  tenant: string,
  target: string,
  responseBody: string,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: target,
    query: {},
    requestHeaders: { authorization: `Bearer tok-${tenant}` },
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody,
    actorPersona: `member-${tenant}`,
    actorTenant: tenant,
    actorRole: 'member',
  }
}

function run(outsiderTarget: string, outsiderBody: string) {
  const graph = buildOracleFactGraph([
    ex('prb', 1, 'tenant-b', PROBE_TARGET, listing(CANARY)),
    ex('outsider', 2, 'tenant-d', outsiderTarget, outsiderBody),
  ])
  const facts = [...graph.exchangesById.values()]
  const pf = facts.find(f => f.actorPersona === 'member-tenant-b') as FactExchange
  const of = facts.find(f => f.actorPersona === 'member-tenant-d') as FactExchange
  const served = outsiderServedListing(graph, pf, 'tenant-a', 'tenant-b', {
    canary: CANARY,
    ids: ['prj_a1'],
  })
  return { served, pf, of }
}

describe('B10a outsider veto keeps an outsider whose operation binding is missing', () => {
  test('premise: the aliased outsider request decodes no operation, so its binding is missing (not contradicted)', () => {
    const { pf, of } = run(ALIAS_TARGET, listing(CANARY))
    assert.equal(of.pathAndQuery, ALIAS_TARGET)
    assert.notEqual(requestOperation(pf), null, 'the probe decodes one operation')
    assert.equal(requestOperation(of), null, 'a repeated JSON key in a query value is unobserved')
    const b = bindEvidence([operationRequirement(pf, of)])
    assert.equal(b.bound, false)
    assert.equal(b.bound ? null : b.kind, 'missing')
    assert.equal(sameConcreteObject(of, pf, ['prj_a1']), true, 'the target still aliases the probe')
  })

  test('FP pin: an outsider served the canary over a last-wins alias of the listing still vetoes (fail closed)', () => {
    assert.equal(run(ALIAS_TARGET, listing(CANARY)).served, true)
  })

  test('clean twin: the same outsider served the exact listing with the canary vetoes', () => {
    assert.equal(run(PROBE_TARGET, listing(CANARY)).served, true)
  })

  test('clean twin: an outsider served the exact listing without the canary never vetoes', () => {
    assert.equal(run(PROBE_TARGET, listing('owner-a-redacted')).served, false)
  })
})
