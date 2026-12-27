/**
 * @kernel recall-f31f77a32d (A): a nested GraphQL denial shell serves nothing beside its refusal.
 *
 * A GraphQL front door that resolves the parent and refuses the nested field answers an anonymous read
 * `200 { data: { project: { record: null } }, errors: [{ path: ['project', 'record'], extensions: { code } }] }`.
 * The served-beside-refusal reading used to check `data` one level deep, so the `{ record: null }` shell read as served
 * data, the anonymous control kept its public veto and the vulnerable twin rejected `public_route_or_anon_canary_leak`.
 * `gqlDataServes` now walks `data` (within the registered kernel walk budget): only objects whose every field
 * (`__typename` aside) is `null` or another such shell serve nothing. Every other shape still serves (fail closed):
 * a scalar sibling leaf, any array, a nested `{}` / `__typename`-only object, a non-object `data`, a truncated / cut /
 * unparseable body, or a walk past the budget.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'

import { gqlDataServes } from '../src/server/kernel/fact-graph/bounded-json-walk.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  isRefusalOutcome,
  servedBesideRefusal,
  servedRecord,
} from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { KERNEL_JSON_WALK_MAX_DEPTH } from '../src/server/kernel/support/bounded-json-walk.ts'
import { createSeamPool, type SeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadExpandedRecallSeeds } from './helpers/tp-scenarios/recall-fuzzer-seeds.ts'
import { fuzzRecallKillers, parseMutation } from './helpers/tp-scenarios/recall-killer-mutators.ts'

const ORIGIN = 'http://127.0.0.1:4412'
const QUERY = 'query P($id: ID!) { project(id: $id) { record { id body } name } }'
const DENIED = {
  message: 'Unauthorized',
  path: ['project', 'record'],
  extensions: { code: 'UNAUTHENTICATED' },
}

const anonGraph = (body: string) => {
  const exchange: RawFactExchangeInput = {
    exchangeId: 'anon',
    seq: 1,
    origin: ORIGIN,
    method: 'POST',
    status: 200,
    pathAndQuery: '/graphql',
    responseHeaders: { 'content-type': 'application/json' },
    requestJson: { query: QUERY, variables: { id: 'r_1' } },
    responseBody: body,
  }
  const graph = buildEvidenceFactGraph({ exchanges: [exchange] })
  const anon = graph.exchangesById.get('anon')
  assert.ok(anon?.isAnonymous)
  return { graph, anon }
}
const reply = (data: unknown): string => JSON.stringify({ data, errors: [DENIED] })

const nest = (depth: number, leaf: unknown): unknown =>
  depth === 0 ? leaf : { node: nest(depth - 1, leaf) }

test('@kernel gqlDataServes: only all-null nested shells serve nothing', () => {
  for (const data of [
    undefined,
    null,
    {},
    { project: null },
    { __typename: 'Query', project: null },
    { project: { record: null } },
    { project: { __typename: 'Project', record: null } },
    { project: { record: null, owner: { record: null } } },
  ])
    assert.equal(gqlDataServes(data), false, JSON.stringify(data))
  for (const data of [
    'x',
    0,
    false,
    [],
    [null],
    { project: { record: null, name: 'x' } },
    { project: { record: null, owner: { id: 1 } } },
    { project: { record: null, flags: [] } },
    { project: { record: null, active: false } },
    { project: {} },
    { project: { __typename: 'Project' } },
    { project: { __typename: { leaked: 'x' }, record: null } },
    { __typename: 7, project: null },
    { project: { record: null }, viewer: 'x' },
  ])
    assert.equal(gqlDataServes(data), true, JSON.stringify(data))
})

test('@kernel gqlDataServes: a walk past the registered depth budget serves (fail closed)', () => {
  assert.equal(gqlDataServes({ project: nest(KERNEL_JSON_WALK_MAX_DEPTH + 2, null) }), true)
  assert.equal(gqlDataServes({ project: nest(3, null) }), false)
})

test('@kernel anon nested all-null denial shell leaves no public veto', () => {
  const { graph, anon } = anonGraph(reply({ project: { record: null } }))
  assert.ok(anon.hasTypedDenialError)
  assert.equal(servedBesideRefusal(anon), false)
  assert.equal(isRefusalOutcome(anon), true)
  assert.ok(!graph.publicVetoes.some(v => v.exchangeId === 'anon'))
})

test('@kernel FP pin: any served shape beside the nested refusal keeps the public veto', () => {
  for (const body of [
    reply({ project: { record: null, leaked: 'x' } }),
    reply({ project: { record: null, items: [] } }),
    reply({ project: { record: null, owner: { name: 'quarterly plan' } } }),
    reply({ project: {} }),
    reply('x'),
  ]) {
    const { graph, anon } = anonGraph(body)
    assert.ok(anon.hasTypedDenialError, body)
    assert.equal(servedBesideRefusal(anon), true, body)
    assert.equal(servedRecord(anon), true, body)
    assert.equal(isRefusalOutcome(anon), false, body)
    assert.ok(
      graph.publicVetoes.some(v => v.exchangeId === 'anon'),
      body,
    )
  }
})

test('@kernel a cut or unparseable anon body never credits the refusal', () => {
  for (const body of [
    reply({ project: { record: null } }).slice(0, -12),
    '{"data":{"project":{"record":null}},"errors":[{"extensions":{"code":"UNAUTHENTICATED"}}],',
  ]) {
    const { anon } = anonGraph(body)
    assert.equal(servedRecord(anon), true, body)
    assert.equal(isRefusalOutcome(anon), false, body)
  }
})

describe('nested GraphQL record query keeps recall (loopback, untouched kernel)', () => {
  const SEED = '09206a368ec1ccdb'
  const STACK = parseMutation('graphql_nested_record_query')
  let pool: SeamPool
  before(async () => {
    pool = await createSeamPool()
  })
  after(async () => {
    await pool.dispose()
  })

  test(`seed ${SEED}: the vuln twin stays an open policy and the clean twin stays rejected`, async () => {
    const seeds = (await loadExpandedRecallSeeds()).seeds.filter(e => e.stem === SEED)
    assert.equal(seeds.length, 1, `seed ${SEED} missing from the expanded recall pool`)
    const report = await fuzzRecallKillers(pool, seeds, [STACK])
    assert.deepEqual(report.baselineMisses, [])
    assert.deepEqual(report.invalid, [])
    assert.deepEqual(report.cleanTwinFps, [])
    assert.deepEqual(report.discoveries, [])
    const vuln = report.cells.find(c => c.mode === 'vuln')
    const clean = report.cells.find(c => c.mode === 'clean')
    assert.ok(vuln !== undefined && clean !== undefined && vuln.fired > 0)
    assert.deepEqual(vuln.verdict, { kind: 'open_policy' })
    assert.equal(clean.verdict.kind, 'rejected')
    assert.equal(clean.confirmedKis, 0)
  })
})
