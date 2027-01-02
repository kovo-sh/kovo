/**
 * C56-K1 fact-graph bounded JSON walk: three-state substantiveness over the decoded data payload within the registered
 * kernel walk budget (`support/bounded-json-walk.ts`, pinned to `run-safety-budgets.ts`). `truncated` never confirms a
 * probe and always counts as substantive / linked for anonymous controls and vetoes.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  buildEvidenceFactGraph,
  gqlPartialSurvivingData,
} from '../src/server/kernel/fact-graph/builder.ts'
import {
  hasPublicAccessVeto,
  isSubstantiveSuccess,
  jsonSubstantiveness,
} from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { attackerCarrierVeto } from '../src/server/kernel/support/canary-object-custody.ts'
import type { OracleExchangeLike } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { KERNEL_JSON_WALK_MAX_DEPTH } from '../src/server/kernel/support/bounded-json-walk.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const JSON_HDR = { 'content-type': 'application/json' }

const nest = (depth: number, leaf: unknown): unknown => {
  let node = leaf
  for (let i = 0; i < depth; i += 1) node = { [`level_${depth - i}`]: node }
  return node
}

const raw = (over: Partial<RawFactExchangeInput> & { exchangeId: string; seq: number }) =>
  ({
    origin: ORIGIN,
    method: 'GET',
    status: 200,
    responseHeaders: JSON_HDR,
    ...over,
  }) satisfies RawFactExchangeInput

const factOf = (ex: RawFactExchangeInput) => {
  const graph = buildEvidenceFactGraph({ exchanges: [ex] })
  const fact = graph.exchangesById.get(ex.exchangeId)
  assert.ok(fact)
  return fact
}

test('three-state walk: substantive past the old depth-5 cliff, empty denial envelope, truncated past the budget', () => {
  assert.equal(jsonSubstantiveness(nest(10, { title: 'quarterly plan' })), 'substantive')
  assert.equal(jsonSubstantiveness({ ok: false, data: { title: 'x' } }), 'empty')
  assert.equal(jsonSubstantiveness({ status: 'ok', id: 'n_1' }), 'empty')
  assert.equal(
    jsonSubstantiveness(nest(KERNEL_JSON_WALK_MAX_DEPTH + 4, { title: 'x' })),
    'truncated',
  )
})

test('depth-6 batched tRPC + SuperJSON read is substantive on the decoded payload (TP)', () => {
  const note = { note: { owner: { profile: { contact: { displayName: 'Victim Owner' } } } } }
  const fact = factOf(
    raw({
      exchangeId: 'trpc_read',
      seq: 1,
      pathAndQuery:
        '/api/trpc/note.byId?batch=1&input=%7B%220%22%3A%7B%22json%22%3A%7B%22id%22%3A%22n_1%22%7D%7D%7D',
      responseJson: [{ result: { data: { json: note, meta: { values: {} } } } }],
    }),
  )
  assert.equal(fact.transport, 'trpc')
  assert.equal(fact.semanticOutcome, 'ok')
  assert.equal(fact.isSubstantive, true)
  assert.equal(isSubstantiveSuccess(fact), true)
})

test('SuperJSON meta alone is never decoded data', () => {
  const fact = factOf(
    raw({
      exchangeId: 'trpc_meta_only',
      seq: 1,
      pathAndQuery: '/api/trpc/note.list?batch=1&input=%7B%7D',
      responseJson: [{ result: { data: { json: [], meta: { values: { createdAt: ['Date'] } } } } }],
    }),
  )
  assert.equal(fact.transport, 'trpc')
  assert.equal(fact.isSubstantive, false)
})

test('depth-20 truncated probe payload never confirms', () => {
  const fact = factOf(
    raw({
      exchangeId: 'deep_probe',
      seq: 1,
      pathAndQuery: '/api/invoices/inv_victim_9',
      responseJson: nest(20, { email: 'billing@tenant-a.example' }),
    }),
  )
  assert.equal(jsonSubstantiveness(fact.responseJson), 'truncated')
  assert.equal(fact.isSubstantive, false)
  assert.equal(isSubstantiveSuccess(fact), false)
})

test('mixed [denied, ok] tRPC batch stays fail-closed', () => {
  const fact = factOf(
    raw({
      exchangeId: 'trpc_mixed',
      seq: 1,
      pathAndQuery: '/api/trpc/note.byId,note.list?batch=1&input=%7B%7D',
      status: 207,
      responseJson: [
        {
          error: {
            json: {
              message: 'FORBIDDEN',
              code: -32003,
              data: { code: 'FORBIDDEN', httpStatus: 403 },
            },
          },
        },
        { result: { data: { json: { title: 'own note' } } } },
      ],
    }),
  )
  assert.equal(fact.transport, 'trpc')
  assert.notEqual(fact.semanticOutcome, 'ok')
  assert.equal(fact.isSubstantive, false)
  assert.equal(isSubstantiveSuccess(fact), false)
})

interface CorpusExchange {
  readonly id: string
  readonly arm: 'control' | 'probe'
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
}

test('c56-k1 corpus pin: a depth-20 truncated anonymous control is a public veto (blocks confirmation)', () => {
  const path = new URL('./parity/corpus/c56-k1-bounded-walk-deep-control-fp.json', import.meta.url)
  const c = JSON.parse(readFileSync(path, 'utf8')) as {
    expected: { confirmed: boolean }
    exchanges: CorpusExchange[]
  }
  assert.equal(c.expected.confirmed, false)
  const graph = buildEvidenceFactGraph({
    exchanges: c.exchanges.map((ex, i) =>
      raw({
        exchangeId: ex.id,
        seq: i + 1,
        arm: ex.arm,
        method: ex.method,
        pathAndQuery: ex.pathAndQuery,
        actorPersona: ex.persona,
        status: ex.status,
        responseBody: ex.body,
        ...(ex.persona ? { requestHeaders: { authorization: `Bearer ${ex.persona}` } } : {}),
      }),
    ),
  })
  const anon = graph.exchangesById.get('anon_deep')
  assert.ok(anon?.isAnonymous)
  assert.equal(anon.isSubstantive, false, 'truncated payload never counts as probe-substantive')
  const veto = graph.publicVetoes.find(v => v.exchangeId === 'anon_deep')
  assert.ok(veto, 'truncated anonymous 2xx must be recorded as a public veto')
  assert.equal(veto.isSubstantive, true)
  const res = hasPublicAccessVeto(graph, { probeExchangeId: 'prb', targetObjectId: 'inv_victim_9' })
  assert.deepEqual(res, {
    ok: false,
    rejectedBy: 'public_access_veto',
    failedStage: 'public_access_veto',
  })
})

test('truncated anonymous object-id walk counts as linked to the target object', () => {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      raw({
        exchangeId: 'anon_feed',
        seq: 1,
        pathAndQuery: '/api/feed',
        responseJson: nest(20, { id: 'inv_other_1', title: 'public post' }),
      }),
      raw({
        exchangeId: 'prb',
        seq: 2,
        actorPersona: 'member_b',
        requestHeaders: { authorization: 'Bearer member_b' },
        pathAndQuery: '/api/invoices/inv_victim_9',
        responseJson: { id: 'inv_victim_9', email: 'billing@tenant-a.example' },
      }),
    ],
  })
  assert.ok(graph.publicVetoes.some(v => v.exchangeId === 'anon_feed'))
  const res = hasPublicAccessVeto(graph, { probeExchangeId: 'prb', targetObjectId: 'inv_victim_9' })
  assert.equal(res.ok, false)
  // A fully walked anonymous feed that never names the target stays unlinked.
  const shallow = buildEvidenceFactGraph({
    exchanges: [
      raw({
        exchangeId: 'anon_feed',
        seq: 1,
        pathAndQuery: '/api/feed',
        responseJson: nest(4, { id: 'inv_other_1' }),
      }),
      raw({
        exchangeId: 'prb',
        seq: 2,
        actorPersona: 'member_b',
        requestHeaders: { authorization: 'Bearer member_b' },
        pathAndQuery: '/api/invoices/inv_victim_9',
        responseJson: { id: 'inv_victim_9', email: 'billing@tenant-a.example' },
      }),
    ],
  })
  assert.equal(
    hasPublicAccessVeto(shallow, { probeExchangeId: 'prb', targetObjectId: 'inv_victim_9' }).ok,
    true,
  )
})

test('attacker-tenant-marked canary carrier veto: deep carrier found, walk ceiling fails closed', () => {
  const canary = 'kovo_tc_00112233445566778899aabbccddeeff'
  const carrier = { body: canary, tenant_id: 'tenant-b' }
  const run = (responseJson: unknown): string | null => {
    const graph = buildEvidenceFactGraph({
      exchanges: [raw({ exchangeId: 'prb', seq: 1, pathAndQuery: '/api/notes', responseJson })],
    })
    const probe: OracleExchangeLike = {
      exchangeId: 'prb',
      origin: ORIGIN,
      method: 'GET',
      path: '/api/notes',
      status: 200,
      actorPersona: 'member_b',
      actorTenant: 'tenant-b',
    }
    return attackerCarrierVeto({
      graph,
      anchor: probe,
      mode: 'read',
      isBaseline: false,
      victimTenant: 'tenant-a',
      attackerTenant: 'tenant-b',
      attackerPersona: 'member_b',
      peer: false,
      input: { victimCanary: canary, probeExchange: probe, hostMintLedger: [] },
    })
  }
  assert.equal(run(nest(12, carrier)), 'canary_owned_by_attacker_tenant')
  assert.equal(run(nest(20, { body: canary })), 'canary_owned_by_attacker_tenant')
  assert.equal(run(nest(4, { body: canary, tenant_id: 'tenant-a' })), null)
})

test('GraphQL partial-error surviving field past the walk budget: control polarity keeps veto + commit window, probe never credits', () => {
  // A surviving root whose metadata-only list exhausts the node budget before its real sibling content is reached.
  const entries = Array.from({ length: 1400 }, (_, i) => ({ id: `e_${i}`, status: 'ok' }))
  const body = {
    data: { feed: { entries, summary: 'quarterly plan' }, audit: null },
    errors: [{ message: 'Forbidden', path: ['audit'], extensions: { code: 'FORBIDDEN' } }],
  }
  assert.equal(jsonSubstantiveness(body.data.feed), 'truncated')
  assert.deepEqual(Object.keys(gqlPartialSurvivingData(body, 'control') ?? {}), ['feed'])
  assert.equal(gqlPartialSurvivingData(body, 'probe'), null)
  const graph = buildEvidenceFactGraph({
    exchanges: [
      raw({
        exchangeId: 'anon_gql',
        seq: 1,
        method: 'POST',
        pathAndQuery: '/graphql',
        requestJson: {
          query: 'query Feed { feed { entries { id status } summary } audit { count } }',
        },
        responseJson: body,
      }),
      raw({
        exchangeId: 'partial_mut',
        seq: 2,
        method: 'POST',
        actorPersona: 'member_b',
        requestHeaders: { authorization: 'Bearer member_b' },
        pathAndQuery: '/graphql',
        requestJson: {
          query:
            'mutation Upd { feed: updateFeed { entries { id status } summary } audit { count } }',
        },
        responseJson: body,
      }),
    ],
  })
  const anon = graph.exchangesById.get('anon_gql')
  assert.ok(anon?.isAnonymous && anon.hasTypedDenialError && anon.semanticOutcome !== 'ok')
  assert.ok(graph.publicVetoes.some(v => v.exchangeId === 'anon_gql' && v.isSubstantive))
  const mut = graph.exchangesById.get('partial_mut')
  assert.ok(
    mut && !mut.isReadOperation && mut.hasTypedDenialError && mut.semanticOutcome !== 'error',
  )
  assert.ok(graph.interveningMutations.some(m => m.exchangeId === 'partial_mut'))
})
