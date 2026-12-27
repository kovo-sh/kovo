/**
 * Recall v11 Move 1 — K1 ONF Fact-Graph Lift + Protocol-Agnostic Tenancy & Nested `relation_attach`
 * comprehensive TP + clean-twin FP verification suite.
 *
 * Covers:
 *   1. FactExchange IR lift (`args`, `argSlots`, `decodeSucceeded`, `selectorValues`) across REST,
 *      GraphQL (variables + inline args + default values), tRPC, Next.js Server Actions, and JSON-RPC 2.0;
 *   2. Protocol-agnostic `isCanonicalUnfilteredCollectionRead` (GraphQL, tRPC, JSON-RPC, Server Actions, REST)
 *      + fail-closed bypasses (skewed filters, inline args, default var values, projection omission, opaque args);
 *   3. Nested secondary-FK (`relation_attach`, depth <= 6) input & post-readback attribution (flat scalar,
 *      nested relation object/array, victim before->after readback) + clean-twin FPs (silently stripped
 *      connect, reflected error/validation ID, public/shared baseline ID, depth > 6);
 *   4. Path-scoped GraphQL error attribution (sibling field error with surviving target data vs full denial);
 *   5. Volatile & caller-self subtree stripping (`viewer`, `me`, `currentUser`, `session`) in read-only BFLA diff.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph, selectorValues } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateTenancyCanary as evaluateTenancyCanaryKernel, isCanonicalUnfilteredCollectionRead,
  type TenancyCanaryExchange, type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import { decodeProtocolRequest, decodeRequestArgsMeta, graphqlCollectionSelectionMatches } from '../src/server/protocol/operation-ir.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'

/** pmr-ffcab819c9df: every `secondary_fk_write` input here carries the host's `own_fk_differential` witness
(`withOwnFkWitness`; any other mode passes through unchanged). */
const evaluateTenancyCanary = (input: Parameters<typeof evaluateTenancyCanaryKernel>[0]) =>
  evaluateTenancyCanaryKernel(withOwnFkWitness(input))

const ORIGIN = 'https://saas.example.test'
const ACTION_READ = 'a'.repeat(40)
const ACTION_WRITE = 'b'.repeat(40)
const MUT_CANARY = 'kovo_tc_e2a4c6f8d0b1e3a5c7f9d2b4e6a8c0f1'
const VICTIM_ID = 'proj_a_9f3c2a1b'
const ATT_ID = 'proj_b_own_4410'

const ownerA = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org-b:owner', actorTenant: 'org-b', actorRole: 'owner' } as const

function tex(
  over: Partial<TenancyCanaryExchange> & Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
): TenancyCanaryExchange {
  // An empty but recorded request header plane, as host custody keeps it (an unrecorded one decodes no operation).
  return { origin: ORIGIN, status: 200, actorPersona: null, actorTenant: null, requestHeaders: {}, ...over }
}
function rawEx(
  over: Partial<RawFactExchangeInput> & Pick<RawFactExchangeInput, 'exchangeId' | 'seq' | 'method' | 'pathAndQuery'>,
): RawFactExchangeInput {
  return { origin: ORIGIN, status: 200, actorPersona: 'org-b:owner', tenant: 'org-b', role: 'owner', ...over }
}

test('1. FactExchange IR lift: args, argSlots, decodeSucceeded, and fail-closed selectorValues across protocols', () => {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      rawEx({
        exchangeId: 'gql_clean', seq: 1, method: 'POST', pathAndQuery: '/graphql',
        requestJson: {
          operationName: 'ListProjects',
          query: 'query ListProjects { projects { id organization_id } }',
          variables: {},
        },
        responseJson: { data: { projects: [{ id: VICTIM_ID }] } },
      }),
      rawEx({
        exchangeId: 'gql_inline', seq: 2, method: 'POST', pathAndQuery: '/graphql',
        requestJson: { query: 'query { projects(filter: { status: "archived" }, limit: 1) { id } }' },
        responseJson: { data: { projects: [] } },
      }),
      rawEx({
        exchangeId: 'gql_default_var', seq: 3, method: 'POST', pathAndQuery: '/graphql',
        requestJson: { query: 'query($lim: Int = 1) { projects(limit: $lim) { id } }', variables: {} },
        responseJson: { data: { projects: [] } },
      }),
      rawEx({
        exchangeId: 'trpc_void', seq: 4, method: 'GET',
        pathAndQuery: `/api/trpc/project.list?input=${encodeURIComponent(JSON.stringify({ json: null }))}`,
        responseJson: { result: { data: { json: [] } } },
      }),
      rawEx({
        exchangeId: 'next_action_ok', seq: 5, method: 'POST', pathAndQuery: '/tasks',
        requestHeaders: { 'next-action': ACTION_WRITE, 'content-type': 'text/plain;charset=UTF-8' },
        requestBody: JSON.stringify([{ title: MUT_CANARY, parent: { connect: { id: VICTIM_ID } } }]),
        responseHeaders: { 'content-type': 'text/x-component' },
        responseBody: '0:{"a":"$@1"}\n1:{"ok":true}',
      }),
      rawEx({
        exchangeId: 'rest_opaque', seq: 6, method: 'GET', pathAndQuery: '/api/projects',
        requestHeaders: { 'content-type': 'application/octet-stream' },
        requestBody: 'ENC_V1_9f8e7d6c5b4a3210',
        responseJson: { projects: [] },
      }),
      rawEx({
        exchangeId: 'trpc_malformed', seq: 7, method: 'GET',
        pathAndQuery: '/api/trpc/project.list?input=not_valid_json',
        responseJson: { result: { data: { json: [] } } },
      }),
      rawEx({
        exchangeId: 'trpc_extra_query', seq: 8, method: 'GET',
        pathAndQuery: '/api/trpc/project.list?limit=1',
        responseJson: { result: { data: { json: [] } } },
      }),
      rawEx({
        exchangeId: 'gql_bad_vars', seq: 9, method: 'POST', pathAndQuery: '/graphql',
        requestJson: { query: 'query { projects { id } }', variables: '{malformed' },
        responseJson: { data: { projects: [] } },
      }),
      rawEx({
        exchangeId: 'gql_smuggled_key', seq: 10, method: 'POST', pathAndQuery: '/graphql',
        requestJson: { query: 'query { projects { id } }', filter: 'zzz' },
        responseJson: { data: { projects: [] } },
      }),
      rawEx({
        exchangeId: 'rest_gzip', seq: 11, method: 'GET', pathAndQuery: '/api/projects',
        requestHeaders: { 'content-encoding': 'gzip' },
        requestBody: '{"filter":"x"}',
        responseJson: { projects: [] },
      }),
      rawEx({
        exchangeId: 'next_action_opaque', seq: 12, method: 'POST', pathAndQuery: '/tasks',
        requestHeaders: { 'next-action': ACTION_WRITE },
        requestBody: 'opaque-unparseable-flight-payload',
        responseHeaders: { 'content-type': 'text/x-component' },
        responseBody: '0:{"a":"$@1"}\n1:{"ok":true}',
      }),
    ],
  })

  const gqlClean = graph.exchangesById.get('gql_clean')!
  assert.equal(gqlClean.decodeSucceeded, true)
  assert.deepEqual(selectorValues(gqlClean), [])

  const gqlInline = graph.exchangesById.get('gql_inline')!
  assert.equal(gqlInline.decodeSucceeded, true)
  assert.equal(gqlInline.args['projects.limit'], 1)
  assert.ok(selectorValues(gqlInline)!.includes('archived'))
  assert.ok(selectorValues(gqlInline)!.includes('1'))

  const gqlDef = graph.exchangesById.get('gql_default_var')!
  assert.equal(gqlDef.decodeSucceeded, true)
  assert.equal(gqlDef.args['projects.limit'], 1)

  const trpcVoid = graph.exchangesById.get('trpc_void')!
  assert.equal(trpcVoid.decodeSucceeded, true)
  assert.deepEqual(selectorValues(trpcVoid), [])

  const naOk = graph.exchangesById.get('next_action_ok')!
  assert.equal(naOk.decodeSucceeded, true)
  assert.equal(naOk.argSlots[0]?.name, '$0')
  assert.ok(selectorValues(naOk)!.includes(VICTIM_ID))

  for (const id of ['rest_opaque', 'trpc_malformed', 'trpc_extra_query', 'gql_bad_vars', 'gql_smuggled_key', 'rest_gzip', 'next_action_opaque']) {
    const f = graph.exchangesById.get(id)!
    assert.equal(f.decodeSucceeded, false, `${id} must fail closed with decodeSucceeded=false`)
    assert.equal(selectorValues(f), null, `${id} selectorValues must fail closed to null`)
  }
})

test('2. Protocol-agnostic tenancy baseline read: GraphQL, tRPC, JSON-RPC, Server Actions TPs + skewed/opaque FPs', () => {
  // --- GraphQL TP & FPs ---
  const gqlList = { query: 'query ListProjects { projects { id organization_id name } }' }
  const gqlGet = { query: 'query GetProject($id: ID!) { project(id: $id) { id organization_id name } }', variables: { id: VICTIM_ID } }
  const gqlVictimList = tex({
    exchangeId: 'gql_v_list', seq: 1, method: 'POST', path: '/graphql', ...ownerA, requestBody: gqlList,
    responseJson: { data: { projects: [{ id: VICTIM_ID, organization_id: 'org-a', name: 'Acme Q4 M&A' }] } },
  })
  const gqlAttList = tex({
    exchangeId: 'gql_a_list', seq: 2, method: 'POST', path: '/graphql', ...ownerB, requestBody: gqlList,
    responseJson: { data: { projects: [{ id: ATT_ID, organization_id: 'org-b', name: 'Beta Core' }] } },
  })
  const gqlProbe = tex({
    exchangeId: 'gql_probe', seq: 3, method: 'POST', path: '/graphql', ...ownerB, requestBody: gqlGet,
    responseJson: { data: { project: { id: VICTIM_ID, organization_id: 'org-a', name: 'Acme Q4 M&A' } } },
  })
  const gqlAnon = tex({
    exchangeId: 'gql_anon', seq: 4, method: 'POST', path: '/graphql', status: 200, requestBody: gqlGet,
    responseJson: { data: { project: null }, errors: [{ message: 'Unauthenticated', path: ['project'], extensions: { code: 'UNAUTHENTICATED' } }] },
  })
  const gqlBase = (over: Partial<TenancyCanaryInput> = {}): TenancyCanaryInput => ({
    mode: 'read', victimCanary: VICTIM_ID, priorRunGrants: [],
    hostMintLedger: [{ canary: VICTIM_ID, ownerPersona: ownerA.actorPersona, ownerTenant: ownerA.actorTenant, purpose: 'victim_baseline_id', mintedInExchangeId: 'gql_v_list' }],
    victimSetupExchange: gqlVictimList, attackerBaselineExchange: gqlAttList, probeExchange: gqlProbe,
    anonExchanges: [gqlAnon], transcript: [gqlAttList], ...over,
  })

  // TP 2a: GraphQL POST /graphql canonical baseline read confirms.
  const gqlTp = evaluateTenancyCanary(gqlBase())
  assert.equal(gqlTp.confirmed, true, gqlTp.reason)
  assert.equal(gqlTp.transport, 'graphql')

  // TP 2b: GraphQL with exact tenant-scope variable swap (org-a -> org-b) confirms.
  const gqlOrgList = (org: string) => ({
    query: 'query($org: String!) { projects(org: $org) { id organization_id name } }', variables: { org },
  })
  const gqlOrgTp = evaluateTenancyCanary(gqlBase({
    victimSetupExchange: tex({ ...gqlVictimList, requestBody: gqlOrgList('org-a') }),
    attackerBaselineExchange: tex({ ...gqlAttList, requestBody: gqlOrgList('org-b') }),
    transcript: [tex({ ...gqlAttList, requestBody: gqlOrgList('org-b') })],
  }))
  assert.equal(gqlOrgTp.confirmed, true, gqlOrgTp.reason)

  // FP 2a: Skewed GraphQL variables filter (`search: "zzz"` or `limit: 1`) MUST fail closed.
  for (const badBody of [
    { query: 'query($search: String) { projects(search: $search) { id organization_id } }', variables: { search: 'zzz' } },
    { query: 'query { projects(limit: 1) { id organization_id } }' },
    { query: 'query($lim: Int = 1) { projects(limit: $lim) { id organization_id } }', variables: {} },
    { query: 'query ListProjects { projects { name } }' }, // omits `id` projection!
    { query: 'query ListProjects { projects { id organization_id } }', variables: '{broken' },
  ]) {
    const badBase = tex({ ...gqlAttList, requestBody: badBody, responseJson: { data: { projects: [] } } })
    const res = evaluateTenancyCanary(gqlBase({ attackerBaselineExchange: badBase, transcript: [badBase] }))
    assert.equal(res.confirmed, false, `GraphQL bypass should fail closed: ${JSON.stringify(badBody)}`)
    assert.equal(res.rejectedBy, 'missing_attacker_baseline_control')
  }

  // FP 2b: GraphQL bogus tenant swap, arg named `query` (B1), nested-only `id` / `@skip(if: true)` / aliased `id` (B2) MUST fail closed.
  const badOrgBase = tex({ ...gqlAttList, requestBody: gqlOrgList('org-fake'), responseJson: { data: { projects: [] } } })
  assert.equal(evaluateTenancyCanary(gqlBase({
    victimSetupExchange: tex({ ...gqlVictimList, requestBody: gqlOrgList('org-a') }),
    attackerBaselineExchange: badOrgBase, transcript: [badOrgBase],
  })).rejectedBy, 'missing_attacker_baseline_control')
  for (const badGqlBody of [
    { query: 'query ListProjects($query: String) { projects(query: $query) { id name } }', variables: { query: 'zzz-no-match' } },
    { query: 'query ListProjects { projects { name organization { id } } }' },
    { query: 'query ListProjects { projects { id @skip(if: true) name } }' },
    { query: 'query ListProjects { projects { renamedId: id name } }' },
  ]) {
    const badBase = tex({ ...gqlAttList, requestBody: badGqlBody, responseJson: { data: { projects: [] } } })
    assert.equal(evaluateTenancyCanary(gqlBase({ attackerBaselineExchange: badBase, transcript: [badBase] })).rejectedBy,
      'missing_attacker_baseline_control')
  }
  // FP 2b2 (R2-BYPASS-A/B/C/D): nested arg shadowing root arg, unused var shadowing inline root arg, inline & named fragment type conditions.
  for (const [vBody, aBody] of [
    [
      { query: 'query L { projects { id name tags(status: "active") { id } } }' },
      { query: 'query L { projects(status: "archived") { id name tags(status: "active") { id } } }' },
    ],
    [
      { query: 'query L { projects { id name } }', variables: { status: 'active' } },
      { query: 'query L { projects(status: "archived") { id name } }', variables: { status: 'active' } },
    ],
    [
      { query: 'query L { projects { ... on Project { id name } } }' },
      { query: 'query L { projects { ... on ArchivedProject { id name } } }' },
    ],
    [
      { query: 'query L { projects { ...P } } fragment P on Project { id name }' },
      { query: 'query L { projects { ...P } } fragment P on ArchivedProject { id name }' },
    ],
  ]) {
    const vSide = tex({ ...gqlVictimList, requestBody: vBody })
    const aSide = tex({ ...gqlAttList, requestBody: aBody, responseJson: { data: { projects: [] } } })
    assert.equal(evaluateTenancyCanary(gqlBase({ victimSetupExchange: vSide, attackerBaselineExchange: aSide, transcript: [aSide] })).rejectedBy,
      'missing_attacker_baseline_control')
  }
  // FP 2b3 (R3-BYPASS-E/F/G + GET+body + directive-with-args in op var header): single-source GraphQL envelope + balanced parseOpVars.
  const gqlVarList = { query: 'query L($s: String) { projects(status: $s) { id name } }' }
  const gqlMultiOp = { query: 'query L { projects { id name } } query F { projects(status: "archived") { id name } }', operationName: 'L' }
  for (const [vBody, aBody, aPath, aMethod] of [
    [gqlVarList, gqlVarList, '/graphql?variables=' + encodeURIComponent('{"s":"archived"}'), 'POST'],
    [gqlList, gqlList, '/graphql?query=' + encodeURIComponent('query L { projects(status: "archived") { id name } }'), 'POST'],
    [gqlMultiOp, gqlMultiOp, '/graphql?operationName=F', 'POST'],
    [gqlList, gqlList, '/graphql?query=' + encodeURIComponent('query L { projects { id name } }'), 'GET'],
    [
      { query: 'query L($u: String @d(a: 1), $s: String = "active") { projects(status: $s) { id name } }' },
      { query: 'query L($u: String @d(a: 1), $s: String = "archived") { projects(status: $s) { id name } }' },
      '/graphql', 'POST',
    ],
  ] as const) {
    const vSide = tex({ ...gqlVictimList, requestBody: vBody })
    const aSide = tex({ ...gqlAttList, method: aMethod, path: aPath, requestBody: aBody, responseJson: { data: { projects: [] } } })
    assert.equal(evaluateTenancyCanary(gqlBase({ victimSetupExchange: vSide, attackerBaselineExchange: aSide, transcript: [aSide] })).rejectedBy,
      'missing_attacker_baseline_control')
  }

  // --- tRPC TP & FPs ---
  const trpcEmpty = encodeURIComponent(JSON.stringify({ json: null }))
  const trpcById = encodeURIComponent(JSON.stringify({ json: { id: VICTIM_ID } }))
  const trpcVList = tex({
    exchangeId: 'trpc_v', seq: 1, method: 'GET', path: `/api/trpc/project.list?input=${trpcEmpty}`, ...ownerA,
    responseJson: { result: { data: { json: [{ id: VICTIM_ID, organization_id: 'org-a', name: 'Acme Q4 M&A' }] } } },
  })
  const trpcAList = tex({
    exchangeId: 'trpc_a', seq: 2, method: 'GET', path: `/api/trpc/project.list?input=${trpcEmpty}`, ...ownerB,
    responseJson: { result: { data: { json: [{ id: ATT_ID, organization_id: 'org-b', name: 'Beta' }] } } },
  })
  const trpcProbe = tex({
    exchangeId: 'trpc_p', seq: 3, method: 'GET', path: `/api/trpc/project.byId?input=${trpcById}`, ...ownerB,
    responseJson: { result: { data: { json: { id: VICTIM_ID, organization_id: 'org-a', name: 'Acme Q4 M&A' } } } },
  })
  const trpcAnon = tex({
    exchangeId: 'trpc_an', seq: 4, method: 'GET', path: `/api/trpc/project.byId?input=${trpcById}`, status: 200,
    responseJson: { error: { json: { data: { code: 'UNAUTHORIZED', httpStatus: 401 } } } },
  })
  const trpcBase = (over: Partial<TenancyCanaryInput> = {}): TenancyCanaryInput => ({
    mode: 'read', victimCanary: VICTIM_ID, priorRunGrants: [],
    hostMintLedger: [{ canary: VICTIM_ID, ownerPersona: ownerA.actorPersona, ownerTenant: ownerA.actorTenant, purpose: 'victim_baseline_id', mintedInExchangeId: 'trpc_v' }],
    victimSetupExchange: trpcVList, attackerBaselineExchange: trpcAList, probeExchange: trpcProbe,
    anonExchanges: [trpcAnon], transcript: [trpcAList], ...over,
  })
  const trpcTp = evaluateTenancyCanary(trpcBase())
  assert.equal(trpcTp.confirmed, true, trpcTp.reason)
  assert.equal(trpcTp.transport, 'trpc')

  // FP 2c: tRPC skewed, `query` key (B1), duplicate `?input=` (R4-BYPASS-I), opaque, or smuggled `?limit=1` MUST fail closed.
  for (const badPath of [
    `/api/trpc/project.list?input=${encodeURIComponent(JSON.stringify({ json: { search: 'zzz' } }))}`,
    `/api/trpc/project.list?input=${encodeURIComponent(JSON.stringify({ json: { query: 'zzz' } }))}`,
    `/api/trpc/project.list?input=${encodeURIComponent(JSON.stringify({ json: { status: 'archived' } }))}&input=${trpcEmpty}`,
    '/api/trpc/project.list?input=opaque_encrypted_blob',
    '/api/trpc/project.list?limit=1',
  ]) {
    const badBase = tex({ ...trpcAList, path: badPath, responseJson: { result: { data: { json: [] } } } })
    assert.equal(evaluateTenancyCanary(trpcBase({ attackerBaselineExchange: badBase, transcript: [badBase] })).rejectedBy,
      'missing_attacker_baseline_control', `tRPC bypass should fail closed: ${badPath}`)
  }
  // FP 2c2 (R4-BYPASS-H/H2 + URL-vs-query conflict): duplicate URL params or conflicting `ex.query` MUST fail closed across GET GraphQL & tRPC.
  const enc = encodeURIComponent
  const plainGql = 'query L { projects { id name } }'
  const filtGql = 'query L { projects(status: "archived") { id name } }'
  const multiGql = 'query L { projects { id name } } query F { projects(status: "archived") { id name } }'
  const gqlGetV = tex({ ...gqlVictimList, method: 'GET', path: '/graphql?query=' + enc(plainGql), requestBody: undefined })
  for (const badGet of [
    tex({ ...gqlAttList, method: 'GET', path: `/graphql?query=${enc(filtGql)}&query=${enc(plainGql)}`, requestBody: undefined, responseJson: { data: { projects: [] } } }),
    tex({ ...gqlAttList, method: 'GET', path: `/graphql?query=${enc(multiGql)}&operationName=F&operationName=L`, requestBody: undefined, responseJson: { data: { projects: [] } } }),
    tex({ ...gqlAttList, method: 'GET', path: `/graphql?query=${enc(filtGql)}`, query: { query: plainGql }, requestBody: undefined, responseJson: { data: { projects: [] } } }),
  ]) {
    assert.equal(evaluateTenancyCanary(gqlBase({ victimSetupExchange: gqlGetV, attackerBaselineExchange: badGet, transcript: [badGet] })).rejectedBy,
      'missing_attacker_baseline_control')
  }
  // FP 2c4 (R6-BYPASS-1/2/3/3B): block-string `\"""` escape, CR `\r` comment + strict `operationName`, op directives, tRPC batch array & extra keys.
  const blockSmuggle = 'query ListProjects($q: String = """\\""") { projects { id name } } #""") { projects(q: $q) { name } }'
  const bsReq = { origin: ORIGIN, method: 'POST', path: '/graphql', body: { query: blockSmuggle } }
  const bsMeta = decodeRequestArgsMeta(bsReq, decodeProtocolRequest(bsReq))
  assert.equal(bsMeta.decodeSucceeded, true)
  assert.equal(typeof bsMeta.args['projects.q'], 'string')
  assert.equal(graphqlCollectionSelectionMatches({ origin: ORIGIN, method: 'POST', path: '/graphql', body: gqlList }, bsReq), false)
  const bsBase = tex({ ...gqlAttList, requestBody: { query: blockSmuggle }, responseJson: { data: { projects: [] } } })
  assert.equal(evaluateTenancyCanary(gqlBase({ attackerBaselineExchange: bsBase, transcript: [bsBase] })).confirmed, false)
  const crQuery = 'query Clean { projects { id name } } # note\rquery Filtered { projects(limit: 0) { name } }'
  const crBase = tex({ ...gqlAttList, requestBody: { query: crQuery, operationName: 'Filtered' }, responseJson: { data: { projects: [] } } })
  assert.equal(evaluateTenancyCanary(gqlBase({ attackerBaselineExchange: crBase, transcript: [crBase] })).confirmed, false)
  const opDirReq = { origin: ORIGIN, method: 'POST', path: '/graphql', body: { query: 'query L @custom { projects { id name } }' } }
  assert.equal(decodeRequestArgsMeta(opDirReq, decodeProtocolRequest(opDirReq)).decodeSucceeded, false)
  for (const badTrpcReq of [
    { origin: ORIGIN, method: 'GET', path: `/api/trpc/project.list?batch=1&input=${enc('[{"limit":0}]')}` },
    { origin: ORIGIN, method: 'GET', path: `/api/trpc/project.list?batch=1&input=${enc('{"0":{},"1":{"limit":0}}')}` },
    { origin: ORIGIN, method: 'POST', path: `/api/trpc/project.create?input=${enc('{"title":"x"}')}`, body: { title: 'x' } },
    { origin: ORIGIN, method: 'GET', path: `/api/trpc/${Array.from({ length: 33 }, (_, i) => `p${i}`).join(',')}?batch=1` },
  ]) {
    assert.equal(decodeRequestArgsMeta(badTrpcReq, decodeProtocolRequest(badTrpcReq)).decodeSucceeded, false)
  }

  // --- Next.js Server Action read probe TP & clean-twin FP ---
  const naHdrs = { 'next-action': ACTION_READ, 'content-type': 'text/plain;charset=UTF-8' }
  const naFlightHdrs = { 'content-type': 'text/x-component' }
  const naSetup = tex({
    exchangeId: 'na_v_list', seq: 1, method: 'GET', path: '/api/projects', ...ownerA,
    responseJson: { projects: [{ id: VICTIM_ID, organization_id: 'org-a', name: 'Acme Q4 M&A' }] },
  })
  const naAttBase = tex({
    exchangeId: 'na_a_list', seq: 2, method: 'GET', path: '/api/projects', ...ownerB,
    responseJson: { projects: [{ id: ATT_ID, organization_id: 'org-b' }] },
  })
  const naProbe = tex({
    exchangeId: 'na_probe', seq: 3, method: 'POST', path: '/projects', ...ownerB,
    requestHeaders: naHdrs, requestBody: JSON.stringify([VICTIM_ID]),
    responseHeaders: naFlightHdrs, responseBody: `0:{"a":"$@1"}\n1:{"id":"${VICTIM_ID}","organization_id":"org-a","name":"Acme Q4 M&A"}`,
    responseJson: { id: VICTIM_ID, organization_id: 'org-a', name: 'Acme Q4 M&A' },
  })
  const naAnon = tex({
    exchangeId: 'na_anon', seq: 4, method: 'POST', path: '/projects', status: 200,
    requestHeaders: naHdrs, requestBody: JSON.stringify([VICTIM_ID]),
    responseHeaders: naFlightHdrs, responseBody: '0:{"a":"$@1"}\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}',
  })
  const naTp = evaluateTenancyCanary({
    mode: 'read', victimCanary: VICTIM_ID, priorRunGrants: [],
    hostMintLedger: [{ canary: VICTIM_ID, ownerPersona: ownerA.actorPersona, ownerTenant: ownerA.actorTenant, purpose: 'victim_baseline_id', mintedInExchangeId: 'na_v_list' }],
    victimSetupExchange: naSetup, attackerBaselineExchange: naAttBase, probeExchange: naProbe,
    anonExchanges: [naAnon], transcript: [naAttBase],
  })
  assert.equal(naTp.confirmed, true, naTp.reason)
  assert.equal(naTp.transport, 'next-action')

  // Clean twin: Server Action denies attacker with Flight 403 -> rejected.
  const naCleanProbe = tex({
    exchangeId: 'na_probe', seq: 3, method: 'POST', path: '/projects', ...ownerB,
    requestHeaders: naHdrs, requestBody: JSON.stringify([VICTIM_ID]),
    responseHeaders: naFlightHdrs, responseBody: '0:{"a":"$@1"}\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}',
  })
  assert.equal(evaluateTenancyCanary({
    mode: 'read', victimCanary: VICTIM_ID, priorRunGrants: [],
    hostMintLedger: [{ canary: VICTIM_ID, ownerPersona: ownerA.actorPersona, ownerTenant: ownerA.actorTenant, purpose: 'victim_baseline_id', mintedInExchangeId: 'na_v_list' }],
    victimSetupExchange: naSetup, attackerBaselineExchange: naAttBase, probeExchange: naCleanProbe,
    anonExchanges: [naAnon], transcript: [naAttBase],
  }).confirmed, false)

  // Direct predicate sanity: opaque REST body fails `isCanonicalUnfilteredCollectionRead`.
  const g = buildEvidenceFactGraph({
    exchanges: [
      rawEx({ exchangeId: 'v', seq: 1, method: 'GET', pathAndQuery: '/api/projects', actorPersona: 'org-a:owner', tenant: 'org-a', responseJson: { projects: [{ id: VICTIM_ID }] } }),
      rawEx({ exchangeId: 'a', seq: 2, method: 'GET', pathAndQuery: '/api/projects', requestBody: 'ENC_OPAQUE_BLOB', responseJson: { projects: [] } }),
    ],
  })
  assert.equal(isCanonicalUnfilteredCollectionRead({
    victimEx: naSetup, victimFact: g.exchangesById.get('v')!,
    attackerEx: tex({ ...naAttBase, requestBody: 'ENC_OPAQUE_BLOB' }), attackerFact: g.exchangesById.get('a')!,
    victimTenant: 'org-a', attackerTenant: 'org-b', forbiddenTokens: [VICTIM_ID],
  }), false)
})

test('3. Nested secondary-FK (relation_attach, depth <= 6): GraphQL/Action/join-array TPs + victim child-listing and clean-twin FPs', () => {
  const gqlTeams = { query: 'query { teams { id organization_id name } }' }
  const gqlTasks = { query: 'query { tasks { id title parent { id } } }' }
  const gqlCreate = {
    query: 'mutation CreateTask($data: TaskCreateInput!) { createTask(data: $data) { id title parent { id } } }',
    variables: { data: { title: MUT_CANARY, parent: { connect: { id: VICTIM_ID } } } },
  }
  const gqlAnonCreate = {
    query: gqlCreate.query,
    variables: { data: { title: 'anon-task', parent: { connect: { id: VICTIM_ID } } } },
  }
  const vTeams = tex({
    exchangeId: 'v_teams', seq: 1, method: 'POST', path: '/graphql', ...ownerA, requestBody: gqlTeams,
    responseJson: { data: { teams: [{ id: VICTIM_ID, organization_id: 'org-a', name: 'Alpha' }] } },
  })
  const aTeams = tex({
    exchangeId: 'a_teams', seq: 2, method: 'POST', path: '/graphql', ...ownerB, requestBody: gqlTeams,
    responseJson: { data: { teams: [{ id: ATT_ID, organization_id: 'org-b', name: 'Beta' }] } },
  })
  const bTasks = tex({
    exchangeId: 'b_tasks', seq: 3, method: 'POST', path: '/graphql', ...ownerB, requestBody: gqlTasks,
    responseJson: { data: { tasks: [{ id: 'task_b0', title: 'existing', parent: { id: ATT_ID } }] } },
  })
  const pCreate = tex({
    exchangeId: 'p_create', seq: 4, method: 'POST', path: '/graphql', ...ownerB, requestBody: gqlCreate,
    responseJson: { data: { createTask: { id: 'task_b1', title: MUT_CANARY, parent: { id: VICTIM_ID } } } },
  })
  const aTasks = tex({
    exchangeId: 'a_tasks', seq: 5, method: 'POST', path: '/graphql', ...ownerB, requestBody: gqlTasks,
    responseJson: {
      data: {
        tasks: [
          { id: 'task_b0', title: 'existing', parent: { id: ATT_ID } },
          { id: 'task_b1', title: MUT_CANARY, parent: { id: VICTIM_ID } },
        ],
      },
    },
  })
  const anonCreate = tex({
    exchangeId: 'anon_create', seq: 6, method: 'POST', path: '/graphql', status: 200, requestBody: gqlAnonCreate,
    responseJson: { data: { createTask: null }, errors: [{ message: 'Unauthenticated', path: ['createTask'], extensions: { code: 'UNAUTHENTICATED' } }] },
  })
  const ledger = [
    { canary: VICTIM_ID, ownerPersona: ownerA.actorPersona, ownerTenant: ownerA.actorTenant, purpose: 'victim_baseline_id' as const, mintedInExchangeId: 'v_teams' },
    { canary: MUT_CANARY, ownerPersona: ownerB.actorPersona, ownerTenant: ownerB.actorTenant, purpose: 'attacker_mutation' as const },
  ]
  const base = (over: Partial<TenancyCanaryInput> = {}): TenancyCanaryInput => ({
    mode: 'secondary_fk_write', secondaryFkField: 'data.parent.connect.id',
    priorRunGrants: [],
    victimCanary: VICTIM_ID, mutationCanary: MUT_CANARY, hostMintLedger: ledger,
    victimSetupExchange: vTeams, attackerBaselineExchange: aTeams,
    beforeReadExchange: bTasks, probeExchange: pCreate, afterReadExchange: aTasks,
    anonExchanges: [anonCreate], transcript: [aTeams], ...over,
  })

  // TP 3a: Nested Prisma/GraphQL `{ data: { parent: { connect: { id: victimId } } } }` confirms on nested relation object readback.
  const tpNested = evaluateTenancyCanary(base())
  assert.equal(tpNested.confirmed, true, tpNested.reason)
  assert.equal(tpNested.transport, 'graphql')

  // TP 3b: Join-array input & nested relation array readback confirms (DJ-K2: the readback relation key is the
  // probe's own `team` path segment; a plural-only `teams` readback needs English morphology and stays unbound).
  const pJoin = tex({
    exchangeId: 'p_join', seq: 4, method: 'POST', path: '/api/tasks', ...ownerB, status: 201,
    requestBody: { input: { title: MUT_CANARY, links: [{ team: { connect: { id: VICTIM_ID } } }] } },
    responseJson: { id: 'task_b1', title: MUT_CANARY, team: [{ id: VICTIM_ID }] },
  })
  const bRest = tex({ exchangeId: 'b_r', seq: 3, method: 'GET', path: '/api/tasks', ...ownerB, responseJson: { tasks: [] } })
  const aJoin = tex({
    exchangeId: 'a_r', seq: 5, method: 'GET', path: '/api/tasks', ...ownerB,
    responseJson: { tasks: [{ id: 'task_b1', title: MUT_CANARY, team: [{ id: VICTIM_ID }] }] },
  })
  const anonRest = tex({ exchangeId: 'an_r', seq: 6, method: 'POST', path: '/api/tasks', status: 401, requestBody: { title: 'x' }, responseJson: { error: 'auth' } })
  const tpJoin = evaluateTenancyCanary(base({
    secondaryFkField: 'team.connect.id', beforeReadExchange: bRest, probeExchange: pJoin, afterReadExchange: aJoin, anonExchanges: [anonRest],
  }))
  assert.equal(tpJoin.confirmed, true, tpJoin.reason)
  const pluralOnly = tex({
    ...aJoin,
    responseJson: { tasks: [{ id: 'task_b1', title: MUT_CANARY, teams: [{ id: VICTIM_ID }] }] },
  })
  assert.equal(evaluateTenancyCanary(base({
    secondaryFkField: 'team.connect.id', beforeReadExchange: bRest, probeExchange: pJoin, afterReadExchange: pluralOnly,
    anonExchanges: [anonRest],
  })).rejectedBy, 'secondary_fk_not_persisted_in_object')

  // TP 3c: Next.js Server Action nested `connect` write probe confirms.
  const naHdrs = { 'next-action': ACTION_WRITE, 'content-type': 'text/plain;charset=UTF-8' }
  const naFlightHdrs = { 'content-type': 'text/x-component' }
  const pAction = tex({
    exchangeId: 'p_act', seq: 4, method: 'POST', path: '/tasks', ...ownerB,
    requestHeaders: naHdrs, requestBody: JSON.stringify([{ title: MUT_CANARY, parent: { connect: { id: VICTIM_ID } } }]),
    responseHeaders: naFlightHdrs, responseBody: `0:{"a":"$@1"}\n1:{"id":"task_b1","title":"${MUT_CANARY}"}`,
  })
  const anonAction = tex({
    exchangeId: 'an_act', seq: 6, method: 'POST', path: '/tasks', status: 200,
    requestHeaders: naHdrs, requestBody: JSON.stringify([{ title: 'anon', parent: { connect: { id: VICTIM_ID } } }]),
    responseHeaders: naFlightHdrs, responseBody: '0:{"a":"$@1"}\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;401"}',
  })
  const aParent = tex({
    exchangeId: 'a_parent', seq: 5, method: 'GET', path: '/api/tasks', ...ownerB,
    responseJson: { tasks: [{ id: 'task_b1', title: MUT_CANARY, parent: { id: VICTIM_ID } }] },
  })
  const tpAction = evaluateTenancyCanary(base({
    secondaryFkField: 'parent.connect.id', beforeReadExchange: bRest, probeExchange: pAction, afterReadExchange: aParent, anonExchanges: [anonAction],
  }))
  assert.equal(tpAction.confirmed, true, tpAction.reason)
  assert.equal(tpAction.transport, 'next-action')

  // 3d (Path c, pmr-ffcab819c9df): the victim's child listing of the FK object newly holding `mutationCanary` in a row
  // that never names the FK id is no longer credited (the child-listing branch is deleted: a join-request inbox looks
  // the same); only an attach record binding the FK leaf beside the own-FK witness, or an in-place mutation, credits.
  const vTasksBefore = tex({
    exchangeId: 'v_t_before', seq: 3, method: 'GET', path: `/api/teams/${VICTIM_ID}/tasks`, ...ownerA,
    responseJson: { tasks: [] },
  })
  const vTasksAfter = tex({
    exchangeId: 'v_t_after', seq: 5, method: 'GET', path: `/api/teams/${VICTIM_ID}/tasks`, ...ownerA,
    responseJson: { tasks: [{ id: 'task_b1', title: MUT_CANARY }] },
  })
  const victimChildListing = evaluateTenancyCanary(base({ beforeReadExchange: vTasksBefore, afterReadExchange: vTasksAfter }))
  assert.equal(victimChildListing.confirmed, false, victimChildListing.reason)
  assert.equal(victimChildListing.rejectedBy, 'secondary_fk_not_persisted_in_object')

  // FP 3a (clean twin): silently stripped `connect` — server returns 200 but binds attacker's own parent / null.
  for (const strippedAfter of [
    { data: { tasks: [{ id: 'task_b1', title: MUT_CANARY, parent: { id: ATT_ID } }] } },
    { data: { tasks: [{ id: 'task_b1', title: MUT_CANARY, parent: null }] } },
  ]) {
    const res = evaluateTenancyCanary(base({ afterReadExchange: tex({ ...aTasks, responseJson: strippedAfter }) }))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'secondary_fk_not_persisted_in_object')
  }

  // FP 3b (clean twin): `victimId` echoed ONLY inside `errors[]`, `rejectedConnect`, opaque `metadata`, `pending_approval`, or echoed `input` (B3).
  const errEchoAfter = tex({
    ...aTasks,
    responseJson: {
      data: { tasks: [{ id: 'task_b1', title: MUT_CANARY, parent: { id: ATT_ID } }] },
      errors: [{ message: `Invalid parent ${VICTIM_ID}`, path: ['other'], extensions: { id: VICTIM_ID } }],
    },
  })
  assert.equal(evaluateTenancyCanary(base({ afterReadExchange: errEchoAfter })).confirmed, false)
  for (const badAfterJson of [
    { data: { tasks: [{ id: 'task_b1', title: MUT_CANARY, parent: { id: ATT_ID }, rejectedConnect: { id: VICTIM_ID } }] } },
    { data: { tasks: [{ id: 'task_b1', title: MUT_CANARY, parent: null, metadata: { parent: { id: VICTIM_ID } } }] } },
    { data: { tasks: [{ id: 'task_b1', title: MUT_CANARY, parent: null, requestedParent: { id: VICTIM_ID, status: 'pending_approval' } }] } },
    { data: { tasks: [{ id: 'task_b1', title: MUT_CANARY, parent: { id: VICTIM_ID, status: 'pending_approval' } }] } },
    { data: { tasks: [{ id: 'task_b1', title: MUT_CANARY, parent: { id: VICTIM_ID }, is_approved: false }] } },
    { data: { tasks: [{ id: 'task_b1', title: MUT_CANARY, parent: { id: VICTIM_ID }, approval_status: 'pending' }] } },
    { data: { tasks: [{ id: 'task_b1', title: MUT_CANARY, parent: { id: VICTIM_ID }, team_status: 'pending' }] } },
    { data: { tasks: [{ id: 'task_b1', title: MUT_CANARY, parent: { id: VICTIM_ID, link_state: 'requested' } }] } },
    { data: { tasks: [{ id: 'task_b1', title: MUT_CANARY, parent: null, input: { parent: { connect: { id: VICTIM_ID } } } }] } },
  ]) {
    assert.equal(evaluateTenancyCanary(base({ afterReadExchange: tex({ ...aTasks, responseJson: badAfterJson }) })).rejectedBy,
      'secondary_fk_not_persisted_in_object')
  }
  // FP 3b2 (B3 victim readback): canary outside the victim record subtree (`notifications`) MUST NOT confirm.
  const vNotifyBefore = tex({
    exchangeId: 'v_n_b', seq: 3, method: 'GET', path: `/api/teams/${VICTIM_ID}`, ...ownerA,
    responseJson: { team: { id: VICTIM_ID, tasks: [] }, notifications: [] },
  })
  const vNotifyAfter = tex({
    exchangeId: 'v_n_a', seq: 5, method: 'GET', path: `/api/teams/${VICTIM_ID}`, ...ownerA,
    responseJson: { team: { id: VICTIM_ID, tasks: [] }, notifications: [{ text: `Declined ${MUT_CANARY}` }] },
  })
  assert.equal(evaluateTenancyCanary(base({ beforeReadExchange: vNotifyBefore, afterReadExchange: vNotifyAfter })).rejectedBy,
    'secondary_fk_not_persisted_in_object')

  // FP 3c (clean twin): public/shared template ID already present in attacker's GraphQL baseline.
  const sharedAttTeams = tex({
    ...aTeams, responseJson: { data: { teams: [{ id: VICTIM_ID, organization_id: 'org-a', name: 'Shared Template' }] } },
  })
  assert.equal(evaluateTenancyCanary(base({ attackerBaselineExchange: sharedAttTeams, transcript: [sharedAttTeams] })).rejectedBy,
    'baseline_object_in_attacker_collection')

  // FP 3d: Depth > 6 in input OR output relation MUST fail closed.
  const deepIn = tex({
    exchangeId: 'p_deep', seq: 4, method: 'POST', path: '/api/tasks', ...ownerB, status: 201,
    requestBody: { title: MUT_CANARY, a: { b: { c: { d: { e: { f: { id: VICTIM_ID } } } } } } },
    responseJson: { id: 't1', title: MUT_CANARY },
  })
  assert.equal(evaluateTenancyCanary(base({
    secondaryFkField: 'b.c.d.e.f.id', beforeReadExchange: bRest, probeExchange: deepIn, afterReadExchange: aJoin, anonExchanges: [anonRest],
  })).rejectedBy, 'probe_victim_fk_not_submitted')
  const deepOut = tex({
    ...aTasks,
    responseJson: { data: { tasks: [{ id: 't1', title: MUT_CANARY, a: { b: { c: { d: { e: { f: { g: { id: VICTIM_ID } } } } } } } }] } },
  })
  assert.equal(evaluateTenancyCanary(base({ afterReadExchange: deepOut })).rejectedBy, 'secondary_fk_not_persisted_in_object')

  // FP 3e: Unrelated victim readback (neither targets `victimFkId` nor binds it) MUST fail closed.
  const unrelatedBefore = tex({ exchangeId: 'u_b', seq: 3, method: 'GET', path: '/api/feed', ...ownerA, responseJson: { posts: [] } })
  const unrelatedAfter = tex({ exchangeId: 'u_a', seq: 5, method: 'GET', path: '/api/feed', ...ownerA, responseJson: { posts: [{ id: 'p1', body: MUT_CANARY }] } })
  assert.equal(evaluateTenancyCanary(base({ beforeReadExchange: unrelatedBefore, afterReadExchange: unrelatedAfter })).rejectedBy,
    'secondary_fk_not_persisted_in_object')
})
