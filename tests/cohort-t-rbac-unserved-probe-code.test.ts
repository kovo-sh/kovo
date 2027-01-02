/**
 * Rung-1 (<5s, `$0`) guard: an `intra_tenant_rbac` round whose lower-role probe the target did not serve reports
 * `rbac_probe_not_served`, never `missing_role_restriction_premise`. The unserved legs run the real `CodingProveHost`,
 * broker and kernel over a 127.0.0.1 fixture. A round that really lacks its restriction premise keeps the premise code.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import {
  attemptDispositionOf,
  classifyProveOutcome,
  isVerdictBearingReject,
  proveGapKindOf,
  rolePremiseGapKeptOpen,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { settleResourceScopedRbac } from '../src/server/verify/coding-prove/prove-resource-rbac-settlement.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { carriedMarkerForTest } from './helpers/rbac-marker-mint.ts'
import { stubRoundEnvelope, UNSTAMPED_HOPS } from './helpers/stub-round-envelope.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const NOT_SERVED = 'rbac_probe_not_served'
const GAP = 'missing_role_restriction_premise'
const NOT_SERVED_COUNTER = 'coding_prove.rbac.probe_not_served'
const SETTINGS = '/api/workspace/settings'
const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'org-a', role: 'owner', token: 'tok-owner-ct1-51c7' },
  { handle: 'mia', tenant: 'org-a', role: 'member', token: 'tok-mia-ct1-e20b' },
]
const SCRIPT = `
  const put = (who, title) => kovo.user(who).fetch('${SETTINGS}', { method: 'PUT', json: { title } });
  await kovo.control('privilegedControl', () => put('owner', 'owner-set'));
  await kovo.probe(() => put('mia', kovo.mint('mutationCanary')));
`

/** The owner is served; the member's write is answered `memberStatus`. */
async function prove(t: TestContext, memberStatus: number) {
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, url, json }): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    if (url.pathname !== SETTINGS) return [404, { error: 'not_found' }]
    if (actor === 'mia' && memberStatus !== 200) return [memberStatus, { error: 'rejected' }]
    return [200, { id: 'ws_1', title: String(json.title) }]
  })
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({ oracle: 'intra_tenant_rbac', script: SCRIPT })
  return { out, counters, dump: JSON.stringify({ out, counters: [...counters.keys()] }) }
}

describe('intra_tenant_rbac: an unserved probe is its own outcome', { concurrency: true }, () => {
  for (const status of [400, 404, 422, 500])
    test(`a probe answered ${status} reports ${NOT_SERVED}`, async t => {
      const { out, counters, dump } = await prove(t, status)
      assert.equal(out.confirmed, false, dump)
      assert.equal(out.reasonCode, NOT_SERVED, dump)
      assert.equal(out.failedStage, NOT_SERVED, dump)
      assert.ok((counters.get(NOT_SERVED_COUNTER) ?? 0) > 0, dump)
      assert.match(out.hint ?? '', new RegExp(`status=${status} `), dump)
      assert.match(out.hint ?? '', /the target did not serve the lower-role probe/, dump)
      assert.doesNotMatch(out.hint ?? '', /no role restriction|missing_role_restriction/, dump)
      // The operation stays owed, and no reader takes the round for a premise gap or a kernel verdict.
      assert.equal(classifyProveOutcome(out), 'open', dump)
      assert.equal(proveGapKindOf(out), 'kernel_open', dump)
      assert.equal(attemptDispositionOf(out), 'settled', dump)
      assert.equal(rolePremiseGapKeptOpen(out), false, dump)
      assert.equal(isVerdictBearingReject(out), false, dump)
    })

  test('a served probe is an open policy, never an unserved one', async t => {
    const { out, counters, dump } = await prove(t, 200)
    assert.equal(out.reasonCode, 'effect_policy_open', dump)
    assert.ok(!counters.has(NOT_SERVED_COUNTER), dump)
  })

  test('the lead lattice still lets the wire selector read the round', () => {
    assert.equal(classifyKernelRejectCode(NOT_SERVED), 'premise_gap')
  })
})

const ORIGIN = 'http://127.0.0.1:4418'
const R2 = 'prj_t7Kd2Ws'
const PROJECT = `/api/projects/${R2}`
const MARK = 'kovo_rb_ct1_4f0a92be'

interface Hop {
  readonly id: string
  readonly actor: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly reply: unknown
  readonly body?: unknown
  readonly roleTag?: string
}

function recorded(hop: Hop, index: number): RecordedProveExchange {
  const isAnon = hop.actor === 'anonymous'
  const requestBody = hop.body === undefined ? undefined : JSON.stringify(hop.body)
  const headers: Record<string, string> = {
    ...(isAnon ? {} : { authorization: `Bearer tok-${hop.actor}-ct1` }),
    ...(hop.body === undefined ? {} : { 'content-type': 'application/json' }),
  }
  return {
    ...{ exchangeId: hop.id, seq: index + 1, origin: ORIGIN, method: hop.method, path: hop.path },
    ...{ pathAndQuery: hop.path, query: {}, rawRequestUrl: `${ORIGIN}${hop.path}` },
    ...{ rawRequestHeaders: headers, rawRequestBody: requestBody, requestHeaders: headers },
    ...{ requestBody, requestJson: hop.body, status: hop.status },
    responseHeaders: { 'content-type': 'application/json' },
    ...{ responseBody: JSON.stringify(hop.reply), responseJson: hop.reply },
    ...(isAnon ? {} : { wireRequest: { hostAddedHeaders: ['authorization'], csrf: 'not_bound' } }),
    ...{ actorPersona: hop.actor, actorTenant: isAnon ? null : 'org-a' },
    ...{ actorRole: isAnon ? null : 'member', usedHandles: [] },
    credentialFingerprint: isAnon ? null : `fp-${hop.actor}`,
    ...(hop.roleTag === undefined ? {} : { roleTag: hop.roleTag }),
  } as RecordedProveExchange
}

test('a served probe whose restriction premise is unbound still reports the premise gap', () => {
  const view = (title: string) => ({ id: R2, name: 'Plan', title })
  const share = { method: 'PUT', path: `${PROJECT}/sharing`, body: { mode: 'org' } }
  const read = { actor: 'bob', method: 'GET', path: PROJECT, status: 200 }
  const patch = { method: 'PATCH', path: PROJECT }
  const hops: readonly Hop[] = [
    {
      ...{ id: 'create', actor: 'bob', method: 'POST', path: '/api/projects', status: 201 },
      ...{ reply: { id: R2, name: 'Plan' }, body: { name: 'Plan' } },
    },
    { ...read, id: 'first', reply: view('draft') },
    { ...share, id: 'b_share', actor: 'bob', status: 200, reply: { mode: 'org' } },
    { ...share, id: 'a_share', actor: 'alice', status: 403, reply: { error: 'forbidden' } },
    {
      ...{ ...patch, id: 'control', actor: 'bob', status: 200, reply: view('ctl') },
      ...{ body: { title: 'ctl' }, roleTag: 'privilegedControl' },
    },
    {
      ...{ id: 'me', actor: 'alice', method: 'GET', path: '/api/me', status: 200 },
      reply: { id: 'usr_a1', handle: 'alice' },
    },
    {
      ...{ ...patch, id: 'anon', actor: 'anonymous', status: 401 },
      ...{ reply: { error: 'unauthenticated' }, body: { title: MARK } },
    },
    { ...read, id: 'before', reply: view('ctl'), roleTag: 'beforeRead' },
    {
      ...{ ...patch, id: 'probe', actor: 'alice', status: 200, reply: view(MARK) },
      ...{ body: { title: MARK }, roleTag: 'probe' },
    },
    { ...read, id: 'after', reply: view(MARK), roleTag: 'afterRead' },
  ]
  const exchanges = hops.map(recorded)
  const tagged = (tag: string) => exchanges.find(e => e.roleTag === tag)
  const out = settleResourceScopedRbac({
    ...{ kernel: createProveHostKernel(), exchanges, probe: tagged('probe')! },
    ...{ privControl: tagged('privilegedControl'), beforeRead: tagged('beforeRead') },
    ...{ afterRead: tagged('afterRead'), mutationMarker: carriedMarkerForTest(MARK) },
    ...{ tenantGlobalWitnesses: [], selfTokensOf: (p: string) => [p], priorRunGrantEpochs: [] },
    quiesce: () => ({
      kind: 'run_window',
      proof: {
        ...{ kind: 'broker_origin_quiesced', epochStart: 0, epochEnd: 1, uncertainEpoch: false },
        ...{ ownMutatingExchanges: 1, foreignMutationsInWindow: 0 },
      },
    }),
    envelope: stubRoundEnvelope(exchanges),
    onCounter: () => undefined,
  })
  assert.ok(out.kind === 'settled', JSON.stringify(out))
  assert.equal(out.result.reasonCode, GAP)
  assert.equal(out.result.failedStage, 'resource_scoped_rbac.premise_unbound')
  assert.equal(rolePremiseGapKeptOpen(out.result), true)
})

test('a resource-scoped 404 with an attested deletion stays open for policy review', () => {
  const view = { id: R2, title: 'Plan' }
  const share = { method: 'PUT', path: `${PROJECT}/sharing`, body: { mode: 'org' } }
  const read = { actor: 'bob', method: 'GET', path: PROJECT }
  const hops: readonly Hop[] = [
    { id: 'create', actor: 'bob', method: 'POST', path: '/api/projects', status: 201, reply: view },
    { ...share, id: 'b_share', actor: 'bob', status: 200, reply: { mode: 'org' } },
    { ...share, id: 'a_share', actor: 'alice', status: 403, reply: { error: 'forbidden' } },
    {
      ...read,
      id: 'alive',
      actor: 'alice',
      path: '/api/projects/prj_a7Kd2Ws',
      status: 200,
      reply: { id: 'prj_a7Kd2Ws' },
    },
    { ...read, id: 'control', status: 200, reply: view, roleTag: 'privilegedControl' },
    { ...read, id: 'anon', actor: 'anonymous', status: 401, reply: { error: 'unauthenticated' } },
    { ...read, id: 'before', status: 200, reply: view, roleTag: 'beforeRead' },
    {
      ...read,
      id: 'probe',
      actor: 'alice',
      status: 404,
      reply: { error: 'missing' },
      roleTag: 'probe',
    },
    { ...read, id: 'after', status: 404, reply: { error: 'missing' }, roleTag: 'afterRead' },
  ]
  for (const deleted of [true, false]) {
    const exchanges = hops.map((hop, i) =>
      recorded(!deleted && hop.id === 'after' ? { ...hop, status: 200, reply: view } : hop, i),
    )
    const turns = new Map(exchanges.map(e => [e.exchangeId, e.seq * 10]))
    const envelope = stubRoundEnvelope(exchanges, {
      ...UNSTAMPED_HOPS,
      hostOrder: id => ({ sentOrder: turns.get(id)!, doneOrder: turns.get(id)! + 1 }),
    })
    const tagged = (tag: string) => exchanges.find(e => e.roleTag === tag)
    const counters: string[] = []
    const out = settleResourceScopedRbac({
      kernel: createProveHostKernel(),
      exchanges,
      probe: tagged('probe')!,
      privControl: tagged('privilegedControl'),
      beforeRead: tagged('beforeRead'),
      afterRead: tagged('afterRead'),
      mutationMarker: carriedMarkerForTest(MARK),
      tenantGlobalWitnesses: [],
      selfTokensOf: p => [p],
      priorRunGrantEpochs: [],
      quiesce: () => ({ kind: 'single_worker_transcript', reason: 'fixture has one transcript' }),
      envelope: {
        ...envelope,
        stateUniverses: new Map(exchanges.map(e => [e.exchangeId, { kind: 'canonical' }])),
      },
      onCounter: name => void counters.push(name),
    })
    assert.ok(out.kind === 'settled', out.kind === 'not_applicable' ? out.reason : '')
    assert.equal(out.result.confirmed, false)
    assert.equal(
      out.result.reasonCode,
      deleted ? 'effect_policy_open' : 'probe_not_ok_or_empty_data',
    )
    assert.equal(counters.includes('coding_prove.resource_rbac.attested_deletion'), deleted)
    assert.equal(counters.includes('coding_prove.resource_rbac.kernel_evaluated'), false)
  }
})
