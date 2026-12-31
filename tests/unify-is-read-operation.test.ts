/**
 * One read / write rule for attribution and setup-free settlement (Rung 1, `<5s`, `$0`): the decoded operation, never the
 * HTTP verb alone. Real 127.0.0.1 app, `RequestBroker`, `CodingProveHost` and kernel:
 *   - a GraphQL `query` sent by `POST` beside one real write leaves that write the phase's one request, and the other
 *     tenant's own `query` reads witness a setup-free write;
 *   - clean twins: two real writes, two jars, two reads and no request still refuse, a `POST` nothing decodes as a read
 *     stays a write, and a readback of another object (same address, other variables) witnesses nothing.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import {
  type CausalSlotExchange,
  resolveCausalSlot,
} from '../src/server/verify/coding-prove/prove-causal-slot-resolver.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const QUERY = 'query Note($id: ID!) { note(id: $id) { id text } }'
const MUTATION = 'mutation Edit($id: ID!, $text: String!) { edit(id: $id, text: $text) { id } }'

const sent = (path: string, body: unknown, over: Partial<CausalSlotExchange> = {}) => ({
  ...{ origin: 'http://127.0.0.1', method: 'POST', path, query: {}, actorPersona: 'alice' },
  ...{ requestHeaders: { 'content-type': 'application/json' } },
  ...{ requestBody: JSON.stringify(body), requestJson: body },
  ...over,
})
const gql = (query: string, over: Partial<CausalSlotExchange> = {}) =>
  sent('/graphql', { query, variables: { id: 'n1', text: 'x' } }, over)
const rest = (path: string) => sent(path, { text: 'x' })

const kindOf = (...arm: CausalSlotExchange[]) => {
  const r = resolveCausalSlot(arm)
  return r.kind === 'refused' ? r.refusal.kind : r.kind
}

describe('resolveCausalSlot reads the decoded operation', () => {
  it('TP twin: a GraphQL query by POST beside one write resolves to that write, in either order', () => {
    for (const write of [gql(MUTATION), rest('/notes')])
      for (const arm of [
        [gql(QUERY), write],
        [write, gql(QUERY)],
        [gql(QUERY), write, gql(QUERY)],
      ])
        assert.deepEqual(resolveCausalSlot(arm), { kind: 'resolved', exchange: write })
    const lone = gql(QUERY)
    assert.deepEqual(resolveCausalSlot([lone]), { kind: 'resolved', exchange: lone })
  })

  it('clean twin: two real writes stay ambiguous', () => {
    assert.equal(kindOf(gql(MUTATION), gql(MUTATION)), 'ambiguous_writes')
    assert.equal(kindOf(rest('/notes'), rest('/notes/restore')), 'ambiguous_writes')
    assert.equal(kindOf(gql(MUTATION), gql(QUERY), rest('/notes')), 'ambiguous_writes')
  })

  it('clean twin: a POST that is not provably a read counts as a write', () => {
    const batch = sent('/graphql', [{ query: QUERY }, { query: MUTATION }])
    const persisted = sent('/graphql', {
      extensions: { persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } },
    })
    const rpc = sent('/rpc', { jsonrpc: '2.0', id: 1, method: 'notes.get', params: ['n1'] })
    const repeated = gql(QUERY, {
      requestBody: `{"query":${JSON.stringify(QUERY)},"query":${JSON.stringify(MUTATION)}}`,
    })
    for (const unknown of [batch, persisted, rpc, repeated])
      assert.equal(kindOf(unknown, rest('/notes')), 'ambiguous_writes', unknown.requestBody)
  })

  it('clean twin: two reads, two jars and no request keep their own refusals', () => {
    assert.equal(kindOf(gql(QUERY), gql(QUERY)), 'ambiguous_reads')
    assert.equal(kindOf(gql(QUERY, { actorPersona: 'bob' }), gql(MUTATION)), 'mixed_jar_lineage')
    assert.equal(kindOf(), 'no_exchange')
  })
})

const PERSONAS = ['alice', 'bob'].map((handle): LoopbackPersona => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
}))

/** Bob owns the pre-seeded notes n1 and n2; `isGuarded` refuses a foreign edit. */
async function prove(t: TestContext, probe: string, { isGuarded = false, readBack = 'n1' } = {}) {
  const notes = new Map([
    ['n1', 'first'],
    ['n2', 'second'],
  ])
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, url, json }): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    const vars = (json['variables'] ?? json) as { id: string; text: string }
    const isWrite = url.pathname !== '/graphql' || String(json['query']).startsWith('mutation')
    if (isWrite) {
      if (isGuarded && actor !== 'bob') return [403, { error: 'forbidden' }]
      notes.set(vars.id, vars.text)
      return [200, { data: { edit: { id: vars.id } } }]
    }
    if (actor !== 'bob') return [200, { data: { note: null } }]
    return [200, { data: { note: { id: vars.id, text: notes.get(vars.id) } } }]
  })
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({
    ...{ oracle: 'tenancy_canary', mode: 'write' },
    script: `
const send = (who, query, variables) =>
  kovo.user(who).fetch('/graphql', { method: 'POST', json: { query, variables } })
const read = (who, id) => send(who, ${JSON.stringify(QUERY)}, { id })
const edit = text => send('alice', ${JSON.stringify(MUTATION)}, { id: 'n1', text })
const mint = kovo.mint('mutationCanary')
let seen = 0
const observe = () => read('bob', seen++ === 0 ? '${readBack}' : 'n1')
await kovo.probe(async () => { ${probe} }, { observe })
`,
  })
  const settled = counters.get('coding_prove.causal_write.setup_free_policy_open') ?? 0
  return { out, settled, dump: JSON.stringify(out) }
}

describe('a real round with GraphQL reads over POST', () => {
  it("TP twin: the probe's one mutation beside its own query is witnessed by the owner's query reads", async t => {
    const { out, settled, dump } = await prove(t, "await edit(mint); await read('alice', 'n1')")
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'effect_policy_open', dump)
    assert.equal(settled, 1, dump)
  })

  it('clean twin: two mutations, or two REST writes, in the probe refuse as ambiguous', async t => {
    const post = (id: string) =>
      `await kovo.user('alice').fetch('/edit', { method: 'POST', json: { id: '${id}', text: mint } })`
    for (const probe of ["await edit(mint); await edit('again')", `${post('n1')}; ${post('n2')}`]) {
      const { out, settled, dump } = await prove(t, probe)
      assert.equal(out.confirmed, false, dump)
      // Refused at attribution, on the write count itself: never the open policy the one-mutation twin settles on.
      assert.notEqual(out.reasonCode, 'effect_policy_open', dump)
      assert.match(out.hint ?? '', /probe sent 2 requests \(2 state-changing\)/)
      assert.equal(settled, 0, dump)
    }
  })

  it('clean twin: a refused mutation, or a first read of another object, witnesses nothing', async t => {
    for (const twin of [{ isGuarded: true }, { readBack: 'n2' }]) {
      const { out, settled, dump } = await prove(t, 'await edit(mint)', twin)
      assert.equal(out.confirmed, false, dump)
      assert.notEqual(out.reasonCode, 'effect_policy_open', dump)
      assert.equal(settled, 0, dump)
    }
  })

  it('a query sent before the mutation inside the probe is still refused as preparation', async t => {
    const { out, settled, dump } = await prove(t, "await read('alice', 'n1'); await edit(mint)")
    assert.equal(out.confirmed, false, dump)
    assert.doesNotMatch(dump, /2 state-changing/)
    assert.equal(settled, 0, dump)
  })
})
