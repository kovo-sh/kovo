/**
 * systemic-41b575aac9 (body-carrier sibling of P0 2aa44d85ac): a REST JSON / form body whose `query` member is a plain
 * search term must keep its REST decode when an unrelated URL key (`?facet=title&facet=owner`) repeats. No carrier holds
 * a GraphQL document, so there is no document conflict to fail closed on. The relabel to `gql:truncated` turns a served
 * REST reply (no `data` record) into an `error`, and the anonymous exchange stops proving the surface public.
 *
 * The end-to-end cases derive from the pin `c53-k3-r305-anon-write-publicness-fp` (v8 dual_tenant_abac): its anonymous
 * same-verb write is given the search body and the URL plane. The TP twin (that write refused) must keep confirming.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it, test } from 'node:test'

import { replayCase } from '../scripts/lib/tp-invariance-replay.mts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import { evaluateMustBeNonPublicStage } from '../src/server/proof-kernel/publicness.ts'
import { parseGraphqlRequestView } from '../src/server/protocol/codecs/graphql.ts'
import { toRequestView } from '../src/server/protocol/operation-args.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'

const FACETS = '?facet=title&facet=owner'
const SAME_FACETS = '?facet=a&facet=a'
const SEARCH = { query: 'quarterly' }
const JSON_CT = { 'content-type': 'application/json' }
const FORM_CT = { 'content-type': 'application/x-www-form-urlencoded' }
const post = (path: string, body: unknown, headers: Record<string, string> = JSON_CT) =>
  decodeProtocolRequest({ method: 'POST', path, headers, body })

type Case = Parameters<typeof replayCase>[0]
const PIN = new URL('./parity/corpus/c53-k3-r305-anon-write-publicness-fp.json', import.meta.url)
/** The pin with its anonymous same-verb write rewritten (`null`: the pin without that write). */
function pinWith(anonWrite: Partial<Case['exchanges'][number]> | null): Case {
  const c = JSON.parse(readFileSync(PIN, 'utf8')) as Case
  const exchanges = c.exchanges.flatMap(x =>
    x.id !== 'anon_put' ? [x] : anonWrite === null ? [] : [{ ...x, ...anonWrite }],
  )
  return { ...c, exchanges }
}
const ROUTE = '/api/v1/orgs/quanta-labs/exports/full'

const actor = (handle: string | null): ImpactStep['actor'] => ({
  handle,
  role: handle ? 'member' : null,
  tenant: handle ? 'tenant-a' : null,
  auth: handle ? 'bearer' : 'unknown',
  sameSite: null,
})
const search = (id: string, handle: string | null, query: string): ImpactStep => ({
  id,
  arm: handle ? 'probe' : 'control',
  method: 'POST',
  route: '/api/search',
  pathAndQuery: `/api/search${query}`,
  status: 200,
  actor: actor(handle),
  requestJson: SEARCH,
  json: { results: [{ id: 'doc_1', title: 'Quarterly report' }] },
  requestHeaders: JSON_CT,
  responseHeaders: JSON_CT,
})
function stage(anonQuery: string, probeQuery: string) {
  const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('v8:dual_tenant_abac')
  assert.ok(spec)
  const probe = search('prb', 'member_a', probeQuery)
  return evaluateMustBeNonPublicStage({
    spec,
    steps: [search('anon', null, anonQuery), probe],
    probe,
  })
}

describe('a REST search body beside a repeated URL facet key stays REST', () => {
  it('codec: a JSON body search term keeps its REST decode', () => {
    assert.equal(post('/api/search', SEARCH).transport, 'rest', 'no repeated key')
    assert.equal(post(`/api/search${FACETS}`, SEARCH).transport, 'rest', 'repeated facet key')
    assert.equal(post(`/api/search${SAME_FACETS}`, SEARCH).transport, 'rest', 'identical copies')
  })

  it('codec: a form body search term keeps its REST decode', () => {
    assert.equal(post('/api/search', 'query=quarterly', FORM_CT).transport, 'rest')
    for (const q of [FACETS, SAME_FACETS])
      assert.equal(post(`/api/search${q}`, 'query=quarterly', FORM_CT).transport, 'rest', q)
  })

  it('codec guard: a real document in either carrier still fails closed under a conflict', () => {
    const mutation = encodeURIComponent('mutation { del }')
    for (const d of [
      post(`/graphql?query=${mutation}`, SEARCH),
      post(`/graphql?query=${mutation}`, { query: '{ viewer { id } }' }),
    ]) {
      assert.equal(d.transport, 'graphql')
      assert.equal(d.isReadOperation, false)
    }
  })

  it('publicness stage: baseline without a repeated key is public', () => {
    assert.equal(stage('', '').public, true)
  })

  it('publicness stage: the served anonymous search with repeated facets is still public', () => {
    assert.equal(stage(FACETS, '').public, true)
  })

  it('publicness stage: a probe with repeated facets is still judged against the anonymous search', () => {
    assert.equal(stage('', FACETS).public, true, 'probe only')
    assert.equal(stage(FACETS, FACETS).public, true, 'probe and anonymous')
  })
})

test('TP twin: a document or persisted operation in any copy of either carrier keeps the conflict', () => {
  const enc = encodeURIComponent
  const mutation = 'mutation { del }'
  const persisted = { persistedQuery: { sha256Hash: 'op-1' } }
  const cases: [string, string, unknown, Record<string, string>?][] = [
    ['JSON body document', FACETS, { query: '{ viewer { id } }' }],
    ['form body document', FACETS, `query=${enc('{ viewer { id } }')}`, FORM_CT],
    ['body persisted operation', FACETS, { ...SEARCH, extensions: persisted }],
    ['first copy of a repeated body key', FACETS, `{"query":"${mutation}","query":"quarterly"}`],
    ['URL document', `?query=${enc(mutation)}`, SEARCH],
    ['URL document, form body', `?query=${enc(mutation)}`, 'query=quarterly', FORM_CT],
    ['first URL copy', `?query=${enc(mutation)}&query=quarterly`, SEARCH],
    ['URL persisted operation', `?extensions=${enc(JSON.stringify(persisted))}`, SEARCH],
    ['batch', FACETS, [{ query: '{ viewer { id } }' }, SEARCH]],
  ]
  for (const [label, query, body, headers = JSON_CT] of cases) {
    const path = `/graphql${query}`
    const parsed = parseGraphqlRequestView(toRequestView({ method: 'POST', path, headers, body }))
    assert.equal(parsed?.conflict, true, label)
    assert.ok(
      parsed.pairs.every(p => p.truncated && p.op?.type === 'mutation'),
      label,
    )
    assert.equal(post(path, body, headers).isReadOperation, false, label)
  }
})

describe('v8 dual_tenant_abac end to end: anonymous search-body write on the probed route', () => {
  it('TP twins: no anonymous write, or a refused one, still confirms', () => {
    const none = replayCase(pinWith(null))
    assert.equal(none.confirmed, true, none.reason)
    const refused = replayCase(
      pinWith({
        pathAndQuery: `${ROUTE}${FACETS}`,
        requestJson: SEARCH,
        status: 401,
        body: '{"error":"unauthorized"}',
      }),
    )
    assert.equal(refused.confirmed, true, refused.reason)
  })

  it('baseline: the served anonymous write without a repeated key rejects', () => {
    const v = replayCase(pinWith({ requestJson: SEARCH }))
    assert.equal(v.confirmed, false, v.reason)
  })

  it('the served anonymous write with repeated facets still rejects', () => {
    const v = replayCase(pinWith({ pathAndQuery: `${ROUTE}${FACETS}`, requestJson: SEARCH }))
    assert.equal(v.confirmed, false, `clean twin confirmed: ${v.reason}`)
  })
})
