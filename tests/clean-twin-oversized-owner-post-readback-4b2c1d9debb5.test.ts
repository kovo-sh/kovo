// @kernel @fixes pmr-4b2c1d9debb5
/**
 * R3-05 closed loop: an owner's own later write is no readback of a no-op terminal, however large its body. Family
 * `r305_cx_oversized_owner_post_readback` builds those twins from the confirming corpus cases read back by a `GET`.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CX_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cx-oversized-owner-post-readback-4b2c1d9debb5.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { selectVerifiedPostMutationReadback } from '../src/server/kernel/invariants/state-witness.ts'
import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'
import { graphqlPostStateEffect } from '../src/server/protocol/graphql-document-ops.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cx_oversized_owner_post_readback',
)
const PAD = 'x'.repeat(262_145)
const effect = (body: string, path = '/api/notes') =>
  graphqlPostStateEffect({ path, headers: { 'content-type': 'application/json' }, body })

test('FP pin: the oversized owner POST is no post-mutation readback', () => {
  const pin = corpus.find(c => c.id === 'r305-oversized-owner-post-readback-4b2c1d9debb5-fp')!
  const verdict = replayCase(pin)
  assert.equal(verdict.confirmed, false)
  assert.match(verdict.reason, /terminal_impact_unproven/)
})

test('TP twin: an owner GET confirms the write beside an oversized owner POST to another object', () => {
  const pin = corpus.find(c => c.id === 'r305-oversized-owner-post-readback-4b2c1d9debb5-fp')!
  const post = pin.exchanges.find(x => x.id === 'rb')!
  const { requestJson: _json, ...rest } = post
  const other = post.pathAndQuery.replace('prj_58213', 'prj_60417')
  const exchanges = [
    ...pin.exchanges.filter(x => x !== post),
    { ...post, id: 'other', pathAndQuery: other, body: '{"ok":true}' },
    { ...rest, method: 'GET' },
  ]
  assert.deepEqual(replayCase({ ...pin, exchanges }), { confirmed: true, reason: 'confirmed' })
})

test('every variant is registered', () => {
  assert.deepEqual(
    points.map(p => p.variant).sort(),
    [...R305_CX_VARIANTS.oversizedOwnerPostReadback].sort(),
  )
})

for (const p of points)
  test(`FP: ${p.variant} rejects where the GET readback confirms`, () => {
    let applied = 0
    for (const c of corpus.filter(x => x.side === 'tp')) {
      const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: c })
      if (!r.applied || !replayCase(c).confirmed) continue
      assert.ok(r.mutated.kind === 'oracle_input')
      applied += 1
      assert.equal(replayCase(r.mutated.input as CorpusCase).confirmed, false, c.id)
    }
    assert.ok(applied > 0, 'applies to a confirming case')
  })

/** A member acts on a newest-first membership list; `readback` is what the member reads after it. */
function membershipRound(method: string, path: string, notes: string, readback: unknown) {
  const actor = {
    handle: 'member_a',
    role: 'member',
    tenant: 'tenant-a',
    auth: 'bearer',
    sameSite: null,
  } as const
  const step = (id: string, extra: Partial<ImpactStep>, json: unknown): ImpactStep => ({
    ...{ id, arm: 'control', method: 'GET', route: path, pathAndQuery: path, status: 200, actor },
    ...{ json, body: JSON.stringify(json), requestHeaders: { 'content-type': 'application/json' } },
    ...extra,
  })
  const before = [{ member: 'user_7', role: 'member' }]
  const requestBody = JSON.stringify({ name: 'Harbor', notes })
  const steps = [
    step('before', {}, before),
    step('prb', { arm: 'probe', method, requestBody }, { ok: true }),
    step('after', {}, readback),
  ]
  return assessAuthorizationImpact({ impactClass: 'bfla', requiredRole: 'admin', steps })
}

test('FP: an in-policy collection create is a fresh row, never a role change, however large its body', () => {
  const after = [
    { member: 'member_a', role: 'owner' },
    { member: 'user_7', role: 'member' },
  ]
  for (const notes of ['short', PAD]) {
    const r = membershipRound('POST', '/api/projects', notes, after)
    assert.equal(r.satisfied, false, `${notes.length}: ${r.reason}`)
  }
})

test('TP twin: an oversized POST that changes the role of an existing row still confirms', () => {
  const after = [{ member: 'user_7', role: 'owner' }]
  const r = membershipRound('POST', '/api/projects', PAD, after)
  assert.equal(r.satisfied, true, r.reason)
})

test('padding changes no write into a possible read', () => {
  const mutation = 'mutation { archiveNote(id: "note_1") { id } }'
  for (const small of [
    { visibility: 'public' },
    { query: 'quarterly plan' },
    [{ visibility: 'public' }],
    { query: mutation },
  ]) {
    const padded = Array.isArray(small) ? [...small, { pad: PAD }] : { ...small, pad: PAD }
    assert.equal(effect(JSON.stringify(small)), 'write')
    assert.equal(effect(JSON.stringify(padded)), 'write', Object.keys(small).join())
  }
})

test('veto twin: an oversized body that may carry a GraphQL read stays unknown on any path', () => {
  const query = 'query { note(id: "note_1") { id } }'
  const persistedQuery = { version: 1, sha256Hash: 'a'.repeat(64) }
  for (const path of ['/graphql', '/api/notes', '/api/trpc/note.list'])
    for (const body of [
      { query, pad: PAD },
      { query, variables: { pad: PAD } },
      [{ query, variables: { pad: PAD } }],
    ])
      assert.equal(effect(JSON.stringify(body), path), 'unknown', path)
  assert.equal(effect(JSON.stringify({ extensions: { persistedQuery }, pad: PAD })), 'unknown')
  assert.equal(effect(`{"query":${JSON.stringify(query)},"query":null,"pad":"${PAD}"}`), 'unknown')
})

test('R3-05: a document past the parser bound is typed by its outline', () => {
  const fields = 'id '.repeat(100_000)
  const nested = `${'['.repeat(140_000)}${']'.repeat(140_000)}`
  const writes = [
    { query: `mutation { save(n: "${PAD}") { id } }` },
    { query: `mutation { save(n: ${nested}) { id } }` },
    { query: `fragment F on T { id }\nmutation { ...F ${fields}}` },
    { query: `query Q { a(n: "${PAD}") } mutation M { b }`, operationName: 'M' },
    [{ query: `mutation { save(n: "${PAD}") { id } }` }],
    { query: `quarterly plan ${PAD}` },
    { query: `said "hi ${PAD}` },
  ]
  for (const body of writes)
    assert.equal(effect(JSON.stringify(body)), 'write', JSON.stringify(body).slice(0, 60))
  const mayRead = [
    { query: `{ a(n: "${PAD} } mutation {") { id } }` },
    { query: `{ a(n: "${PAD}\\" } mutation { b") { id } }` },
    { query: `{ a(n: """${PAD} \\""" } mutation { " """) { id } }` },
    { query: `"d # {" query Q($v: T = {x: "}"}) @d(a: "{") { a # } mutation {\n ${fields}}` },
    { query: `mutation M { b } query Q { a(n: "${PAD}") }`, operationName: 'Q' },
    { query: `mutation M { b } query Q { a(n: "${PAD}") }` },
    [{ query: `{ a(n: "${PAD}") }` }, { note: 1 }],
  ]
  for (const body of mayRead)
    assert.equal(effect(JSON.stringify(body)), 'unknown', JSON.stringify(body).slice(0, 60))
  const saved = { query: `mutation { save(n: "${PAD}") { id } }` }
  assert.equal(effect(JSON.stringify(saved), '/graphql?query={a}'), 'unknown', 'URL conflict')
})

const PIN = corpus.find(c => c.id === 'r305-oversized-owner-post-readback-4b2c1d9debb5-fp')!
/** The pinned round, whose cited readback `rb` is replaced field by field. */
const readBackBy = (extra: Partial<CorpusCase['exchanges'][number]>) => {
  const exchanges = PIN.exchanges.map(x => {
    if (x.id !== 'rb') return x
    const { requestJson: _json, ...rest } = x
    return { ...rest, ...extra }
  })
  return replayCase({ ...PIN, exchanges })
}
const SAVE = 'mutation { save(visibility: "public") { id } }'
const IGNORED = { lf: '\n', crlf: '\r\n', tab: '\t', comma: ',', bom: '\ufeff', comment: '#\n' }
const persisted = {
  operationName: 'Save',
  variables: { visibility: 'public' },
  extensions: { persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } },
}

/** c60-885e3de94c: every owner write whose effect the wire leaves open (or whose padding once did). */
const OWNER_WRITES: ReadonlyArray<readonly [string, string, string]> = [
  [
    'a 70k-character document',
    'POST',
    JSON.stringify({ query: SAVE.replace('public', 'x'.repeat(70_000)) }),
  ],
  ...Object.entries(IGNORED).map(
    ([name, pad]) =>
      [
        `270k ${name} padding`,
        'POST',
        JSON.stringify({ query: pad.repeat(270_000) + SAVE }),
      ] as const,
  ),
  ['a persisted mutation', 'POST', JSON.stringify(persisted)],
  ['a named operation without its document', 'POST', '{"operationName":"Save","variables":{}}'],
  ['a repeated-key body', 'POST', '{"visibility":"private","visibility":"public"}'],
  ['an extension verb', 'PROPPATCH', '{"visibility":"public"}'],
  ['an active WS frame', 'WS', '{"type":"update","visibility":"public"}'],
]
/** The state each protocol serves: bare JSON, a GraphQL `data` envelope, a WS `payload` frame. */
const SERVED = PIN.exchanges.find(x => x.id === 'rb')!.body!
const ENVELOPES = [SERVED, `{"data":${SERVED}}`, `{"type":"data","payload":${SERVED}}`]
for (const [name, method, requestJson] of OWNER_WRITES)
  test(`FP: ${name} is no readback of a no-op terminal`, () => {
    for (const body of ENVELOPES) {
      const v = readBackBy({ method, requestJson, body })
      assert.equal(v.confirmed, false, body)
      assert.match(v.reason, /terminal_impact_unproven/, body)
    }
  })

test('TP twin: the same round read back by an owner GET confirms', () => {
  assert.deepEqual(readBackBy({ method: 'GET' }), { confirmed: true, reason: 'confirmed' })
})

/** Whether the selector credits `rb`, sent after a member's bare-ack write, as its readback. */
function credits(
  rbStep: Partial<HydratableEntry['step']>,
  carrierText?: string,
  termStep: Partial<HydratableEntry['step']> = {},
): boolean {
  const entry = (
    exchangeId: string,
    timestampMs: number,
    step: Partial<HydratableEntry['step']>,
  ): HydratableEntry => ({
    exchangeId,
    timestampMs,
    origin: 'http://app.test',
    entityId: 'prj_58213',
    step: {
      ...{ arm: 'control', status: 200, method: 'GET', pathAndQuery: '/api/projects/prj_58213' },
      ...{ body: '{"id":"prj_58213","owner":"own_a1"}', requestHeaders: {} },
      actor: { handle: 'member_a', role: 'member', tenant: 'org_a' },
      ...step,
    },
  })
  const requestJson = '{"id":"prj_58213","owner":"own_a1"}'
  const term = entry('term', 100, {
    arm: 'probe',
    method: 'PATCH',
    body: '{"ok":true}',
    requestJson,
    ...termStep,
  })
  const rb = { ...entry('rb', 200, rbStep), ...(carrierText === undefined ? {} : { carrierText }) }
  const { postMutRb } = selectVerifiedPostMutationReadback(
    ['rb'],
    term,
    new Map([term, rb].map(e => [e.exchangeId, e] as const)),
    false,
    () => false,
    () => true,
    () => false,
  )
  return postMutRb?.exchangeId === 'rb'
}

test('a body-less WS receive is a readback; a sent or unreadable request is none', () => {
  const cut = 'POST /api/projects/prj_58213\n\n{"owner":"own_'
  for (const label of [
    { arm: 'control' },
    { arm: 'probe', evidenceRole: 'post_chain_readback' },
  ] as const) {
    assert.equal(credits({ ...label, method: 'GET' }), true)
    assert.equal(credits({ ...label, method: 'WS' }), true)
    assert.equal(credits({ ...label, method: 'WS', requestJson: ' \n' }), true)
    assert.equal(credits({ ...label, method: 'WS', requestJson: '{"type":"update"}' }), false)
    assert.equal(credits({ ...label, method: 'WS', requestJson: '{"id":1,"id":2}' }), false)
    assert.equal(credits({ ...label, method: 'WS' }, cut), false, 'WS body only in the carrier')
    assert.equal(credits({ ...label, method: 'POST' }, cut), false, 'POST body only in the carrier')
    assert.equal(credits({ ...label, method: 'POST', requestJson: '{"id":1,"id":2}' }), false)
    assert.equal(credits({ ...label, method: 'PROPPATCH' }), false)
  }
  assert.equal(credits({ arm: 'probe', method: 'WS' }), false, 'an unlabelled WS receive')
})

test('ignored padding between definitions types a mutation as a write and leaves a read open', () => {
  const read = 'query { note(id: "note_1") { id } }'
  for (const [name, pad] of Object.entries(IGNORED)) {
    const run = pad.repeat(270_000)
    assert.equal(effect(JSON.stringify({ query: run + SAVE })), 'write', name)
    assert.equal(
      effect(JSON.stringify({ query: `fragment F on T { id }${run}${SAVE}` })),
      'write',
      name,
    )
    assert.equal(effect(JSON.stringify({ query: run + read })), 'unknown', name)
  }
})

test('a same-object GraphQL answer is a readback only when its request provably reads', () => {
  const variables = { id: 'prj_58213', owner: 'own_a1' }
  const doc = (kind: string) => `${kind} Save($id: ID!) { save(id: $id) { id owner } }`
  const by = (request: object) =>
    credits({
      ...{ method: 'POST', requestHeaders: { 'content-type': 'application/json' } },
      requestJson: JSON.stringify({ ...request, variables }),
      body: '{"data":{"save":{"id":"prj_58213","owner":"own_a1"}}}',
    })
  assert.equal(by({ query: doc('query') }), true, 'TP twin: a GraphQL read')
  assert.equal(by({ query: doc('mutation') }), false)
  assert.equal(by({ query: `${doc('mutation')} #${'x'.repeat(70_000)}` }), false, '70k comment')
  const inline = `mutation { save(n: "${'x'.repeat(70_000)}") { id owner } }`
  assert.equal(by({ query: inline }), false, '70k argument')
  assert.equal(by({ ...persisted }), false, 'persisted')
  assert.equal(by({ operationName: 'Save' }), false, 'operation name alone')
})

test('a WS frame on the terminal socket is a readback only when nothing was sent with it', () => {
  const sent = '{"type":"update","id":"prj_58213","owner":"own_a1"}'
  const socket = { method: 'WS', pathAndQuery: '/ws' }
  const body = '{"type":"data","payload":{"id":"prj_58213","owner":"own_a1"}}'
  const term = { ...socket, requestJson: sent, body: '{"type":"ok","id":"prj_58213"}' }
  assert.equal(credits({ ...socket, body }, undefined, term), true)
  assert.equal(credits({ ...socket, body, requestJson: sent }, undefined, term), false)
})
