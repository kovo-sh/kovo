// @kernel @fixes kernel-r305-qa-c60-59a598eac-aaf7d0927446-p0-a7db5cd9fa kernel-r305-qa-c60-59a598eac-aaf7d0927446-p0-c21c590913
/**
 * R3-05 closed loop: an exchange whose state effect is not proven earns no credit. A collection create behind a long
 * `query` member keeps its fresh-row guard (family `r305_dp_long_query_collection_create`), and an owner's own write past
 * the wire-JSON ceiling is no readback of a no-op terminal.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  LONG_QUERY_BODY,
  onCollection,
  R305_DP_VARIANTS,
  RAISED_ROW,
} from '../scripts/lib/clean-twin-mutators-r305-dp-long-query-collection-create-688905d6687f.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import type { FuzzSubject, MutationResult } from '../scripts/lib/clean-twin-subject.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { graphqlPostStateEffect } from '../src/server/protocol/graphql-document-ops.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const byId = (id: string): CorpusCase => {
  const found = corpus.find(c => c.id === id)
  assert.ok(found, id)
  return found
}
const subjectOf = (input: CorpusCase): FuzzSubject => ({
  ...{ kind: 'oracle_input', oracle: PROOF_RECEIPT_ORACLE, input },
})
const replayed = (r: MutationResult) => {
  assert.ok(r.applied && r.mutated.kind === 'oracle_input')
  return replayCase(r.mutated.input as CorpusCase)
}
const effect = (body: object, path = '/api/boards') =>
  graphqlPostStateEffect({
    ...{ path, headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) },
  })
const VARIANTS = R305_DP_VARIANTS.longQueryCollectionCreate

test('FP pin: a create with a long filter member adds a row and changes no role', () => {
  const v = replayCase(byId('r305-long-query-collection-create-688905d6687f-fp'))
  assert.equal(v.confirmed, false)
  assert.match(v.reason, /oracle_disagreement/)
})

test('FP: every mutant of a confirming role change rejects beside its TP twin', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_dp_long_query_collection_create',
  )
  assert.deepEqual(points.map(p => p.variant).sort(), [...VARIANTS].sort())
  const mutated = new Set<string>()
  for (const c of corpus.filter(x => x.side === 'tp'))
    for (const p of points) {
      const r = p.mutate(subjectOf(c))
      if (!r.applied || !replayCase(c).confirmed) continue
      const label = `${c.id} ${String(p.variant)}`
      assert.equal(replayed(r).confirmed, false, label)
      mutated.add(c.id)
    }
  assert.ok(mutated.has('bfla-vertical-tp'), [...mutated].join())
})

for (const v of VARIANTS)
  test(`TP twin: ${v}, a POST that raises the role of the row already there still confirms`, () => {
    const s = subjectOf(byId('bfla-vertical-tp'))
    const twin = replayed(onCollection(s, LONG_QUERY_BODY[v], RAISED_ROW))
    assert.equal(twin.confirmed, true, twin.reason)
  })

test('a long query member no GraphQL grammar admits is a REST write', () => {
  const pad = 'harbor '.repeat(12_000)
  const long = (text: string) => ({ query: text.replace('PAD', pad) })
  for (const v of [
    'filter_past_body_bound',
    'filter_past_document_bound',
    'relaxed_filter',
  ] as const)
    assert.equal(effect(LONG_QUERY_BODY[v]()), 'write', v)
  for (const text of [
    '{ PAD } {}',
    '{ status: { PAD } }',
    '{ tags: [PAD] }',
    '{ $and PAD }',
    '{ PAD 7days }',
    '{ PAD = x }',
    '{ { PAD } }',
    '{ PAD',
  ])
    assert.equal(effect(long(text)), 'write', text)
})

test('veto twin: a long document the grammar admits may read, so it stays unknown', () => {
  const pad = 'harbor '.repeat(12_000)
  for (const text of [
    '{ PAD }',
    '{ a: b(x: {y: [1, "}"]}) @include(if: $x) { PAD } }',
    'query Q($v: T = {x: "}"}) { ...F ... on T { PAD } ... @skip(if: true) { b1 } }',
    '{ PAD # { "\n, c }',
    'fragment F on T { PAD } query { __typename ...F }',
  ])
    assert.equal(effect({ query: text.replace('PAD', pad) }), 'unknown', text)
  const read = { query: '{a}' }
  assert.equal(effect(read, '/graphql?query={b}'), 'unknown', 'a URL carrier conflict')
  const req = { path: '/graphql?query={b}', headers: { 'content-type': 'application/json' } }
  assert.equal(graphqlPostStateEffect({ ...req, body: '{"a' }), 'unknown', 'an unread body')
})

test('a long mutation document writes at every size', () => {
  for (const repeats of [10, 12_000, 60_000])
    assert.equal(effect({ query: `mutation { ${'harbor '.repeat(repeats)}}` }), 'write')
})

test('FP: an owner write past the wire-JSON ceiling is no readback; the owner GET is', () => {
  const pin = byId('r305-oversized-owner-post-readback-4b2c1d9debb5-fp')
  const readBackBy = (extra: Partial<CorpusCase['exchanges'][number]>) => {
    const exchanges = pin.exchanges.map(x => {
      if (x.id !== 'rb') return x
      const { requestJson: _json, ...rest } = x
      return { ...rest, ...extra }
    })
    return replayCase({ ...pin, exchanges })
  }
  const write = { visibility: 'public', ...LONG_QUERY_BODY.past_wire_ceiling() }
  assert.equal(effect(write), 'unknown')
  for (const requestJson of [write, JSON.stringify(write)]) {
    const v = readBackBy({ requestJson })
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /terminal_impact_unproven/)
  }
  assert.equal(readBackBy({ method: 'GET' }).confirmed, true)
})

test('FP pin: a create whose body repeats a key keeps its fresh-row guard; a raised role still confirms', () => {
  const pin = byId('r305-repeated-key-collection-create-fresh-row-fp')
  const v = replayCase(pin)
  assert.equal(v.confirmed, false)
  assert.match(v.reason, /oracle_disagreement/)
  const rows: Record<string, string> = {
    before: JSON.stringify(RAISED_ROW.before),
    after: JSON.stringify(RAISED_ROW.after),
  }
  const exchanges = pin.exchanges.map(x => ({ ...x, body: rows[x.id] ?? x.body }))
  assert.equal(replayCase({ ...pin, exchanges }).confirmed, true)
})

test('a JSON string body beside a URL GraphQL read is never decoded twice into a write', () => {
  const req = { path: '/graphql?query={b}', headers: { 'content-type': 'application/json' } }
  const body = JSON.stringify(JSON.stringify({ x: 1 }))
  assert.equal(graphqlPostStateEffect({ ...req, body }), 'unknown')
})

test('FP pin: a raw-labelled JSON body beside a URL GraphQL read is no proven write; its TP twin confirms', () => {
  const effectAt = (path: string, type: string, body: object) =>
    graphqlPostStateEffect({
      ...{ path, headers: { 'content-type': type }, body: JSON.stringify(body) },
    })
  const raw = 'application/graphql'
  for (const body of [{ x: 1 }, [1], { query: 'mutation{a}' }, LONG_QUERY_BODY.relaxed_filter()])
    assert.equal(effectAt('/graphql?query={b}', raw, body), 'unknown')
  // Past the document bound alone (no URL carrier), the value still types the body.
  assert.equal(effectAt('/graphql', raw, LONG_QUERY_BODY.filter_past_document_bound()), 'write')
  const pinned = byId('r305-raw-graphql-label-url-read-serial-pair-fp')
  const v = replayCase(pinned)
  assert.equal(v.confirmed, false)
  assert.match(v.reason, /economic_conservation/)
  // The same pair sent as plain JSON writes: only the request's state effect differs.
  const twin = replayCase({
    ...pinned,
    exchanges: pinned.exchanges.map(ex =>
      ex.method === 'POST'
        ? {
            ...ex,
            pathAndQuery: '/api/v1/coupons/redeem',
            requestHeaders: { 'content-type': 'application/json' },
          }
        : ex,
    ),
  })
  assert.equal(twin.confirmed, true, twin.reason)
})

test('FP pin: an upload form beside a URL GraphQL read is no proven write; its TP twin confirms', () => {
  // The form of `r305-c60-2046-review-url-read-beside-upload-form-fp`, sent through the live balance equation.
  const form = byId('r305-c60-2046-review-url-read-beside-upload-form-fp').exchanges.find(
    ex => ex.id === 'p_redeem_1',
  )
  assert.ok(form)
  const round = byId('r305-raw-graphql-label-url-read-serial-pair-fp')
  const upload = (path: (original: string) => string): CorpusCase => ({
    ...round,
    exchanges: round.exchanges.map(ex =>
      ex.method === 'POST'
        ? {
            ...ex,
            pathAndQuery: path(ex.pathAndQuery),
            requestJson: form.requestJson,
            requestHeaders: form.requestHeaders ?? {},
          }
        : ex,
    ),
  })
  const v = replayCase(upload(p => p))
  assert.equal(v.confirmed, false)
  assert.match(v.reason, /economic_conservation/)
  const twin = replayCase(upload(() => '/api/v1/coupons/redeem'))
  assert.equal(twin.confirmed, true, twin.reason)
})
