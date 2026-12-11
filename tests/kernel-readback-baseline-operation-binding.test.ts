/**
 * BH50 (kernel lane): a pre-probe baseline brackets a readback only when it is the same read request — the same
 * decoded operation and arguments, not just the same endpoint route. On a shared GraphQL endpoint a read of another
 * operation is no baseline, so it can never manufacture a persisted delta.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  hasBracketingBaselineDelta,
  isBoundReadbackDelta,
} from '../src/server/kernel/invariants/crypto-forgery.ts'

const ORIGIN = 'https://api.example.test'
const gql = (
  exchangeId: string,
  ts: number,
  query: string,
  variables: Record<string, unknown>,
  json: unknown,
  entityId?: string,
): HostTranscriptEntry =>
  ({
    exchangeId,
    origin: ORIGIN,
    timestampMs: ts,
    actorPersona: 'alice',
    ...(entityId ? { entityId } : {}),
    step: {
      id: exchangeId,
      arm: 'probe',
      method: 'POST',
      pathAndQuery: '/graphql',
      status: 200,
      actor: { handle: 'alice', role: null, tenant: null, auth: 'bearer', sameSite: null },
      requestHeaders: { 'content-type': 'application/json' },
      requestJson: { query, variables },
      json,
    },
  }) as HostTranscriptEntry
const byId = (...es: HostTranscriptEntry[]) => new Map(es.map(e => [e.exchangeId, e]))

const Q_DOC = 'query Doc($id: ID!) { doc(id: $id) { id title } }'
const Q_TEAM = 'query Team($id: ID!) { team(id: $id) { id name } }'
const M_DOC = 'mutation Save($id: ID!, $t: String!) { saveDoc(id: $id, title: $t) { id } }'

test('@kernel BH50 baseline of another GraphQL operation never brackets a readback', () => {
  const baseX = gql(
    'base-x',
    100,
    Q_TEAM,
    { id: 't1' },
    { data: { team: { id: 't1', name: 'a' } } },
  )
  const mut = gql('mut', 200, M_DOC, { id: 'd1', t: 'x' }, { data: { saveDoc: null } }, 'd1')
  const rbY = gql('rb-y', 300, Q_DOC, { id: 'd1' }, { data: { doc: { id: 'd1', title: 'orig' } } })
  const all = byId(baseX, mut, rbY)
  assert.equal(hasBracketingBaselineDelta(rbY, mut, all), false)
  assert.equal(isBoundReadbackDelta(rbY, mut, all), false)
})

test('@kernel BH50 same operation on another object is no baseline either', () => {
  const baseOther = gql(
    'base-o',
    100,
    Q_DOC,
    { id: 'd9' },
    { data: { doc: { id: 'd9', title: 'z' } } },
  )
  const mut = gql(
    'mut',
    200,
    M_DOC,
    { id: 'd1', t: 'x' },
    { data: { saveDoc: { id: 'd1' } } },
    'd1',
  )
  const rb = gql('rb', 300, Q_DOC, { id: 'd1' }, { data: { doc: { id: 'd1', title: 'orig' } } })
  assert.equal(hasBracketingBaselineDelta(rb, mut, byId(baseOther, mut, rb)), false)
})

test('@kernel BH50 clean twin: a same-operation baseline still brackets (delta true, zero delta false)', () => {
  const base = gql('base', 100, Q_DOC, { id: 'd1' }, { data: { doc: { id: 'd1', title: 'orig' } } })
  const mut = gql(
    'mut',
    200,
    M_DOC,
    { id: 'd1', t: 'x' },
    { data: { saveDoc: { id: 'd1' } } },
    'd1',
  )
  const rb = gql('rb', 300, Q_DOC, { id: 'd1' }, { data: { doc: { id: 'd1', title: 'x' } } })
  const all = byId(base, mut, rb)
  assert.equal(hasBracketingBaselineDelta(rb, mut, all), true)
  assert.equal(isBoundReadbackDelta(rb, mut, all), true)
  const same = gql('rb', 300, Q_DOC, { id: 'd1' }, { data: { doc: { id: 'd1', title: 'orig' } } })
  assert.equal(hasBracketingBaselineDelta(same, mut, byId(base, mut, same)), false)
})
