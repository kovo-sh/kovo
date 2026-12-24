// @kernel @fixes kernel-r305-qa-kc-r2a-kernel-2f4e586de179-p0-8f338338a1
/**
 * R3-05 P0 a686de082938 guard (< 1s), superseded by the c60-dcb4c49ebf three-valued effect: a read verb whose URL
 * GraphQL slot the codec cannot type as a read (an unknown persisted id, a non-digest hash, an ambiguous multi-operation
 * document, a repeated key) or decodes as a mutation / subscription is `unknown`: never a proven read (no read credit)
 * and never a proven write (no write credit). The `state_transition_binding` fromHop guard reads it with
 * `stepMayReadState`, so every such GET -> GET transition fails closed, the decoded GET mutation included.
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { verifyReadOnlyStateTransitionGuard } from '../src/server/kernel/invariants/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  stepMayReadState,
  stepMutatesState,
  stepReadsState,
  stepStateEffect,
  type GraphqlStepView,
} from '../src/server/kernel/invariants/oracle-invariants-1.ts'

const enc = encodeURIComponent
const ext = (persistedQuery: Record<string, unknown>): string =>
  `/graphql?extensions=${enc(JSON.stringify({ persistedQuery }))}`

/** Read verbs whose URL GraphQL slot the codec cannot type: codec non-read, kernel `unknown`. */
const UNTYPED_READS: ReadonlyArray<readonly [string, string]> = [
  ['persisted id, no hash', ext({ version: 1, id: 'inviteMeta' })],
  ['persisted non-digest hash', ext({ version: 1, sha256Hash: 'abc' })],
  ['ambiguous multi-op, no operationName', `/graphql?query=${enc('query A { a } query B { b }')}`],
  ['oversized document', `/graphql?query=${enc(`query { ${'a '.repeat(100_000)}}`)}`],
  [
    'repeated URL query key (read first, mutation last)',
    `/graphql?query=${enc('query A { a }')}&query=${enc('mutation B { b }')}`,
  ],
]

test('a686de082938 / c60-dcb4c49ebf: an untyped URL GraphQL slot on a read verb is unknown, never a write', () => {
  for (const method of ['GET', 'HEAD']) {
    for (const [label, pathAndQuery] of UNTYPED_READS) {
      const d = decodeProtocolRequest({ method, path: pathAndQuery })
      assert.equal(d.transport, 'graphql', `${method} ${label}: codec transport`)
      assert.equal(d.isReadOperation, false, `${method} ${label}: codec read gating fails closed`)
      assert.equal(stepStateEffect({ method, pathAndQuery }), 'unknown', `${method} ${label}`)
      assert.equal(
        stepReadsState({ method, pathAndQuery }),
        false,
        `${method} ${label}: no read credit`,
      )
      assert.equal(
        stepMayReadState({ method, pathAndQuery }),
        true,
        `${method} ${label}: read veto stands`,
      )
      assert.equal(
        stepMutatesState({ method, pathAndQuery }),
        false,
        `${method} ${label}: no write credit`,
      )
    }
  }
})

test('a686de082938 twin: a decoded URL mutation / subscription on a read verb is unknown (no read, no write)', () => {
  for (const doc of [
    'mutation { acceptInvite(id: "inv_42") { id } }',
    'subscription S { inviteChanged { id } }',
  ]) {
    const step: GraphqlStepView = { method: 'GET', pathAndQuery: `/graphql?query=${enc(doc)}` }
    assert.equal(stepReadsState(step), false, doc)
    assert.equal(stepStateEffect(step), 'unknown', doc)
  }
  // c60-dcb4c49ebf: a sha256-keyed persisted GET is a codec read, but the hash may name a mutation: `unknown`.
  assert.equal(
    stepStateEffect({ method: 'GET', pathAndQuery: ext({ sha256Hash: 'a'.repeat(64) }) }),
    'unknown',
  )
  // Clean twin: a URL-carried read document stays a read.
  assert.equal(
    stepReadsState({ method: 'GET', pathAndQuery: `/graphql?query=${enc('{ a }')}` }),
    true,
  )
})

const entry = (id: string, pathAndQuery: string, ts: number): HostTranscriptEntry =>
  ({
    exchangeId: id,
    seq: ts,
    timestampMs: ts,
    origin: 'https://app-a.example.test',
    step: {
      id,
      arm: 'probe',
      method: 'GET',
      status: 200,
      route: pathAndQuery.split('?')[0],
      pathAndQuery,
    },
  }) as unknown as HostTranscriptEntry

test('a686de082938: verifyReadOnlyStateTransitionGuard rejects an untyped GraphQL GET fromHop', () => {
  const to = entry('hop2', '/v1/orgs/org_b/invites/inv_42/records', 3)
  const ablation = entry('abl', '/v1/orgs/org_b/invites/inv_42/records', 1)
  for (const [label, pathAndQuery] of UNTYPED_READS) {
    const err = verifyReadOnlyStateTransitionGuard(
      { from: entry('hop1', pathAndQuery, 2), to },
      'inv_42',
      ablation,
      false,
    )
    assert.match(err ?? '', /requires a state-mutating fromHop/, label)
  }
  // c60-dcb4c49ebf: a decoded GET mutation fromHop is `unknown` (a route ignoring `?query=` serves a read): it vetoes too.
  const mutation = `/graphql?query=${enc('mutation { acceptInvite(id: "inv_42") { id } }')}`
  const err = verifyReadOnlyStateTransitionGuard(
    { from: entry('hop1', mutation, 2), to },
    'inv_42',
    ablation,
    false,
  )
  assert.match(err ?? '', /requires a state-mutating fromHop/, 'decoded GET mutation fromHop')
  // Clean twin: a provable write fromHop (a REST POST) is state-mutating.
  const write = {
    ...entry('hop1', '/v1/orgs/org_b/invites/inv_42/accept', 2),
  } as unknown as { step: Record<string, unknown> }
  write.step = { ...write.step, method: 'POST', requestBody: '{"accept":true}' }
  const ok = verifyReadOnlyStateTransitionGuard(
    { from: write as unknown as HostTranscriptEntry, to },
    'inv_42',
    ablation,
    false,
  )
  assert.equal(ok, null, 'a REST POST fromHop is state-mutating')
})
