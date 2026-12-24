// @kernel @fixes kernel-r305-qa-kc-r2a-kernel-2f4e586de179-p0-8f338338a1
/**
 * R3-05 P0 a686de082938 guard (< 1s): `stepReadsState` has callers of both polarities, and `!stepReadsState` is positive
 * WRITE evidence for the `state_transition_binding` fromHop (`verifyReadOnlyStateTransitionGuard`). A read verb whose URL
 * carries GraphQL is therefore a non-read only for a decoded, untruncated mutation / subscription slot. The codec's
 * fail-closed `isReadOperation=false` for an unknown persisted id, a non-digest hash or an ambiguous multi-operation
 * document is READ gating, never proof of a write: those GETs stay reads and a GET -> GET transition fails closed.
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { verifyReadOnlyStateTransitionGuard } from '../src/server/kernel/invariants/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  stepReadsState,
  type GraphqlStepView,
} from '../src/server/kernel/invariants/oracle-invariants-1.ts'

const enc = encodeURIComponent
const ext = (persistedQuery: Record<string, unknown>): string =>
  `/graphql?extensions=${enc(JSON.stringify({ persistedQuery }))}`

/** Read verbs whose URL GraphQL slot the codec cannot type: codec non-read, kernel read. */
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

test('a686de082938: an untyped URL GraphQL slot on a read verb stays a read', () => {
  for (const method of ['GET', 'HEAD']) {
    for (const [label, pathAndQuery] of UNTYPED_READS) {
      const d = decodeProtocolRequest({ method, path: pathAndQuery })
      assert.equal(d.transport, 'graphql', `${method} ${label}: codec transport`)
      assert.equal(d.isReadOperation, false, `${method} ${label}: codec read gating fails closed`)
      assert.equal(stepReadsState({ method, pathAndQuery }), true, `${method} ${label}`)
    }
  }
})

test('a686de082938 twin: a decoded URL mutation / subscription on a read verb is no read', () => {
  for (const doc of [
    'mutation { acceptInvite(id: "inv_42") { id } }',
    'subscription S { inviteChanged { id } }',
  ]) {
    const step: GraphqlStepView = { method: 'GET', pathAndQuery: `/graphql?query=${enc(doc)}` }
    assert.equal(stepReadsState(step), false, doc)
  }
  // A sha256-keyed persisted GET is a codec read and a kernel read.
  assert.equal(
    stepReadsState({ method: 'GET', pathAndQuery: ext({ sha256Hash: 'a'.repeat(64) }) }),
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
  const mutation = `/graphql?query=${enc('mutation { acceptInvite(id: "inv_42") { id } }')}`
  const ok = verifyReadOnlyStateTransitionGuard(
    { from: entry('hop1', mutation, 2), to },
    'inv_42',
    ablation,
    false,
  )
  assert.equal(ok, null, 'a decoded GET mutation fromHop is state-mutating')
})
