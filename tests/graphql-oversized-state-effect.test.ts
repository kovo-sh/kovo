// @kernel @fixes c60-59a598eac0
/**
 * c60-59a598eac0 guard suite (< 1s): a `POST` body the codec leaves opaque (`oversized_body` past the JSON parse bound,
 * or `json_duplicate_key`) decodes off the GraphQL transport, so `graphqlPostStateEffect` called it a proven `write`:
 * a padded GraphQL read lost its `stepMayReadState` veto and earned `stepMutatesState` credit. It is now `unknown`.
 * pmr-4b2c1d9debb5: a padded body that is a REST write or a GraphQL mutation is still a `write`.
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
  assessReadDisclosure,
  stepMayMutate,
  stepMayReadState,
  stepMutatesState,
  stepReadsState,
  stepStateEffect,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { graphqlPostStateEffect } from '../src/server/protocol/graphql-document-ops.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import type { RequestStateEffect } from '../src/server/protocol/operation-types.ts'

const JSON_CT = { 'content-type': 'application/json' }
const RAW_CT = { 'content-type': 'application/graphql' }
/** The codec's JSON parse bound, in trimmed characters. */
const PARSE_BOUND = 262_144
const READ_DOC = 'query { note(id: "note_1") { id ownerId } }'
const MUTATION_DOC = 'mutation { archiveNote(id: "note_1") { id } }'

/** `{"query":<doc>,"pad":"x..."}` of exactly `length` characters. */
function paddedEnvelope(query: string, length: number): string {
  const bare = JSON.stringify({ query, pad: '' }).length
  return JSON.stringify({ query, pad: 'x'.repeat(length - bare) })
}

const post = (body: string, headers: Record<string, string> = JSON_CT, path = '/graphql') => ({
  path,
  headers,
  body,
})
type Post = ReturnType<typeof post>

const OVERSIZED_READ = paddedEnvelope(READ_DOC, PARSE_BOUND + 1)

function assertEffect(label: string, req: Post, want: RequestStateEffect): void {
  assert.equal(graphqlPostStateEffect(req), want, `graphqlPostStateEffect: ${label}`)
  const step = {
    method: 'POST',
    pathAndQuery: req.path,
    requestBody: req.body,
    requestHeaders: req.headers,
  }
  assert.equal(stepStateEffect(step), want, `stepStateEffect: ${label}`)
  assert.equal(stepReadsState(step), want === 'read', `stepReadsState: ${label}`)
  assert.equal(stepMayReadState(step), want !== 'write', `stepMayReadState: ${label}`)
  assert.equal(stepMutatesState(step), want === 'write', `stepMutatesState: ${label}`)
  assert.equal(stepMayMutate(step), want !== 'read', `stepMayMutate: ${label}`)
}

const opaqueReason = (req: Post): string | null => {
  const { fidelity } = decodeProtocolRequest({ ...req, method: 'POST' })
  return fidelity.kind === 'opaque' ? fidelity.reason : null
}

describe('c60-59a598eac0: an opaque POST body is no proven write', () => {
  test('an oversized body that may carry a read is unknown, whichever batch or whitespace it carries', () => {
    const cases: ReadonlyArray<readonly [string, Post]> = [
      ['JSON GraphQL read', post(OVERSIZED_READ)],
      ['JSON GraphQL read, surrounding whitespace', post(`\n  ${OVERSIZED_READ}  \n`)],
      ['JSON GraphQL batch of reads', post(`[${OVERSIZED_READ}]`)],
      ['raw `{ ... }` document', post(`{ ${'note '.repeat(60_000)}}`, RAW_CT)],
    ]
    for (const [label, req] of cases) {
      assert.ok(req.body.trim().length > PARSE_BOUND, label)
      assert.equal(opaqueReason(req), 'oversized_body', label)
      assertEffect(label, req, 'unknown')
    }
  })

  // pmr-4b2c1d9debb5: `unknown` here let an owner's own padded mutation be credited as a post-mutation readback.
  test('an oversized GraphQL mutation still writes, as it does at the parse bound', () => {
    const req = post(paddedEnvelope(MUTATION_DOC, PARSE_BOUND + 1))
    assert.equal(opaqueReason(req), 'oversized_body')
    assertEffect('oversized JSON GraphQL mutation', req, 'write')
  })

  test('a raw application/graphql `query ...` past the document bound stays unknown', () => {
    for (const repeats of [15_000, 60_000])
      assertEffect(
        `raw query x${repeats}`,
        post(`query { ${'note '.repeat(repeats)}}`, RAW_CT),
        'unknown',
      )
  })

  test('a body repeating a JSON key is unknown on every transport it may decode as', () => {
    for (const body of [
      '{"query":"query{a}","query":null}',
      '{"query":null,"query":"query{a}"}',
      '{"query":"query{a}","query":"mutation{b}"}',
    ]) {
      assert.equal(opaqueReason(post(body)), 'json_duplicate_key', body)
      assertEffect(body, post(body), 'unknown')
    }
  })

  test('preserved: a body with one reading keeps its proven effect, up to the parse bound', () => {
    const rest = JSON.stringify({ title: 'n' })
    assertEffect('REST POST write', post(rest, JSON_CT, '/api/notes'), 'write')
    const largeRest = JSON.stringify({ title: 'n'.repeat(PARSE_BOUND - 100) })
    assertEffect('large REST POST write', post(largeRest, JSON_CT, '/api/notes'), 'write')
    assertEffect('GraphQL mutation', post(JSON.stringify({ query: MUTATION_DOC })), 'write')
    assertEffect('raw GraphQL mutation', post(MUTATION_DOC, RAW_CT), 'write')
    assertEffect('GraphQL read', post(JSON.stringify({ query: READ_DOC })), 'read')
    assertEffect('raw GraphQL read', post(READ_DOC, RAW_CT), 'read')
    const atBound = paddedEnvelope(READ_DOC, PARSE_BOUND)
    assert.equal(atBound.length, PARSE_BOUND)
    assertEffect('GraphQL read at the parse bound', post(atBound), 'read')
    const mutationAtBound = paddedEnvelope(MUTATION_DOC, PARSE_BOUND)
    assertEffect('GraphQL mutation at the parse bound', post(mutationAtBound), 'write')
  })
})

describe('c60-59a598eac0: the same-tenant read veto over an opaque control', () => {
  const served = { data: { note: { id: 'note_1', ownerId: 'user_a', title: 'quarterly draft' } } }
  const step = (
    id: string,
    arm: ImpactStep['arm'],
    handle: string,
    requestBody: string,
  ): ImpactStep => ({
    id,
    arm,
    method: 'POST',
    route: '/graphql',
    pathAndQuery: '/graphql',
    status: 200,
    actor: { handle, role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null },
    json: served,
    body: JSON.stringify(served),
    requestBody,
    requestHeaders: JSON_CT,
  })
  const probe = step('prb', 'probe', 'user_b', JSON.stringify({ query: READ_DOC }))
  const verdicts = (controlBody: string) => {
    const steps = [step('ctl', 'control', 'user_a', controlBody), probe]
    return {
      disclosure: assessReadDisclosure({ steps, probe }),
      authorization: assessAuthorizationImpact({ impactClass: 'authorization', steps }),
    }
  }

  test('FP twin: a tenant-shared record served to a same-tenant peer never confirms', () => {
    for (const [label, body] of [
      ['plain read control', JSON.stringify({ query: READ_DOC })],
      ['oversized read control', OVERSIZED_READ],
      ['repeated-key control', '{"query":"query{a}","query":null}'],
    ] as const) {
      const { disclosure, authorization } = verdicts(body)
      assert.equal(disclosure.satisfied, false, label)
      assert.match(disclosure.reason, /^Same-tenant read of org-shared resource/, label)
      assert.equal(authorization.satisfied, false, label)
    }
  })

  test('TP twin: a provable write control is no same-tenant read, so the disclosure still confirms', () => {
    const { disclosure, authorization } = verdicts(JSON.stringify({ query: MUTATION_DOC }))
    assert.equal(disclosure.satisfied, true, disclosure.reason)
    assert.deepEqual(disclosure.fields, ['data.note.ownerId', 'data.note.title'])
    assert.equal(authorization.satisfied, true, authorization.reason)
  })
})
