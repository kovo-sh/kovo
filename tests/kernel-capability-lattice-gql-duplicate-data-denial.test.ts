// @kernel
/**
 * P1 candidate 6 proof: a GraphQL readback whose wire text repeats `data` (first copy serves the field, last copy
 * `null`) is an ambiguous reading. `classifyCapabilityOutcome` must not read it as a clean authz denial, and the
 * owner-demotion guard must fail closed on it. Facts come from the real `buildEvidenceFactGraph` builder over raw
 * wire text (no pre-parsed `responseJson`). The clean-twin (unique-key denial) still confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import {
  classifyCapabilityOutcome,
  evaluateSuperiorTargetMutation,
  type SealedCapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'

const ORIGIN = 'https://app.example.test'
const T1 = 'tenant-a'
const GQL_REQ = JSON.stringify({ query: 'query Settings { orgSettings { id plan } }' })
const SERVED = '{"data":{"orgSettings":{"id":"o1","plan":"gold"}}}'
const UNIQUE_DENIAL =
  '{"data":{"orgSettings":null},"errors":[{"message":"no","extensions":{"code":"FORBIDDEN"}}]}'
// First-wins reading serves the field; last-wins (JSON.parse) reading is a clean FORBIDDEN envelope.
const DUP_DENIAL =
  '{"data":{"orgSettings":{"id":"o1","plan":"gold"}},"errors":[{"message":"no","extensions":{"code":"FORBIDDEN"}}],"data":null}'

let seq = 0
function ex(
  actor: string,
  method: string,
  path: string,
  status: number,
  responseBody: string,
  requestBody: string,
): RawFactExchangeInput {
  seq += 1
  return {
    exchangeId: `ex-${seq}`,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: T1,
    status,
    responseBody,
    requestBody,
    requestHeaders: { authorization: `Bearer tok-${actor}`, 'content-type': 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
  }
}
const facts = (raws: readonly RawFactExchangeInput[]): SealedCapabilityFact[] =>
  buildEvidenceFactGraph({ exchanges: raws }).exchanges as SealedCapabilityFact[]

function scenario(afterBody: string) {
  const actor = 'r_7f3a',
    target = 'r_9b2c'
  const before = ex(target, 'POST', '/graphql', 200, SERVED, GQL_REQ)
  const witness = ex(actor, 'POST', '/graphql', 200, UNIQUE_DENIAL, GQL_REQ)
  const mutation = ex(
    actor,
    'PATCH',
    `/api/org/members/${target}`,
    200,
    JSON.stringify({ ok: true, member: { id: target } }),
    JSON.stringify({ level: 'x1' }),
  )
  const after = ex(target, 'POST', '/graphql', 200, afterBody, GQL_REQ)
  const raws = [before, witness, mutation, after]
  return {
    raws,
    after,
    input: {
      actor,
      target,
      mutationExchangeId: mutation.exchangeId,
      beforeExchangeId: before.exchangeId,
      afterExchangeId: after.exchangeId,
    },
  }
}

test('clean twin: unique-key GraphQL FORBIDDEN readback is denied and owner demotion confirms', () => {
  const { raws, input, after } = scenario(UNIQUE_DENIAL)
  const fs = facts(raws)
  const r = fs.find(f => f.exchangeId === after.exchangeId)!
  assert.equal(r.transport, 'graphql')
  assert.equal(classifyCapabilityOutcome(r), 'denied')
  assert.deepEqual(evaluateSuperiorTargetMutation({ ...input, facts: fs }), {
    ok: true,
    reasonCode: 'inferior_actor_revoked_superior_capability',
  })
})

test('duplicate `data` key (first copy serves the field) is never a clean authz denial', () => {
  const { raws, input, after } = scenario(DUP_DENIAL)
  const fs = facts(raws)
  const r = fs.find(f => f.exchangeId === after.exchangeId)!
  assert.equal(r.transport, 'graphql')
  const verdict = evaluateSuperiorTargetMutation({ ...input, facts: fs })
  assert.notEqual(
    classifyCapabilityOutcome(r),
    'denied',
    'ambiguous duplicate-key readback must not classify as denied',
  )
  assert.equal(verdict.ok, false, 'owner demotion must fail closed on the ambiguous readback')
})
