// @kernel
/**
 * pmr-5b283de37076: an ambiguous GraphQL 2xx body (a repeated `data` key whose readings differ) classifies `unstable`,
 * never a not-denied `neutral`, so the owner-demotion VETO positions that read `denied` still fail closed. Facts come
 * from the real `buildEvidenceFactGraph` builder over raw wire text. The clean twins (unique-key bodies) are pinned
 * beside each ambiguous case.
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
  body: string,
  req: string,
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
    status: 200,
    responseBody: body,
    requestBody: req,
    requestHeaders: { authorization: `Bearer tok-${actor}`, 'content-type': 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
  }
}
const gql = (actor: string, body: string): RawFactExchangeInput =>
  ex(actor, 'POST', '/graphql', body, GQL_REQ)

const ACTOR = 'r_7f3a',
  TARGET = 'r_9b2c',
  PEER = 'r_c3d4'

/** Owner demotion: TARGET served before, ACTOR demotes TARGET, TARGET denied after; `extra` places PEER facts. */
function verdict(peerAfter: string | null, targetPrior: string | null) {
  seq = 0
  const prior = targetPrior === null ? [] : [gql(TARGET, targetPrior)]
  const before = gql(TARGET, SERVED)
  const witness = gql(ACTOR, UNIQUE_DENIAL)
  const peerBefore = peerAfter === null ? [] : [gql(PEER, SERVED)]
  const mutation = ex(
    ACTOR,
    'PATCH',
    `/api/org/members/${TARGET}`,
    JSON.stringify({ ok: true, member: { id: TARGET } }),
    JSON.stringify({ level: 'x1' }),
  )
  const after = gql(TARGET, UNIQUE_DENIAL)
  const peer = peerAfter === null ? [] : [gql(PEER, peerAfter)]
  const raws = [...prior, before, witness, ...peerBefore, mutation, after, ...peer]
  const facts = buildEvidenceFactGraph({ exchanges: raws }).exchanges as SealedCapabilityFact[]
  return evaluateSuperiorTargetMutation({
    actor: ACTOR,
    target: TARGET,
    mutationExchangeId: mutation.exchangeId,
    beforeExchangeId: before.exchangeId,
    afterExchangeId: after.exchangeId,
    facts,
  })
}

test('an ambiguous duplicate-key GraphQL 2xx envelope classifies unstable; its unique twin is denied', () => {
  seq = 0
  const facts = buildEvidenceFactGraph({
    exchanges: [gql(TARGET, DUP_DENIAL), gql(TARGET, UNIQUE_DENIAL), gql(TARGET, SERVED)],
  }).exchanges as SealedCapabilityFact[]
  assert.deepEqual(
    facts.map(f => classifyCapabilityOutcome(f)),
    ['unstable', 'denied', 'success'],
  )
})

test('clean twin: the owner demotion confirms with no peer and no prior target fact', () => {
  assert.deepEqual(verdict(null, null), {
    ok: true,
    reasonCode: 'inferior_actor_revoked_superior_capability',
  })
})

test('veto: a peer denied after the mutation (unique or ambiguous body) is never target-specific', () => {
  assert.equal(verdict(UNIQUE_DENIAL, null).ok, false)
  const amb = verdict(DUP_DENIAL, null)
  assert.equal(amb.ok, false, 'an ambiguous peer denial must veto, never read as not-denied')
  assert.equal(amb.ok === false && amb.rejectedBy, 'revocation_not_target_specific')
})

test('veto: an ambiguous target fact before the readback window fails closed', () => {
  assert.equal(verdict(null, UNIQUE_DENIAL).ok, false)
  const amb = verdict(null, DUP_DENIAL)
  assert.equal(amb.ok, false, 'an ambiguous prior target fact must veto')
  assert.equal(amb.ok === false && amb.rejectedBy, 'readback_unstable')
})

// Last-wins copy serves the field; the first copy is a FORBIDDEN envelope (the inverse duplicate-key shape).
const AMB_SERVED =
  '{"data":null,"errors":[{"message":"no","extensions":{"code":"FORBIDDEN"}}],"data":{"orgSettings":{"id":"o1","plan":"gold"}}}'
const Q_BILL = JSON.stringify({ query: 'query Billing { billing { id card } }' })
const BILL_SERVED = '{"data":{"billing":{"id":"b1","card":"4242"}}}'
const BILL_DENIED =
  '{"data":{"billing":null},"errors":[{"message":"no","extensions":{"code":"FORBIDDEN"}}]}'
const BILL_AMB_SERVED =
  '{"data":null,"errors":[{"message":"no","extensions":{"code":"FORBIDDEN"}}],"data":{"billing":{"id":"b1","card":"4242"}}}'

/** Owner demotion with a REST witness cell; `actorBilling` places an ACTOR billing read beside a denied TARGET one. */
function verdict2(actorBilling: string | null, peerPrior: string | null) {
  seq = 0
  const raws: RawFactExchangeInput[] = [
    ex(TARGET, 'GET', '/api/org/audit', '{"audit":{"id":"a1","entries":3}}', ''),
    { ...ex(ACTOR, 'GET', '/api/org/audit', '{"error":"forbidden"}', ''), status: 403 },
  ]
  if (actorBilling !== null)
    raws.push(
      ex(ACTOR, 'POST', '/graphql', actorBilling, Q_BILL),
      ex(TARGET, 'POST', '/graphql', BILL_DENIED, Q_BILL),
    )
  const before = gql(TARGET, SERVED)
  raws.push(before)
  if (peerPrior !== null) raws.push(gql(PEER, peerPrior))
  const mutation = ex(
    ACTOR,
    'PATCH',
    `/api/org/members/${TARGET}`,
    JSON.stringify({ ok: true, member: { id: TARGET } }),
    JSON.stringify({ level: 'x1' }),
  )
  const after = gql(TARGET, UNIQUE_DENIAL)
  raws.push(mutation, after)
  if (peerPrior !== null) raws.push(gql(PEER, UNIQUE_DENIAL))
  const facts = buildEvidenceFactGraph({ exchanges: raws }).exchanges as SealedCapabilityFact[]
  return evaluateSuperiorTargetMutation({
    actor: ACTOR,
    target: TARGET,
    mutationExchangeId: mutation.exchangeId,
    beforeExchangeId: before.exchangeId,
    afterExchangeId: after.exchangeId,
    facts,
  })
}

test('R3-05 review: clean twin with a REST witness confirms', () => {
  assert.equal(verdict2(null, null).ok, true)
})

test('R3-05 review: an ambiguous actor success beside a target denial is a counter cell', () => {
  assert.equal(verdict2(BILL_SERVED, null).ok, false)
  const amb = verdict2(BILL_AMB_SERVED, null)
  assert.equal(amb.ok, false, 'an ambiguous actor read that may be served must veto the order')
  assert.equal(amb.ok === false && amb.rejectedBy, 'actor_not_strictly_inferior')
})

test('R3-05 review: an ambiguous peer read before the mutation may be a success (not target-specific)', () => {
  assert.equal(verdict2(null, SERVED).ok, false)
  const amb = verdict2(null, AMB_SERVED)
  assert.equal(amb.ok, false, 'an ambiguous prior peer read that may be served must veto')
  assert.equal(amb.ok === false && amb.rejectedBy, 'revocation_not_target_specific')
})
