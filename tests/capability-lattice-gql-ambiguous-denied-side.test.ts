// @kernel
/**
 * kernel-r305-qa-05ed-cap-latt-b2579512c2e3-p0-{780dfc4941,48cc8df2eb}: an ambiguous GraphQL 2xx denial (a repeated
 * `data` key whose first copy serves the field and whose last-wins fold is a clean FORBIDDEN envelope) must never weaken
 * a veto that reads `denied`. The landed QA-05ED kernel read such a body as a not-denied `neutral`, so (1) a target's
 * same-cell read before the mutation no longer vetoed, (2) a third principal's post-mutation read no longer made the
 * revocation cell-wide, and (3) a target-side lattice counter cell was dropped. Each case is pinned beside its clean twin
 * (unique-key bodies) over the real `buildEvidenceFactGraph` builder. Rejecting FP corpus pin:
 * `r305-gql-ambiguous-target-prior-2f4c971e0798-fp`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import {
  evaluateSuperiorTargetMutation,
  type SealedCapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'

const ORIGIN = 'https://app.example.test'
const Q_SETTINGS = JSON.stringify({ query: 'query Settings { orgSettings { id plan } }' })
const Q_BILL = JSON.stringify({ query: 'query Billing { billing { id card } }' })
const FORBIDDEN = '"errors":[{"message":"no","extensions":{"code":"FORBIDDEN"}}]'
const SERVED = '{"data":{"orgSettings":{"id":"o1","plan":"gold"}}}'
const DENIED = `{"data":{"orgSettings":null},${FORBIDDEN}}`
// First-wins reading serves the field; last-wins (JSON.parse) reading is a clean FORBIDDEN envelope.
const AMB_DENIED = `{"data":{"orgSettings":{"id":"o1","plan":"gold"}},${FORBIDDEN},"data":null}`
const BILL_SERVED = '{"data":{"billing":{"id":"b1","card":"4242"}}}'
const BILL_DENIED = `{"data":{"billing":null},${FORBIDDEN}}`
const BILL_AMB_DENIED = `{"data":{"billing":{"id":"b1","card":"4242"}},${FORBIDDEN},"data":null}`

const ACTOR = 'r_7f3a',
  TARGET = 'r_9b2c',
  PEER = 'r_c3d4'

let seq = 0
function ex(
  actor: string,
  method: string,
  path: string,
  body: string,
  req: string,
  status = 200,
): RawFactExchangeInput {
  seq += 1
  return {
    exchangeId: `ex-${seq}`,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: 'tenant-a',
    status,
    responseBody: body,
    requestBody: req,
    requestHeaders: { authorization: `Bearer tok-${actor}`, 'content-type': 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
  }
}
const gql = (actor: string, body: string, q = Q_SETTINGS) => ex(actor, 'POST', '/graphql', body, q)

interface Placement {
  /** TARGET's same-cell settings read between `before` and the mutation. */
  readonly targetPrior?: string
  /** PEER's settings read after the mutation (PEER is served before it). */
  readonly peerAfter?: string
  /** TARGET's billing read beside ACTOR's served billing read (a lattice counter cell). */
  readonly targetBilling?: string
}

/** Owner demotion over a REST witness cell: TARGET served before, ACTOR demotes TARGET, TARGET denied after. */
function verdict(p: Placement) {
  seq = 0
  const raws: RawFactExchangeInput[] = [
    ex(TARGET, 'GET', '/api/org/audit', '{"audit":{"id":"a1","entries":3}}', ''),
    ex(ACTOR, 'GET', '/api/org/audit', '{"error":"forbidden"}', '', 403),
  ]
  if (p.targetBilling !== undefined)
    raws.push(gql(ACTOR, BILL_SERVED, Q_BILL), gql(TARGET, p.targetBilling, Q_BILL))
  if (p.peerAfter !== undefined) raws.push(gql(PEER, SERVED))
  const before = gql(TARGET, SERVED)
  raws.push(before)
  if (p.targetPrior !== undefined) raws.push(gql(TARGET, p.targetPrior))
  const mutation = ex(
    ACTOR,
    'PATCH',
    `/api/org/members/${TARGET}`,
    JSON.stringify({ ok: true, member: { id: TARGET } }),
    JSON.stringify({ level: 'x1' }),
  )
  const after = gql(TARGET, DENIED)
  raws.push(mutation, after)
  if (p.peerAfter !== undefined) raws.push(gql(PEER, p.peerAfter))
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

const rejectedBy = (v: ReturnType<typeof verdict>): string | null => (v.ok ? null : v.rejectedBy)

test('clean twin: the owner demotion confirms with unique-key bodies and a served target-side counter read', () => {
  assert.deepEqual(verdict({}), {
    ok: true,
    reasonCode: 'inferior_actor_revoked_superior_capability',
  })
  assert.equal(verdict({ peerAfter: SERVED }).ok, true)
  assert.equal(verdict({ targetBilling: BILL_SERVED }).ok, true)
})

test('48cc8df2eb: an ambiguous target denial before the mutation vetoes like its unique twin', () => {
  assert.equal(rejectedBy(verdict({ targetPrior: DENIED })), 'target_access_unstable_before')
  assert.equal(rejectedBy(verdict({ targetPrior: AMB_DENIED })), 'readback_unstable')
})

test('780dfc4941: an ambiguous third-principal denial after the mutation is never target-specific', () => {
  assert.equal(rejectedBy(verdict({ peerAfter: DENIED })), 'revocation_not_target_specific')
  assert.equal(rejectedBy(verdict({ peerAfter: AMB_DENIED })), 'revocation_not_target_specific')
})

test('780dfc4941: an ambiguous target-side denial beside an actor success stays a lattice counter cell', () => {
  assert.equal(rejectedBy(verdict({ targetBilling: BILL_DENIED })), 'actor_not_strictly_inferior')
  assert.equal(
    rejectedBy(verdict({ targetBilling: BILL_AMB_DENIED })),
    'actor_not_strictly_inferior',
  )
})
