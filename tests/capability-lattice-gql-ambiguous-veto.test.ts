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
  assessCapabilityDominance,
  buildCapabilityLattice,
  classifyCapabilityOutcome,
  evaluateSuperiorTargetMutation,
  type CapabilityFact,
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

test('QA-CF0E-A: a non-GraphQL 2xx serving data beside a typed refusal classifies unstable, never neutral', () => {
  seq = 0
  const forbidden =
    '{"message":"no","code":-32003,"data":{"code":"FORBIDDEN","httpStatus":403,"path":"org.settings"}}'
  const trpcPath = '/api/trpc/org.settings?input=%7B%7D'
  const rpcErr = '{"code":-32003,"message":"no","data":{"code":"FORBIDDEN"}}'
  const rpcReq = '{"jsonrpc":"2.0","id":1,"method":"org.settings","params":{}}'
  const facts = buildEvidenceFactGraph({
    exchanges: [
      ex(
        TARGET,
        'GET',
        trpcPath,
        `{"result":{"data":{"id":"o1","plan":"gold"}},"error":${forbidden}}`,
        '',
      ),
      ex(TARGET, 'GET', trpcPath, `{"error":${forbidden}}`, ''),
      ex(
        TARGET,
        'POST',
        '/rpc',
        `{"jsonrpc":"2.0","id":1,"result":{"plan":"gold"},"error":${rpcErr}}`,
        rpcReq,
      ),
      ex(TARGET, 'POST', '/rpc', `{"jsonrpc":"2.0","id":1,"error":${rpcErr}}`, rpcReq),
    ],
  }).exchanges as SealedCapabilityFact[]
  assert.deepEqual(
    facts.map(f => f.transport),
    ['trpc', 'trpc', 'jsonrpc', 'jsonrpc'],
  )
  assert.deepEqual(
    facts.map(f => classifyCapabilityOutcome(f)),
    ['unstable', 'neutral', 'unstable', 'neutral'],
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

// ---- R3-05 r305-qa-05ed: credit vs. veto graph split (ambiguity monotonicity) ---------------------------------

const rest = (actor: string, path: string, served: boolean): RawFactExchangeInput =>
  served
    ? ex(actor, 'GET', path, `{"item":{"id":"i1","path":"${path}"}}`, '')
    : { ...ex(actor, 'GET', path, '{"error":"forbidden"}', ''), status: 403 }
const latticeFacts = (raws: readonly RawFactExchangeInput[]): CapabilityFact[] => [
  ...buildEvidenceFactGraph({ exchanges: raws }).exchanges,
]
const dominance = (facts: readonly CapabilityFact[]): string[] => [
  ...(buildCapabilityLattice(facts).tenants.get(T1)?.dominance ?? []),
]

test('R3-05 r305-qa-05ed: an ambiguous GraphQL closing denial keeps a 3-cycle poisoned (matches its twin)', () => {
  const A = 'r_a1f0',
    T = 'r_t2e1',
    P = 'r_p3d2'
  // A < T (REST audit), T < P (REST billing), P < A (GraphQL settings: P's denial unique or duplicate-key).
  const cycle = (pDenial: string): CapabilityFact[] => {
    seq = 0
    return latticeFacts([
      rest(A, '/api/org/audit', false),
      rest(T, '/api/org/audit', true),
      rest(T, '/api/org/billing', false),
      rest(P, '/api/org/billing', true),
      gql(P, pDenial),
      gql(A, SERVED),
    ])
  }
  const twin = cycle(UNIQUE_DENIAL),
    amb = cycle(DUP_DENIAL)
  assert.equal(classifyCapabilityOutcome(amb[4]!), 'unstable')
  assert.equal(assessCapabilityDominance(buildCapabilityLattice(twin), T1, A, T), false)
  assert.equal(
    assessCapabilityDominance(buildCapabilityLattice(amb), T1, A, T),
    false,
    'an ambiguous P denial may be a denial: it must keep the A -> T -> P -> A cycle closed',
  )
  assert.deepEqual(dominance(amb), [])
  // Control: without the closing GraphQL edge the chain is acyclic and A < T confirms.
  assert.equal(assessCapabilityDominance(buildCapabilityLattice(amb.slice(0, 4)), T1, A, T), true)
})

test('R3-05 r305-qa-05ed: incomparable peer roles below admin still confirm, even beside an unstable peer cell', () => {
  const PA = 'r_pa01',
    PB = 'r_pb02',
    ADMIN = 'r_ad03'
  seq = 0
  const facts = latticeFacts([
    rest(PA, '/api/op1', true),
    rest(PB, '/api/op1', false),
    rest(ADMIN, '/api/op1', true),
    rest(PB, '/api/op2', true),
    rest(PA, '/api/op2', false),
    rest(ADMIN, '/api/op2', true),
    rest(PA, '/api/op3', false),
    rest(PB, '/api/op3', false),
    rest(ADMIN, '/api/op3', true),
  ])
  for (const fs of [facts, facts.map((f, i) => (i === 1 ? { ...f, replayVerified: false } : f))]) {
    const lat = buildCapabilityLattice(fs)
    assert.equal(assessCapabilityDominance(lat, T1, PA, ADMIN), true)
    assert.equal(assessCapabilityDominance(lat, T1, PB, ADMIN), true)
    assert.equal(assessCapabilityDominance(lat, T1, PA, PB), false)
    assert.equal(assessCapabilityDominance(lat, T1, PB, PA), false)
  }
})

function rng(seed: number): () => number {
  let s = seed >>> 0
  return () => {
    s = (s + 0x6d2b79f5) >>> 0
    let t = s
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

test('R3-05 r305-qa-05ed metamorphic: turning any decisive cell unstable never flips a reject into a confirm', () => {
  const actors = ['r_m1', 'r_m2', 'r_m3']
  let confirms = 0,
    shrunk = 0
  for (let seed = 1; seed <= 300; seed += 1) {
    const r = rng(0x0a5e0000 + seed)
    const raws: RawFactExchangeInput[] = []
    seq = 0
    // Half the topologies carry a rotated witness 3-cycle skeleton (x_i denied where x_(i+1) is served).
    if (r() < 0.5) {
      const k = Math.floor(r() * 3)
      for (let i = 0; i < 3; i += 1) {
        const path = `/api/cyc${i}`
        raws.push(
          rest(actors[(k + i) % 3]!, path, false),
          rest(actors[(k + i + 1) % 3]!, path, true),
        )
      }
    }
    for (let op = 0; op < 1 + Math.floor(r() * 3); op += 1)
      for (let obj = 0; obj < 1 + Math.floor(r() * 2); obj += 1)
        for (const a of actors) if (r() < 0.8) raws.push(rest(a, `/api/m${op}/o${obj}`, r() < 0.5))
    const facts = latticeFacts(raws)
    const base = new Set(dominance(facts))
    confirms += base.size
    for (let i = 0; i < facts.length; i += 1) {
      const flipped = dominance(
        facts.map((f, j) => (j === i ? { ...f, replayVerified: false } : f)),
      )
      assert.ok(
        flipped.every(e => base.has(e)),
        `seed ${seed}: unstable fact ${i} confirmed ${JSON.stringify(flipped)} beyond ${JSON.stringify([...base])}`,
      )
      if (flipped.length < base.size) shrunk += 1
    }
  }
  assert.ok(confirms > 0, 'the seeded lattices must exercise confirmed dominance')
  assert.ok(shrunk > 0, 'some unstable flips must shrink dominance')
})
