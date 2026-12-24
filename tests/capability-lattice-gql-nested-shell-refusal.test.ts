// @kernel
/**
 * P0 kernel-r305-recall-f31f-ac-n-07a3aafb2d1d-p0-92b97e6fbf: recall-f31f77a32d narrowed `servedBesideRefusal` so a
 * GraphQL `data` that is a nested all-`null` shell (`{ orgSettings: { record: null } }`) serves nothing beside its typed
 * refusal. The capability lattice read that narrowing as "not served", the shell failed the root-null `denied` reading,
 * and the typed refusal fell through to a not-denied `neutral`: a peer's nested-refused readback after an owner
 * demotion dropped out of every lattice cell and the demotion confirmed `inferior_actor_revoked_superior_capability`.
 * A 2xx GraphQL typed refusal beside any non-null root now classifies `unstable` (it may be either), so the
 * `revocation_not_target_specific` veto fires again; the root-`null` twin stays `denied`. Facts come from the real
 * `buildEvidenceFactGraph` builder over raw wire text.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import { servedBesideRefusal } from '../src/server/kernel/fact-graph/predicates.ts'
import {
  classifyCapabilityOutcome,
  evaluateSuperiorTargetMutation,
  type SealedCapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'

const ORIGIN = 'https://app.example.test'
const T1 = 'tenant-a'
const GQL_REQ = JSON.stringify({ query: 'query Settings { orgSettings { record { id plan } } }' })
const SERVED = '{"data":{"orgSettings":{"record":{"id":"o1","plan":"gold"}}}}'
const FORBIDDEN_ROOT = { message: 'no', extensions: { code: 'FORBIDDEN' } }
const FORBIDDEN_NESTED = { ...FORBIDDEN_ROOT, path: ['orgSettings', 'record'] }
const ROOT_DENIAL = JSON.stringify({ data: { orgSettings: null }, errors: [FORBIDDEN_ROOT] })
/** The parent resolved, the nested field was refused: a nested all-`null` shell beside a typed refusal. */
const NESTED_SHELL = JSON.stringify({
  data: { orgSettings: { record: null } },
  errors: [FORBIDDEN_NESTED],
})
const TYPENAME_ROOT = JSON.stringify({
  data: { __typename: 'Query', orgSettings: null },
  errors: [FORBIDDEN_ROOT],
})
const NESTED_SHELL_BATCH = JSON.stringify([
  { data: { orgSettings: { record: null } }, errors: [FORBIDDEN_NESTED] },
])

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

/** Owner demotion: TARGET served before, ACTOR demotes TARGET, TARGET denied after; PEER reads `peerAfter` after it. */
function verdict(peerAfter: string | null) {
  seq = 0
  const before = gql(TARGET, SERVED)
  const witness = gql(ACTOR, ROOT_DENIAL)
  const peerBefore = peerAfter === null ? [] : [gql(PEER, SERVED)]
  const mutation = ex(
    ACTOR,
    'PATCH',
    `/api/org/members/${TARGET}`,
    JSON.stringify({ ok: true, member: { id: TARGET } }),
    JSON.stringify({ level: 'x1' }),
  )
  const after = gql(TARGET, ROOT_DENIAL)
  const peer = peerAfter === null ? [] : [gql(PEER, peerAfter)]
  const raws = [before, witness, ...peerBefore, mutation, after, ...peer]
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

test('a GraphQL typed refusal beside a nested null shell classifies unstable; the root-null twin is denied', () => {
  seq = 0
  const facts = buildEvidenceFactGraph({
    exchanges: [
      gql(TARGET, NESTED_SHELL),
      gql(TARGET, ROOT_DENIAL),
      gql(TARGET, SERVED),
      gql(TARGET, TYPENAME_ROOT),
      gql(TARGET, NESTED_SHELL_BATCH),
    ],
  }).exchanges as SealedCapabilityFact[]
  // The f31f reading stays: the nested shell serves no record beside its refusal.
  assert.equal(servedBesideRefusal(facts[0]!), false)
  assert.deepEqual(
    facts.map(f => classifyCapabilityOutcome(f)),
    ['unstable', 'denied', 'success', 'unstable', 'unstable'],
  )
})

test('clean twin: the owner demotion confirms with no peer readback', () => {
  assert.deepEqual(verdict(null), {
    ok: true,
    reasonCode: 'inferior_actor_revoked_superior_capability',
  })
})

test('veto: a peer nested-shell refusal after the mutation is never target-specific', () => {
  assert.equal(verdict(ROOT_DENIAL).ok, false)
  for (const body of [NESTED_SHELL, NESTED_SHELL_BATCH]) {
    const v = verdict(body)
    assert.equal(v.ok, false, `a nested-shell peer refusal must veto: ${body}`)
    assert.equal(v.ok === false && v.rejectedBy, 'revocation_not_target_specific')
  }
})
