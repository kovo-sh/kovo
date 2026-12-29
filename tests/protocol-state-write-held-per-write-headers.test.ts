/**
 * @kernel
 * `recall-db70f30f7b`: a later restore that carries a precondition or an RFC 7240 `return` preference names the
 * same object as the plain one, so it explains why the credited value is gone and the finding stays. The protocol-state
 * judges read selector headers through the one `selectorPlane` of `write-held.ts`. A preference that may leave the write
 * uncommitted, and a header that may select another object, still explain nothing; an idempotency key and a PostgREST
 * preference fail closed with them (an accepted sound limit). Synthetic app only.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  type AuthorityTwinMassAssignInput,
  evaluateAuthorityTwinMassAssign,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { readOnlyPremises } from './helpers/mass-assign-premise.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const PATH = '/api/v1/users/7'
const DROPPED = 'authority_twin_mass_assign_restricted_not_persisted'
type Headers = Readonly<Record<string, string>>
interface Round {
  /** Headers every arm of the round sends. */
  readonly all?: Headers
  /** Headers the two cited writes add (the oracle requires the benign one and the probe to match). */
  readonly writes?: Headers
  /** Headers the restore adds or replaces (`null`: its header plane was not recorded). */
  readonly restore: Headers | null
  readonly restoreAnswer?: Headers
}

/** The restricted write reads back once, the writer restores the old value, then a later read shows the old value. */
function judge({ all = {}, writes = {}, restore, restoreAnswer = {} }: Round): string | null {
  const arm = (seq: number, method: string, body: unknown, over: Headers | null = {}) => ({
    exchangeId: `x${seq}`,
    seq,
    origin: 'https://app-a.example.test',
    method,
    pathAndQuery: PATH,
    status: 200,
    requestHeaders: over && { cookie: 'sid=mallory', ...all, ...over },
    responseHeaders: { 'content-type': 'application/json', ...(seq === 6 ? restoreAnswer : {}) },
    responseBody: JSON.stringify(method === 'GET' ? body : { ok: true }),
    ...(method === 'GET' ? {} : { requestBody: JSON.stringify(body) }),
    startedAtMs: seq * 10,
    endedAtMs: seq * 10 + 5,
    principalId: 'mallory',
    credentialFingerprint: 'fp-mallory',
    armIdentity: PRE_W1_ARM_IDENTITY,
  })
  const read = (seq: number, role: string, theme = 'dark') =>
    arm(seq, 'GET', { id: 7, theme, role })
  const cited = [
    read(1, 'user', 'light'),
    arm(2, 'PATCH', { theme: 'dark' }, writes),
    read(3, 'user'),
    arm(4, 'PATCH', { role: 'auditor' }, writes),
    read(5, 'auditor'),
  ] as const
  const input = {
    vulnClass: 'mass_assignment',
    restrictedWritePath: ['role'],
    restrictedReadPath: ['role'],
    attackerValue: 'auditor',
    benignFieldPath: ['theme'],
    benignValue: 'dark',
    benignReadPath: ['theme'],
    beforeReadback: cited[0],
    benignControlWrite: cited[1],
    cleanTwinReadback: cited[2],
    probeWrite: cited[3],
    afterReadback: cited[4],
    transcript: [...cited, arm(6, 'PATCH', { role: 'user' }, restore), read(7, 'user')],
    writerAuthority: {
      hostVerified: hostVerifiedPremiseForTest(),
      principalId: 'mallory',
      privilege: 'low_priv',
      tenant: null,
    },
    restrictedFieldPremise: readOnlyPremises('PATCH', PATH, ['role'])[0]!,
  } as unknown as AuthorityTwinMassAssignInput
  const v = evaluateAuthorityTwinMassAssign(input)
  return v.confirmed ? 'confirmed' : v.rejectedBy
}

const PER_WRITE: readonly Headers[] = [
  { 'If-Match': '"v2"' },
  { Prefer: 'return=representation' },
  { 'If-Match': '"v2"', Prefer: 'return=minimal' },
]
/** Headers whose meaning no RFC 9110 / 7240 rule fixes. */
const UNREAD: readonly Headers[] = [
  { 'Idempotency-Key': 'restore-1' },
  { prefer: 'resolution=merge-duplicates' },
  { Prefer: 'return=minimal, count=exact' },
]

test('sound limit: a restore under an idempotency key or a PostgREST preference explains nothing', () => {
  for (const restore of UNREAD) assert.equal(judge({ restore }), DROPPED, JSON.stringify(restore))
})

test('TP: a restore under per-write headers explains the change as the plain one does', () => {
  assert.equal(judge({ restore: {} }), 'confirmed')
  for (const restore of PER_WRITE)
    assert.equal(judge({ restore }), 'confirmed', JSON.stringify(restore))
})
test('TP: so does one beside an equal selector header, whatever per-write headers the cited writes sent', () => {
  const all = { 'X-Env': 'prod' }
  for (const restore of PER_WRITE)
    assert.equal(
      judge({ all, writes: { 'If-Match': '"v1"' }, restore }),
      'confirmed',
      JSON.stringify(restore),
    )
})
test('FP: a restore whose preference may leave it uncommitted explains nothing', () => {
  for (const Prefer of [
    'tx=rollback',
    'respond-async',
    'resolution=ignore-duplicates',
    'return=minimal; dry-run',
    'return=representation, tx=rollback',
    'x-unknown',
  ]) {
    assert.equal(judge({ restore: { Prefer } }), DROPPED, Prefer)
    assert.equal(judge({ writes: { Prefer }, restore: { Prefer } }), DROPPED, `both: ${Prefer}`)
  }
  const restoreAnswer = { 'Preference-Applied': 'tx=rollback' }
  assert.equal(judge({ restore: { Prefer: 'return=minimal' }, restoreAnswer }), DROPPED)
  const twice = { Prefer: 'return=minimal', prefer: 'tx=rollback' }
  assert.equal(judge({ restore: twice }), DROPPED)
})
test('FP: a restore under another selector header explains nothing, per-write headers or not', () => {
  for (const [name, own, other] of [
    ['X-Env', 'prod', 'staging'],
    ['X-Workspace', 'a', 'b'],
  ] as const)
    for (const perWrite of [{}, ...PER_WRITE, ...UNREAD]) {
      const label = `${name} ${JSON.stringify(perWrite)}`
      const restore = { ...perWrite, [name]: other }
      assert.equal(judge({ all: { [name]: own }, restore }), DROPPED, label)
      assert.equal(judge({ restore }), DROPPED, `one-sided ${label}`)
    }
})
test('FP: a restore whose header plane was not recorded explains nothing', () => {
  assert.equal(judge({ restore: null }), DROPPED)
})
