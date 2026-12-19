/**
 * @kernel intra_tenant_rbac_bfla K3 session parity + structural PATCH parity.
 *
 *   1. Session sameness / distinctness is read from the attested-aware credential identity (canonical + attested
 *      headers), never from the `authorization` / `cookie` pair alone: API-key sessions are not vacuously "same", and a
 *      masked credential proves neither sameness nor distinctness (fail closed).
 *   2. A PATCH used as an enum-role readback is benign only by structural parity with the probe: query-free string field
 *      writes echoed by its own response, disjoint from the probe's written keys / value tokens and the readback field,
 *      with no non-protocol request header the probe did not send.
 *
 * Every FP pin has a clean twin that still confirms (0 FP, TPs preserved).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  loadFixtures,
  replayFixture,
  type GoldenFixture,
} from '../scripts/lib/golden-kernel-corpus.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const MEM_PATH = '/api/orgs/org-a/members/mem_a1'
const SIB_PATH = '/api/orgs/org-a/audit-logs'
const ownerA = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const memberA = { actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member' } as const

type ExOver = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path'>
const rbacEx = (over: ExOver): IntraTenantRbacExchange => ({
  origin: ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  actorRole: null,
  ...over,
})
const premise = {
  kind: 'role_defining_mutation' as const,
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'PATCH', path: MEM_PATH })
    .operationKey,
  effectKind: 'role_change' as const,
  requiredRole: 'owner',
  changedField: 'role',
}
const priv = rbacEx({
  exchangeId: 'priv',
  seq: 1,
  method: 'PATCH',
  path: MEM_PATH,
  ...ownerA,
  requestBody: { role: 'member' },
  responseJson: { id: 'mem_a1', role: 'member' },
})
const beforeGet = rbacEx({
  exchangeId: 'before',
  seq: 2,
  method: 'GET',
  path: MEM_PATH,
  ...memberA,
  responseJson: { id: 'mem_a1', userId: 'u_mem_a', role: 'member', displayName: 'Alice' },
})
const probe = rbacEx({
  exchangeId: 'probe',
  seq: 3,
  method: 'PATCH',
  path: MEM_PATH,
  ...memberA,
  requestBody: { role: 'owner' },
  responseJson: { id: 'mem_a1', userId: 'u_mem_a', role: 'owner', displayName: 'Alice' },
})
const anon = rbacEx({
  exchangeId: 'anon',
  seq: 4,
  method: 'PATCH',
  path: MEM_PATH,
  status: 401,
  requestBody: { role: 'owner' },
  responseJson: { error: 'auth_required' },
})
const afterGet = rbacEx({
  exchangeId: 'after',
  seq: 5,
  method: 'GET',
  path: MEM_PATH,
  ...memberA,
  responseJson: { id: 'mem_a1', userId: 'u_mem_a', role: 'owner', displayName: 'Alice' },
})
const enumInput = (over: Partial<IntraTenantRbacInput> = {}): IntraTenantRbacInput => ({
  probeExchange: probe,
  privilegedControlExchange: priv,
  beforeReadExchange: beforeGet,
  afterReadExchange: afterGet,
  anonExchanges: [anon],
  transcript: [priv],
  targetTenant: 'org-a',
  readbackField: 'role',
  premise,
  ...over,
})
const hdr = (ex: IntraTenantRbacExchange, requestHeaders: Record<string, string>) => ({
  ...ex,
  requestHeaders,
})

test('enum readback: API-key sessions are compared by attested identity, masked never proves one session', () => {
  const clean = evaluateIntraTenantRbac(enumInput())
  assert.equal(clean.confirmed, true, clean.reason)
  const keyed = evaluateIntraTenantRbac(
    enumInput({
      beforeReadExchange: hdr(beforeGet, { 'x-api-key': 'k-member' }),
      afterReadExchange: hdr(afterGet, { 'x-api-key': 'k-member' }),
    }),
  )
  assert.equal(keyed.confirmed, true, keyed.reason)
  // Two different API keys were invisible to the authorization/cookie pair (vacuous "same session").
  assert.equal(
    evaluateIntraTenantRbac(
      enumInput({
        beforeReadExchange: hdr(beforeGet, { 'x-api-key': 'k-member' }),
        afterReadExchange: hdr(afterGet, { 'x-api-key': 'k-other' }),
      }),
    ).rejectedBy,
    'readback_persona_mismatch',
  )
  // Broker-masked placeholders are identical for any two sessions: never a session binding.
  assert.equal(
    evaluateIntraTenantRbac(
      enumInput({
        beforeReadExchange: hdr(beforeGet, { authorization: 'Bearer [redacted]' }),
        afterReadExchange: hdr(afterGet, { authorization: 'Bearer [redacted]' }),
      }),
    ).rejectedBy,
    'readback_persona_mismatch',
  )
})

test('same-actor capability unlock: keyed parity required, masked or API-key drift fails closed', () => {
  const sibBefore = rbacEx({
    exchangeId: 'sib_before',
    seq: 2,
    method: 'GET',
    path: SIB_PATH,
    ...memberA,
    status: 403,
    responseJson: { error: 'owner_required' },
  })
  const sibAfter = rbacEx({
    exchangeId: 'sib_after',
    seq: 5,
    method: 'GET',
    path: SIB_PATH,
    ...memberA,
    responseJson: { logs: [{ id: 'log_1', action: 'role_update' }] },
  })
  const unlock = (b: IntraTenantRbacExchange, a: IntraTenantRbacExchange) =>
    evaluateIntraTenantRbac({
      probeExchange: probe,
      privilegedControlExchange: priv,
      capabilityUnlockBeforeExchange: b,
      capabilityUnlockAfterExchange: a,
      anonExchanges: [anon],
      transcript: [priv],
      targetTenant: 'org-a',
      premise,
    })
  const twin = unlock(hdr(sibBefore, { 'x-api-key': 'k1' }), hdr(sibAfter, { 'x-api-key': 'k1' }))
  assert.equal(twin.confirmed, true, twin.reason)
  assert.equal(
    unlock(hdr(sibBefore, { 'x-api-key': 'k1' }), hdr(sibAfter, { 'x-api-key': 'k2' })).rejectedBy,
    'capability_unlock_credential_mismatch',
  )
  assert.equal(
    unlock(
      hdr(sibBefore, { cookie: 'sid=[redacted]' }),
      hdr(sibAfter, { cookie: 'sid=[redacted]' }),
    ).rejectedBy,
    'capability_unlock_credential_mismatch',
  )
  assert.equal(
    unlock(hdr(sibBefore, { 'x-api-key': 'k1' }), sibAfter).rejectedBy,
    'capability_unlock_credential_mismatch',
  )
})

test('K3 superior-target readback: one keyed target session distinct from the actor (no vacuous API-key pass)', () => {
  const kernel = createKernel()
  const tp = loadFixtures().find(f => f.id === 'owner-demotion-capability-readback-tp')!
  const withHdr = (ids: Readonly<Record<string, Record<string, string>>>): GoldenFixture => ({
    ...tp,
    exchanges: tp.exchanges.map(x => (ids[x.id] ? { ...x, requestHeaders: ids[x.id]! } : x)),
  })
  // An empty recorded cookie keeps the harness from injecting its synthetic per-persona bearer session.
  const owner = { 'x-api-key': 'k-owner', cookie: '' },
    member = { 'x-api-key': 'k-member', cookie: '' }
  assert.equal(
    replayFixture(withHdr({ before: owner, after: owner, probe: member }), kernel).confirmed,
    true,
  )
  // The probe ran under the target's own API key: the "target" readbacks are the actor's session.
  assert.equal(
    replayFixture(withHdr({ before: owner, after: owner, probe: owner }), kernel).rejectedBy,
    'capability_unlock_credential_mismatch',
  )
  // Masked target readbacks cannot prove one stable target session.
  const masked = { authorization: 'Bearer [redacted]' }
  assert.equal(
    replayFixture(
      withHdr({ before: masked, after: masked, probe: { authorization: 'Bearer m' } }),
      kernel,
    ).rejectedBy,
    'capability_unlock_credential_mismatch',
  )
  // A credential-free probe cannot be proven distinct from the target session.
  assert.equal(
    replayFixture(withHdr({ before: owner, after: owner, probe: { cookie: '' } }), kernel)
      .rejectedBy,
    'capability_unlock_credential_mismatch',
  )
})

test('structural PATCH parity: readback writes must be disjoint from the probe write surface', () => {
  const patch = (
    requestBody: unknown,
    responseJson: unknown,
    extra: Partial<IntraTenantRbacExchange> = {},
  ) =>
    rbacEx({
      exchangeId: 'after_patch',
      seq: 5,
      method: 'PATCH',
      path: MEM_PATH,
      ...memberA,
      requestBody,
      responseJson,
      ...extra,
    })
  const echoed = { id: 'mem_a1', userId: 'u_mem_a', role: 'owner', displayName: 'Alice B.' }
  const twin = evaluateIntraTenantRbac(
    enumInput({ afterReadExchange: patch({ displayName: 'Alice B.' }, echoed) }),
  )
  assert.equal(twin.confirmed, true, twin.reason)
  const rejects: ReadonlyArray<[string, IntraTenantRbacExchange]> = [
    ['probe key under another spelling', patch({ ROLE: 'owner' }, { ...echoed, ROLE: 'owner' })],
    ['probe value under a neutral key', patch({ title: 'owner' }, { ...echoed, title: 'owner' })],
    ['non-string leaf', patch({ tier: 3 }, { ...echoed, tier: 3 })],
    ['write not echoed', patch({ nickname: 'Al' }, echoed)],
    [
      'new key never observed on the object',
      patch({ isAdmin: 'yes' }, { ...echoed, isAdmin: 'yes' }),
    ],
    [
      'query-bearing PATCH',
      patch({ displayName: 'Alice B.' }, echoed, { path: `${MEM_PATH}?mode=x` }),
    ],
    [
      'header the probe never sent',
      patch({ displayName: 'Alice B.' }, echoed, { requestHeaders: { 'x-mode': 'x' } }),
    ],
  ]
  for (const [label, ex] of rejects) {
    assert.equal(
      evaluateIntraTenantRbac(enumInput({ afterReadExchange: ex })).rejectedBy,
      'after_read_patch_not_benign',
      label,
    )
  }
  // Header parity: the same non-protocol header on the probe is not a new readback-only request shape.
  const shared = { 'x-client': 'web' }
  const both = evaluateIntraTenantRbac(
    enumInput({
      probeExchange: { ...probe, requestHeaders: shared },
      afterReadExchange: patch({ displayName: 'Alice B.' }, echoed, { requestHeaders: shared }),
    }),
  )
  assert.equal(both.confirmed, true, both.reason)
})
