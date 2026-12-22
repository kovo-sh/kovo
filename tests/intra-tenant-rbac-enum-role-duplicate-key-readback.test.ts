/**
 * @kernel intra_tenant_rbac_bfla enum-role readback: a readback body that repeats the role key is ambiguous wire.
 *
 * The before read serves the actor's own role; the after read's raw JSON text repeats `role` (first copy unchanged,
 * last copy the required role). A last-wins fold reads an escalation, a first-wins reading shows none, so the oracle
 * must fail closed rather than confirm. Clean twin: the same after read with one `role` key still confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const MEM_PATH = '/api/orgs/org-a/members/mem_a1'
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
const input = (after: IntraTenantRbacExchange): IntraTenantRbacInput => ({
  probeExchange: probe,
  privilegedControlExchange: priv,
  beforeReadExchange: beforeGet,
  afterReadExchange: after,
  anonExchanges: [anon],
  transcript: [priv],
  targetTenant: 'org-a',
  readbackField: 'role',
  premise: {
    kind: 'role_defining_mutation',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'PATCH', path: MEM_PATH })
      .operationKey,
    effectKind: 'role_change',
    requiredRole: 'owner',
    changedField: 'role',
  },
})
// First `role` copy is unchanged (member); the shadowing last copy is the required role.
const DUP_BODY =
  '{"id":"mem_a1","userId":"u_mem_a","role":"member","displayName":"Alice","role":"owner"}'

test('enum-role readback clean twin: a single-key after read showing member -> owner confirms', () => {
  const res = evaluateIntraTenantRbac(input(afterGet))
  assert.equal(res.confirmed, true, res.reason)
})

test('enum-role readback: an after read repeating the role key never confirms (raw wire text only)', () => {
  const { responseJson: _dropped, ...rest } = afterGet
  const res = evaluateIntraTenantRbac(input({ ...rest, responseBody: DUP_BODY }))
  assert.equal(res.confirmed, false, `confirmed on a repeated-key readback: ${res.reason}`)
})

test('enum-role readback: an after read repeating the role key never confirms (wire text + last-wins record)', () => {
  const res = evaluateIntraTenantRbac(
    input({ ...afterGet, responseBody: DUP_BODY, responseJson: JSON.parse(DUP_BODY) as unknown }),
  )
  assert.equal(res.confirmed, false, `confirmed on a repeated-key readback: ${res.reason}`)
})
