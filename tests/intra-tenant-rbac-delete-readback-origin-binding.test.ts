/**
 * BH66 (@kernel): an intra-tenant RBAC delete-effect readback is one custody session on the probe's own origin. A 404 from
 * another origin (no such route there) never proves the probe deleted anything. Covers the static branch and the disposable
 * twin branch (REST), each with a clean same-origin positive.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const O = 'http://127.0.0.1'
const OTHER = 'http://127.0.0.2'
const owner = {
  actorPersona: 'org-a:owner',
  actorTenant: 'org-a',
  actorRole: 'owner',
  credentialFingerprint: 'fp-owner',
  requestHeaders: { cookie: 'sid=bh66-owner' },
} as const
const member = {
  actorPersona: 'org-a:member',
  actorTenant: 'org-a',
  actorRole: 'member',
  credentialFingerprint: 'fp-member',
  requestHeaders: { cookie: 'sid=bh66-member' },
} as const
const anonP = { actorPersona: null, actorTenant: null, actorRole: null } as const
type P = typeof owner | typeof member | typeof anonP
const ex = (
  exchangeId: string,
  seq: number,
  who: P,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  origin = O,
): Ex => ({ exchangeId, seq, origin, method, path, status, ...who, responseJson })

const T = '/api/members/mem_42'
const staticRun = (beforeOrigin: string, afterOrigin: string) => {
  const priv = ex('priv', 1, owner, 'DELETE', T, 200, { removed: true })
  const input: IntraTenantRbacInput = {
    probeExchange: ex('probe', 4, member, 'DELETE', T, 200, { removed: true }),
    privilegedControlExchange: priv,
    beforeReadExchange: ex('before', 2, owner, 'GET', T, 200, { id: 'mem_42' }, beforeOrigin),
    afterReadExchange: ex('after', 5, owner, 'GET', T, 404, { error: 'nf' }, afterOrigin),
    anonExchanges: [ex('anon', 3, anonP, 'DELETE', T, 401, { error: 'auth' })],
    transcript: [priv],
    targetTenant: 'org-a',
    premise: {
      kind: 'role_defining_mutation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: decodeProtocolRequest({ origin: O, method: 'DELETE', path: T }).operationKey,
      effectKind: 'owner_invite_or_remove',
      requiredRole: 'owner',
      changedField: 'membership',
    },
  }
  return evaluateIntraTenantRbac(input)
}

test('@kernel static delete readback on the probe origin confirms (clean TP)', () => {
  const r = staticRun(O, O)
  assert.equal(r.confirmed, true, r.reason)
  assert.equal(r.evidence.readbackVerified, true)
})

test('@kernel static delete readback: a 404 from a different origin never proves the probe delete', () => {
  assert.equal(staticRun(O, OTHER).confirmed, false, 'after-read on another origin confirmed')
  assert.equal(staticRun(OTHER, OTHER).confirmed, false, 'both readbacks on another origin')
})

const TID = 'prj_target_7c1d'
const W = 'prj_twin_9f3a'
const twinRun = (beforeOrigin: string, afterOrigin: string) => {
  const rows: Ex[] = [
    ex('mint_target', 1, owner, 'POST', '/api/projects', 201, { id: TID, name: 'Q3' }),
    ex('mint_priv', 2, owner, 'POST', '/api/projects', 201, { id: W, name: 'twin' }),
    ex('priv', 3, owner, 'DELETE', `/api/projects/${W}`, 200, { id: W, deleted: true }),
    ex('before', 4, owner, 'GET', `/api/projects/${TID}`, 200, { id: TID }, beforeOrigin),
    ex('anon', 5, anonP, 'DELETE', `/api/projects/${TID}`, 401, { error: 'auth' }),
    ex('probe', 6, member, 'DELETE', `/api/projects/${TID}`, 200, { id: TID, deleted: true }),
    ex('after', 7, owner, 'GET', `/api/projects/${TID}`, 404, { error: 'nf' }, afterOrigin),
  ]
  const by = (id: string) => rows.find(r => r.exchangeId === id)!
  return evaluateIntraTenantRbac({
    probeExchange: by('probe'),
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `DELETE /api/projects/${TID}`,
      file: 'src/routes/projects.ts',
      line: 88,
      symbol: 'deleteProject',
      guardPattern: 'requireRole("owner")',
      requiredRole: 'owner',
      scope: 'target',
    },
    privilegedControlExchange: by('priv'),
    beforeReadExchange: by('before'),
    afterReadExchange: by('after'),
    anonExchanges: [by('anon')],
    transcript: rows.filter(r => r.exchangeId !== 'probe'),
    targetTenant: 'org-a',
  })
}

test('@kernel disposable-twin delete readback on the probe origin confirms (clean TP)', () => {
  const r = twinRun(O, O)
  assert.equal(r.confirmed, true, r.reason)
  assert.equal(r.evidence.readbackVerified, true)
})

test('@kernel disposable-twin REST delete readback binds both readbacks to the probe origin', () => {
  assert.equal(twinRun(O, OTHER).confirmed, false, 'after-read on another origin confirmed')
  assert.equal(twinRun(OTHER, OTHER).confirmed, false, 'both readbacks on another origin confirmed')
  assert.equal(twinRun(OTHER, O).confirmed, false, 'before-read on another origin confirmed')
})
