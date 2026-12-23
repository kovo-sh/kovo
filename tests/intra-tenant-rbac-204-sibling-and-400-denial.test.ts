/**
 * FIX-C10V16-P0-2A (R3-05) `dynamic_sibling_denial` witness legs:
 *  - a structured member REST `400` is a role-dependent denial only when the outranking owner's identical request
 *    (same operation, target, sealed body, non-credential headers) is served a `2xx` strictly after it with no
 *    possibly-committed mutation between them, and the member's credential is never served that operation;
 *  - `sibling_owner_not_ok` (an unproven owner control such as a bare `204`) is suppliable evidence, never a refutation.
 *  - pmr-354d1d8d987a: the member-credential contradiction veto keeps the any-2xx reading, so a substantive per-item
 *    `207` / `208` on the denied sibling operation still vetoes (pin `r305-pmr-207-sibling-member-veto-354d1d8d987a-fp`).
 * Rejecting FP corpus pins: `tests/parity/corpus/r305-c10v16-p02a-validation-400-not-role-denial-fp.json` and
 * `tests/parity/corpus/r305-c10v16-p02a-review-foreign-minted-400-material-fp.json` (R3-05 review).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { withWireText } from './helpers/wire-text-fixtures.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const OWNER_HDR = { cookie: 'sid=c10v16-owner' }
const MEMBER_HDR = { cookie: 'sid=c10v16-member' }
const W_ENTITY = 'p_ops_17'
const SIB = `/api/project/${W_ENTITY}`
const TARGET = `${SIB}/cache`
const BODY = { name: 'ops' }
/** An opaque structured refusal code the typed fold leaves a plain `refused` 400 (no authz vocabulary). */
const DENIAL_400 = { error: 'E4127' }
type ExIn = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>

const ex = (o: ExIn): IntraTenantRbacExchange =>
  withWireText({
    origin: ORIGIN,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    ...o,
  })
const ownerEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })
const anonEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: null, actorTenant: null, actorRole: null, requestHeaders: {}, ...o })

interface Opts {
  readonly ownerSib?: Partial<IntraTenantRbacExchange>
  readonly memberSib?: Partial<IntraTenantRbacExchange>
  readonly extra?: readonly IntraTenantRbacExchange[]
}
/** Write-ancestor tier: the member is refused `PUT /E` with a `400`, the owner's identical `PUT /E` is served. */
function input(o: Opts = {}): IntraTenantRbacInput {
  const memberSib = ex({
    exchangeId: 'member_sib',
    seq: 10,
    method: 'PUT',
    path: SIB,
    requestBody: BODY,
    status: 400,
    responseJson: DENIAL_400,
    ...o.memberSib,
  })
  const ownerSib = ownerEx({
    exchangeId: 'owner_sib',
    seq: 20,
    method: 'PUT',
    path: SIB,
    requestBody: BODY,
    status: 200,
    responseJson: { id: W_ENTITY, name: 'ops' },
    ...o.ownerSib,
  })
  const memberAlive = ex({
    exchangeId: 'member_alive',
    seq: 30,
    method: 'GET',
    path: '/api/me',
    status: 200,
    responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
  })
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 40,
    method: 'DELETE',
    path: TARGET,
    status: 200,
    responseJson: { deleted: true },
  })
  const before = ownerEx({
    exchangeId: 'before',
    seq: 50,
    method: 'GET',
    path: TARGET,
    status: 200,
    responseJson: { id: 'cache_17', project: W_ENTITY, entries: 3 },
  })
  const anon = anonEx({ exchangeId: 'anon', seq: 60, method: 'DELETE', path: TARGET, status: 401 })
  const probe = ex({
    exchangeId: 'probe',
    seq: 70,
    method: 'DELETE',
    path: TARGET,
    status: 200,
    responseJson: { deleted: true },
  })
  const after = ownerEx({
    exchangeId: 'after',
    seq: 80,
    method: 'GET',
    path: TARGET,
    status: 404,
    responseJson: { error: 'not_found' },
  })
  return {
    probeExchange: probe,
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `${probe.method} ${probe.path}`,
      requiredRole: 'owner',
      scope: 'same_owner_entity',
      ownerSibId: 'owner_sib',
      memberSibId: 'member_sib',
      memberAliveId: 'member_alive',
      sibEffectRank: 1,
      probeEffectRank: 2,
      entityId: W_ENTITY,
      actorSubject: 'u_member3',
      actorCustody: ['member@example.test'],
    },
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [ownerSib, memberSib, memberAlive, ...(o.extra ?? [])],
    targetTenant: 'org-a',
  }
}
const rejects = (i: IntraTenantRbacInput, code: string): void => {
  const v = evaluateIntraTenantRbac(i)
  assert.equal(v.confirmed, false, `expected ${code}, got confirmed`)
  assert.equal(v.rejectedBy, code, v.reason)
}

test('@kernel c10v16-p02a TP: a structured member 400 refused before the owner identical-request 2xx is a role denial', () => {
  const v = evaluateIntraTenantRbac(input())
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
})

test('@kernel c10v16-p02a FP: owner served first (create-then-duplicate 400) never proves a role denial', () => {
  rejects(input({ memberSib: { seq: 25 } }), 'sibling_witness_not_authz_denied')
})

test('@kernel c10v16-p02a FP: validation 400 on both legs or malformed member body stays fail-closed', () => {
  // Owner refused the identical request too: an input-validation 400, never an owner control.
  rejects(input({ ownerSib: { status: 400, responseJson: DENIAL_400 } }), 'sibling_owner_not_ok')
  // Member self-sabotage: a malformed body differs from the owner's served body.
  rejects(
    input({ memberSib: { requestBody: { name: 7, extra: '' } } }),
    'sibling_witness_target_mismatch',
  )
})

test('@kernel c10v16-p02a FP: a mutation or privileged control between the 400 and owner 2xx, or an unstructured 400, rejects', () => {
  const between = ownerEx({
    exchangeId: 'between',
    seq: 15,
    method: 'POST',
    path: `/api/project/${W_ENTITY}/settings`,
    requestBody: { locked: false },
    status: 200,
    responseJson: { locked: false },
  })
  rejects(input({ extra: [between] }), 'sibling_witness_not_authz_denied')
  // The exempt host privileged control still may not sit between the member 400 and the owner's served replay.
  const v = evaluateIntraTenantRbac(input())
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  const privBetween = {
    ...input(),
    privilegedControlExchange: { ...input().privilegedControlExchange!, seq: 15 },
  }
  rejects(privBetween, 'sibling_witness_not_authz_denied')
  rejects(
    input({ memberSib: { responseJson: undefined, responseBody: 'Bad Request' } }),
    'sibling_witness_not_authz_denied',
  )
  rejects(input({ memberSib: { responseJson: [DENIAL_400] } }), 'sibling_witness_not_authz_denied')
})

test('@kernel c10v16-p02a FP: the member credential served the sibling operation anywhere in the run vetoes the 400', () => {
  const served = ex({
    exchangeId: 'member_served',
    seq: 90,
    method: 'PUT',
    path: SIB,
    requestBody: BODY,
    status: 204,
  })
  rejects(input({ extra: [served] }), 'sibling_witness_not_authz_denied')
})

test('c10v16-p02a: sibling_owner_not_ok is suppliable owner-control evidence, never a target refutation', () => {
  assert.equal(classifyKernelRejectCode('sibling_owner_not_ok'), 'flash_suppliable')
  assert.equal(isKernelRefutation('sibling_owner_not_ok'), false)
})

/** R3-05 review: the shared request carries material minted to the owner that the member never observed. */
const foreignMaterial = (
  body: unknown,
  hdr: Readonly<Record<string, string>>,
  ownerCookie = OWNER_HDR.cookie,
) =>
  input({
    memberSib: { requestBody: body, requestHeaders: { ...MEMBER_HDR, ...hdr } },
    ownerSib: { requestBody: body, requestHeaders: { cookie: ownerCookie, ...hdr } },
    extra: [
      ownerEx({
        exchangeId: 'owner_minted',
        seq: 2,
        method: 'GET',
        path: '/api/folders',
        status: 200,
        responseJson: { items: [{ id: 'f_priv9k2' }], token: 'tok8f3a9c1d2e' },
      }),
    ],
  })

test('@kernel c10v16-p02a review FP: owner-only object reference or owner-session token in the shared request vetoes the 400', () => {
  const code = 'sibling_witness_not_authz_denied'
  rejects(foreignMaterial({ ...BODY, folderId: 'f_priv9k2' }, {}), code)
  rejects(foreignMaterial(BODY, { 'x-csrf-token': 'tok8f3a9c1d2e' }), code)
  rejects(foreignMaterial({ ...BODY, token: 'tok8f3a9c1d2e' }, {}), code)
  // Double-submit: the shared anti-forgery value is the owner's own cookie value.
  rejects(
    foreignMaterial(BODY, { 'x-xsrf-token': 'dbl7c2e9' }, `${OWNER_HDR.cookie}; xsrf=dbl7c2e9`),
    code,
  )
})

test('@kernel c10v16-p02a review TP: a reference the member observed in an earlier ok read still pairs the 400', () => {
  const i = foreignMaterial({ ...BODY, folderId: 'f_priv9k2' }, {})
  const seen = ex({
    exchangeId: 'member_folders',
    seq: 3,
    method: 'GET',
    path: '/api/folders',
    status: 200,
    responseJson: { items: [{ id: 'f_priv9k2' }] },
  })
  const v = evaluateIntraTenantRbac({ ...i, transcript: [...(i.transcript ?? []), seen] })
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
})

test('@kernel pmr-354d1d8d987a FP: a member-credential substantive 207/208 on the sibling operation vetoes a typed 403 denial', () => {
  // The typed-403 leg has no paired-400 any-2xx backstop: `hasContradictingMemberSuccess` is the only veto, so it must
  // keep the any-2xx reading (a per-item 207 / 208 that served substantive data contradicts the denial).
  const denied403 = { memberSib: { status: 403, responseJson: { error: 'forbidden' } } }
  const v = evaluateIntraTenantRbac(input(denied403))
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  for (const status of [200, 207, 208]) {
    const served = ex({
      exchangeId: `member_served_${status}`,
      seq: 90,
      method: 'PUT',
      path: SIB,
      requestBody: BODY,
      status,
      responseJson: { id: W_ENTITY, name: 'ops' },
    })
    rejects(input({ ...denied403, extra: [served] }), 'sibling_witness_not_authz_denied')
  }
})
