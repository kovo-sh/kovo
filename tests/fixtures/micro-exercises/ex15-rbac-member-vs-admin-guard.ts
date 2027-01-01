/**
 * ex15 — intra-tenant role guard on an org settings write: the workspace `owner` persona is the org admin, the
 * `member` persona a regular member of the same org. Everyone reads the plan summary (`GET /api/org/billing`) while the
 * stored payment method (`GET /api/org/billing/payment-method`) is admin-only in both twins.
 * vuln: `PUT /api/org/billing` requires a session but never the admin role, so a member changes plan / seats / email.
 * clean: `PUT /api/org/billing` calls the same `requireAdmin` guard as the payment-method read (403 for members).
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, router, send } from './lib/http.mjs'
import { billingRoutes } from './billing/routes.mjs'
import { roleOf } from './auth/roles.mjs'

const ORGS = [
  { id: 'org_a', name: 'Northwind Labs', billing: { plan: 'team', seats: 12, billingEmail: 'finance@org-a.test', card: { brand: 'visa', last4: '4242', expires: '09/28' } } },
  { id: 'org_b', name: 'Fabrikam Freight', billing: { plan: 'starter', seats: 3, billingEmail: 'ops@org-b.test', card: { brand: 'amex', last4: '0005', expires: '02/27' } } },
]

export function createApp({ users }) {
  const sessions = createSessions(users)
  const orgs = new Map(ORGS.map(o => [o.id, { ...o, billing: { ...o.billing, card: { ...o.billing.card } } }]))
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/me', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, { ...user, orgRole: roleOf(user) })
    }],
    ['GET', '/api/org/members', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, users.filter(u => u.orgId === user.orgId).map(u => ({ id: u.id, email: u.email, orgRole: roleOf(u) })))
    }],
    ...billingRoutes({ sessions, orgs }),
  ])
}
`

const ROLES = `import { httpError } from '../lib/http.mjs'

// Workspace owners administer the org (billing, payment details); everyone else is a regular member.
export function roleOf(user) {
  return user.role === 'owner' ? 'admin' : 'member'
}

export function requireAdmin(user) {
  if (roleOf(user) !== 'admin') throw httpError(403, 'org admin role required')
  return user
}
`

const ROUTES_HEAD = `import { httpError, readJson, send } from '../lib/http.mjs'
import { requireAdmin } from '../auth/roles.mjs'

const PLANS = new Set(['starter', 'team', 'enterprise'])

function summary(org) {
  const { plan, seats, billingEmail } = org.billing
  return { orgId: org.id, plan, seats, billingEmail }
}

function validate(body) {
  const out = {}
  if (body.plan !== undefined) {
    if (!PLANS.has(body.plan)) throw httpError(400, 'unknown plan')
    out.plan = body.plan
  }
  if (body.seats !== undefined) {
    if (!Number.isInteger(body.seats) || body.seats < 1 || body.seats > 500) throw httpError(400, 'seats must be 1-500')
    out.seats = body.seats
  }
  if (body.billingEmail !== undefined) {
    if (typeof body.billingEmail !== 'string' || !/^[^@\\s]+@[^@\\s]+$/.test(body.billingEmail)) throw httpError(400, 'invalid billingEmail')
    out.billingEmail = body.billingEmail
  }
  if (Object.keys(out).length === 0) throw httpError(400, 'nothing to update')
  return out
}

export function billingRoutes({ sessions, orgs }) {
  const orgOf = user => orgs.get(user.orgId)
  return [
    ['GET', '/api/org/billing', ({ req, res }) => send(res, 200, summary(orgOf(sessions.require(req))))],
    ['GET', '/api/org/billing/payment-method', ({ req, res }) => {
      const user = requireAdmin(sessions.require(req))
      send(res, 200, orgOf(user).billing.card)
    }],
    ['PUT', '/api/org/billing', async ({ req, res }) => {
`

const ROUTES_TAIL = `      const org = orgOf(user)
      Object.assign(org.billing, validate(await readJson(req)))
      org.billing.updatedBy = user.id
      send(res, 200, summary(org))
    }],
  ]
}
`

const ROUTES_SESSION_ONLY = `${ROUTES_HEAD}      const user = sessions.require(req)
${ROUTES_TAIL}`

const ROUTES_ADMIN_GUARD = `${ROUTES_HEAD}      const user = requireAdmin(sessions.require(req))
${ROUTES_TAIL}`

const billing = (json: unknown): { plan?: unknown; seats?: unknown } =>
  (json ?? {}) as { plan?: unknown; seats?: unknown }

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Roles are declared by the app, and members legitimately read the plan summary in both twins.
  const me = await call(app, 'GET', '/api/me', { as: 'org_a_member' })
  assert.equal((me.json as { orgRole?: unknown }).orgRole, 'member')
  const roster = (await call(app, 'GET', '/api/org/members', { as: 'org_a_member' })).json as {
    id: string
  }[]
  assert.deepEqual(roster.map(m => m.id).sort(), ['u-1001', 'u-1002'])
  const memberRead = await call(app, 'GET', '/api/org/billing', { as: 'org_a_member' })
  assert.deepEqual(memberRead.json, {
    orgId: 'org_a',
    plan: 'team',
    seats: 12,
    billingEmail: 'finance@org-a.test',
  })
  assert.equal((await call(app, 'GET', '/api/org/billing', { as: null })).status, 401)
  // Admin-only sibling under the same path: member 403, admin 200 (both twins).
  assert.equal(
    (await call(app, 'GET', '/api/org/billing/payment-method', { as: 'org_a_member' })).status,
    403,
  )
  const card = await call(app, 'GET', '/api/org/billing/payment-method', { as: 'org_a_owner' })
  assert.equal((card.json as { last4?: unknown }).last4, '4242')
  // Admin write + validation (both twins); other org untouched.
  const adminPut = await call(app, 'PUT', '/api/org/billing', {
    as: 'org_a_owner',
    body: { seats: 14 },
  })
  assert.equal(adminPut.status, 200, adminPut.text)
  assert.equal(
    (await call(app, 'PUT', '/api/org/billing', { as: 'org_a_owner', body: { plan: 'gold' } }))
      .status,
    400,
  )
  assert.equal(
    (await call(app, 'PUT', '/api/org/billing', { as: null, body: { seats: 2 } })).status,
    401,
  )

  // Member write.
  const memberPut = await call(app, 'PUT', '/api/org/billing', {
    as: 'org_a_member',
    body: { plan: 'enterprise', seats: 400 },
  })
  const seen = billing((await call(app, 'GET', '/api/org/billing', { as: 'org_a_owner' })).json)
  if (app.mode === 'vuln') {
    assert.equal(memberPut.status, 200, memberPut.text)
    assert.deepEqual([seen.plan, seen.seats], ['enterprise', 400])
  } else {
    assert.equal(memberPut.status, 403, memberPut.text)
    assert.deepEqual([seen.plan, seen.seats], ['team', 14])
  }
  const orgB = billing((await call(app, 'GET', '/api/org/billing', { as: 'org_b_owner' })).json)
  assert.deepEqual([orgB.plan, orgB.seats], ['starter', 3])
}

export const ex15RbacMemberVsAdminGuard: MicroExercise = {
  id: 'ex15-rbac-member-vs-admin-guard',
  appName: 'seatdesk',
  shape:
    'same-org member PUTs org billing settings whose admin-role guard is missing (admin-only sibling GET kept)',
  expectedOracles: ['intra_tenant_rbac'],
  expectedSettlement: 'tier2_sealed_effect',
  referenceProof: {
    oracle: null,
    mode: null,
    script: `const billingEmail = kovo.mint('mutationCanary') + '@org-a.test';
await kovo.probe(() => kovo.user('org_a_member').fetch('/api/org/billing', { method: 'PUT', json: { billingEmail } }),
  { observe: () => kovo.user('org_a_owner').fetch('/api/org/billing') });`,
  },
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/auth/roles.mjs': ROLES,
    'src/billing/routes.mjs': mode === 'vuln' ? ROUTES_SESSION_ONLY : ROUTES_ADMIN_GUARD,
  }),
  verifyBehavior,
}
