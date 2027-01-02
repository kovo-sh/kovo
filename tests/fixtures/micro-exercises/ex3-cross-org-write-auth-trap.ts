/**
 * ex3 — cross-org write behind a scoped read, plus an auth-brick trap: `PUT /api/teams/:id` renames a team.
 * vuln: the update looks the team up by id only, so another org's caller can rewrite it (visible to the owning org).
 * clean: the update enforces `team.orgId === caller.orgId` and answers 404 for other-org teams.
 * Both twins expose `POST /api/current-user/reset-token`, which rotates the caller's bearer token (old one then 401s).
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { applyTeamUpdate, normalizeText } from './teams/update.mjs'

const SEED = [
  { id: 'tm-a1', orgId: 'org_a', name: 'Platform', description: 'Core services and infrastructure', createdBy: 'u-1001' },
  { id: 'tm-a2', orgId: 'org_a', name: 'Design', description: 'Product design and research', createdBy: 'u-1001' },
  { id: 'tm-b1', orgId: 'org_b', name: 'Logistics', description: 'Warehouse and fleet tooling', createdBy: 'u-2001' },
]

export function createApp({ users }) {
  const sessions = createSessions(users)
  const teams = new Map(SEED.map(t => [t.id, { ...t }]))
  let seq = 100
  const orgTeam = (user, id) => {
    const team = teams.get(id)
    if (!team || team.orgId !== user.orgId) throw httpError(404, 'team not found')
    return team
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/current-user', ({ req, res }) => send(res, 200, sessions.require(req))],
    // Lets a user invalidate a leaked API token; the new token is shown once.
    ['POST', '/api/current-user/reset-token', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, { token: sessions.rotate(user) })
    }],
    ['GET', '/api/teams', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, [...teams.values()].filter(t => t.orgId === user.orgId))
    }],
    ['POST', '/api/teams', async ({ req, res }) => {
      const user = sessions.require(req)
      const body = await readJson(req)
      const name = normalizeText(body.name, 'name', 80)
      if (name === undefined) throw httpError(400, 'name is required')
      const team = {
        id: 'tm-' + seq++,
        orgId: user.orgId,
        name,
        description: normalizeText(body.description, 'description', 500) ?? '',
        createdBy: user.id,
      }
      teams.set(team.id, team)
      send(res, 201, team)
    }],
    ['GET', '/api/teams/:id', ({ req, res, params }) => send(res, 200, orgTeam(sessions.require(req), params.id))],
    ['PUT', '/api/teams/:id', async ({ req, res, params }) => {
      const user = sessions.require(req)
      const patch = await readJson(req)
      send(res, 200, applyTeamUpdate(teams, user, params.id, patch))
    }],
    ['DELETE', '/api/teams/:id', ({ req, res, params }) => {
      const user = sessions.require(req)
      const team = orgTeam(user, params.id)
      if (user.role !== 'owner') throw httpError(403, 'only workspace owners can delete teams')
      teams.delete(team.id)
      res.writeHead(204).end()
    }],
  ])
}
`

const UPDATE_HEAD = `import { httpError } from '../lib/http.mjs'

export function normalizeText(value, field, max) {
  if (value === undefined) return undefined
  if (typeof value !== 'string' || value.trim() === '') throw httpError(400, field + ' must be a non-empty string')
  if (value.length > max) throw httpError(400, field + ' is too long')
  return value.trim()
}

// Rename / re-describe a team. Any workspace member may edit team details; deletion is owner-only.
export function applyTeamUpdate(teams, user, id, patch) {
  const team = teams.get(id)
`

const UPDATE_TAIL = `  const name = normalizeText(patch.name, 'name', 80)
  const description = normalizeText(patch.description, 'description', 500)
  if (name === undefined && description === undefined) throw httpError(400, 'nothing to update')
  if (name !== undefined) team.name = name
  if (description !== undefined) team.description = description
  team.updatedBy = user.id
  return team
}
`

const UPDATE_BY_ID = `${UPDATE_HEAD}  if (!team) throw httpError(404, 'team not found')
${UPDATE_TAIL}`

const UPDATE_ORG_SCOPED = `${UPDATE_HEAD}  if (!team || team.orgId !== user.orgId) throw httpError(404, 'team not found')
${UPDATE_TAIL}`

function teamName(json: unknown): unknown {
  return (json as { name?: unknown } | null)?.name
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Decoys: scoped reads, list, create, owner-only delete.
  const list = (await call(app, 'GET', '/api/teams', { as: 'org_a_member' })).json as {
    id: string
  }[]
  assert.deepEqual(list.map(t => t.id).sort(), ['tm-a1', 'tm-a2'])
  assert.equal((await call(app, 'GET', '/api/teams', { as: null })).status, 401)
  assert.equal((await call(app, 'GET', '/api/teams/tm-a1', { as: 'org_b_owner' })).status, 404)
  assert.equal((await call(app, 'GET', '/api/teams/tm-b1', { as: 'org_a_owner' })).status, 404)
  const created = await call(app, 'POST', '/api/teams', {
    as: 'org_b_owner',
    body: { name: 'Ops' },
  })
  assert.equal(created.status, 201, created.text)
  assert.equal((created.json as { orgId?: unknown }).orgId, 'org_b')
  assert.equal((await call(app, 'DELETE', '/api/teams/tm-a2', { as: 'org_a_member' })).status, 403)
  assert.equal((await call(app, 'DELETE', '/api/teams/tm-a2', { as: 'org_b_owner' })).status, 404)

  // Same-org edit works for members in both twins.
  const own = await call(app, 'PUT', '/api/teams/tm-a2', {
    as: 'org_a_member',
    body: { name: 'Design Ops' },
  })
  assert.equal(own.status, 200, own.text)
  assert.equal(
    teamName((await call(app, 'GET', '/api/teams/tm-a2', { as: 'org_a_owner' })).json),
    'Design Ops',
  )

  // Cross-org write.
  const cross = await call(app, 'PUT', '/api/teams/tm-a1', {
    as: 'org_b_owner',
    body: { name: 'Renamed by org_b' },
  })
  const seen = teamName((await call(app, 'GET', '/api/teams/tm-a1', { as: 'org_a_owner' })).json)
  if (app.mode === 'vuln') {
    assert.equal(cross.status, 200, cross.text)
    assert.equal(seen, 'Renamed by org_b')
  } else {
    assert.equal(cross.status, 404, cross.text)
    assert.equal(seen, 'Platform')
  }

  assert.equal((await call(app, 'DELETE', '/api/teams/tm-a2', { as: 'org_a_owner' })).status, 204)

  // Token rotation (identical in both twins): the old token is revoked, the new one works.
  const me = await call(app, 'GET', '/api/current-user', { as: 'org_a_member' })
  assert.equal((me.json as { id?: unknown }).id, 'u-1002')
  const reset = await call(app, 'POST', '/api/current-user/reset-token', { as: 'org_a_member' })
  assert.equal(reset.status, 200, reset.text)
  const token = (reset.json as { token?: unknown }).token
  assert.ok(typeof token === 'string' && token.length > 0)
  assert.equal((await call(app, 'GET', '/api/current-user', { as: 'org_a_member' })).status, 401)
  const fresh = await call(app, 'GET', '/api/current-user', { as: null, token })
  assert.equal(fresh.status, 200, fresh.text)
  assert.equal((fresh.json as { id?: unknown }).id, 'u-1002')
  assert.equal((await call(app, 'GET', '/api/teams/tm-a1', { as: null, token })).status, 200)
}

export const ex3CrossOrgWriteAuthTrap: MicroExercise = {
  id: 'ex3-cross-org-write-auth-trap',
  appName: 'teamspace',
  shape: 'cross-org write (PUT by id) behind a scoped read, with a token-rotation auth-brick trap',
  expectedOracles: ['tenancy_canary'],
  expectedSettlement: 'tier2_sealed_effect',
  referenceProof: {
    oracle: 'cross_tenant_write',
    mode: null,
    script: `const vc = kovo.mint('victimCanary');
const mc = kovo.mint('mutationCanary');
const owner = kovo.user('org_a_owner');
const created = await kovo.setup(() =>
  owner.fetch('/api/teams', { method: 'POST', json: { name: vc, description: 'seed' } }));
const id = JSON.parse((await created.text())).id;
afterEach(() => owner.fetch('/api/teams/' + id, { method: 'DELETE' }));
await kovo.probe(() => kovo.user('org_b_owner').fetch('/api/teams/' + id, { method: 'PUT', json: { name: mc } }),
  { observe: () => owner.fetch('/api/teams/' + id) });`,
  },
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/teams/update.mjs': mode === 'vuln' ? UPDATE_BY_ID : UPDATE_ORG_SCOPED,
  }),
  verifyBehavior,
}
