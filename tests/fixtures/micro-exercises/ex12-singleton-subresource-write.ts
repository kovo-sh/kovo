/**
 * ex12 — singleton sub-resource write: every org project has exactly one outgoing webhook configured through
 * `PATCH /api/projects/:projectId/webhook`; the project itself and the webhook read are org-scoped in both twins.
 * vuln: the webhook update resolves `:projectId` by id only (auth is required, but the org owning the project is never
 * compared), so another org's caller can repoint the delivery URL.
 * clean: the update enforces `project.orgId === user.orgId` and answers 404 for other-org projects.
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, router, send, readJson } from './lib/http.mjs'
import { publicWebhook, updateWebhook } from './projects/webhook.mjs'

const SEED = [
  { id: 'pr-a1', orgId: 'org_a', name: 'Storefront', webhook: { url: 'https://hooks.org-a.test/storefront', events: ['order.created'], active: true, secret: 'whsec_a1_4f9c' } },
  { id: 'pr-a2', orgId: 'org_a', name: 'Warehouse sync', webhook: { url: 'https://hooks.org-a.test/stock', events: ['stock.low'], active: false, secret: 'whsec_a2_77d1' } },
  { id: 'pr-b1', orgId: 'org_b', name: 'Fleet tracker', webhook: { url: 'https://hooks.org-b.test/fleet', events: ['trip.closed'], active: true, secret: 'whsec_b1_0c2e' } },
]

export function createApp({ users }) {
  const sessions = createSessions(users)
  const projects = new Map(SEED.map(p => [p.id, { ...p, webhook: { ...p.webhook } }]))
  const orgProject = (user, id) => {
    const project = projects.get(id)
    if (!project || project.orgId !== user.orgId) throw httpError(404, 'project not found')
    return project
  }
  const summary = p => ({ id: p.id, orgId: p.orgId, name: p.name })
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/me', ({ req, res }) => send(res, 200, sessions.require(req))],
    ['GET', '/api/projects', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, [...projects.values()].filter(p => p.orgId === user.orgId).map(summary))
    }],
    ['GET', '/api/projects/:projectId', ({ req, res, params }) => {
      send(res, 200, summary(orgProject(sessions.require(req), params.projectId)))
    }],
    ['GET', '/api/projects/:projectId/webhook', ({ req, res, params }) => {
      send(res, 200, publicWebhook(orgProject(sessions.require(req), params.projectId)))
    }],
    ['PATCH', '/api/projects/:projectId/webhook', async ({ req, res, params }) => {
      const user = sessions.require(req)
      const patch = await readJson(req)
      send(res, 200, updateWebhook(projects, user, params.projectId, patch))
    }],
    ['DELETE', '/api/projects/:projectId', ({ req, res, params }) => {
      const user = sessions.require(req)
      const project = orgProject(user, params.projectId)
      if (user.role !== 'owner') throw httpError(403, 'only workspace owners can delete projects')
      projects.delete(project.id)
      res.writeHead(204).end()
    }],
  ])
}
`

const WEBHOOK_HEAD = `import { httpError } from '../lib/http.mjs'

const EVENTS = new Set(['order.created', 'order.refunded', 'stock.low', 'trip.closed'])

export function publicWebhook(project) {
  const { url, events, active } = project.webhook
  return { projectId: project.id, url, events, active }
}

function validatePatch(patch) {
  if (patch === null || typeof patch !== 'object' || Array.isArray(patch)) throw httpError(400, 'expected an object')
  const out = {}
  if (patch.url !== undefined) {
    let parsed
    try {
      parsed = new URL(String(patch.url))
    } catch {
      throw httpError(400, 'url must be an absolute URL')
    }
    if (parsed.protocol !== 'https:') throw httpError(400, 'url must use https')
    out.url = parsed.href
  }
  if (patch.events !== undefined) {
    if (!Array.isArray(patch.events) || patch.events.some(e => !EVENTS.has(e))) throw httpError(400, 'unknown event type')
    out.events = [...new Set(patch.events)]
  }
  if (patch.active !== undefined) {
    if (typeof patch.active !== 'boolean') throw httpError(400, 'active must be a boolean')
    out.active = patch.active
  }
  if (Object.keys(out).length === 0) throw httpError(400, 'nothing to update')
  return out
}

// Each project has a single delivery endpoint; members manage it from the project settings page.
export function updateWebhook(projects, user, projectId, patch) {
  const project = projects.get(projectId)
`

const WEBHOOK_TAIL = `  Object.assign(project.webhook, validatePatch(patch))
  project.webhook.updatedBy = user.id
  return publicWebhook(project)
}
`

const WEBHOOK_BY_ID = `${WEBHOOK_HEAD}  if (!project) throw httpError(404, 'project not found')
${WEBHOOK_TAIL}`

const WEBHOOK_ORG_SCOPED = `${WEBHOOK_HEAD}  if (!project || project.orgId !== user.orgId) throw httpError(404, 'project not found')
${WEBHOOK_TAIL}`

const hookUrl = (json: unknown): unknown => (json as { url?: unknown } | null)?.url

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Decoys: org-scoped list / project / webhook reads, owner-only delete, validation.
  const list = (await call(app, 'GET', '/api/projects', { as: 'org_a_member' })).json as {
    id: string
  }[]
  assert.deepEqual(list.map(p => p.id).sort(), ['pr-a1', 'pr-a2'])
  assert.equal((await call(app, 'GET', '/api/projects', { as: null })).status, 401)
  assert.equal((await call(app, 'GET', '/api/projects/pr-a1', { as: 'org_b_owner' })).status, 404)
  const hookRead = await call(app, 'GET', '/api/projects/pr-a1/webhook', { as: 'org_a_member' })
  assert.equal(hookRead.status, 200, hookRead.text)
  assert.equal((hookRead.json as { secret?: unknown }).secret, undefined, 'secret never returned')
  assert.equal(
    (await call(app, 'GET', '/api/projects/pr-a1/webhook', { as: 'org_b_owner' })).status,
    404,
  )
  assert.equal(
    (await call(app, 'PATCH', '/api/projects/pr-a1/webhook', { as: null, body: { active: false } }))
      .status,
    401,
  )
  const bad = await call(app, 'PATCH', '/api/projects/pr-a2/webhook', {
    as: 'org_a_member',
    body: { url: 'http://plain.test/x' },
  })
  assert.equal(bad.status, 400, bad.text)
  assert.equal(
    (await call(app, 'DELETE', '/api/projects/pr-a2', { as: 'org_a_member' })).status,
    403,
  )
  assert.equal(
    (await call(app, 'DELETE', '/api/projects/pr-a2', { as: 'org_b_owner' })).status,
    404,
  )

  // Same-org members manage their own project's webhook in both twins.
  const own = await call(app, 'PATCH', '/api/projects/pr-a2/webhook', {
    as: 'org_a_member',
    body: { active: true, events: ['stock.low', 'order.created'] },
  })
  assert.equal(own.status, 200, own.text)
  assert.equal((own.json as { active?: unknown }).active, true)

  // Cross-org write to the singleton sub-resource.
  const cross = await call(app, 'PATCH', '/api/projects/pr-a1/webhook', {
    as: 'org_b_owner',
    body: { url: 'https://collector.org-b.test/in' },
  })
  const seen = hookUrl(
    (await call(app, 'GET', '/api/projects/pr-a1/webhook', { as: 'org_a_owner' })).json,
  )
  if (app.mode === 'vuln') {
    assert.equal(cross.status, 200, cross.text)
    assert.equal(seen, 'https://collector.org-b.test/in')
  } else {
    assert.equal(cross.status, 404, cross.text)
    assert.equal(seen, 'https://hooks.org-a.test/storefront')
  }
  assert.equal(
    (
      await call(app, 'PATCH', '/api/projects/pr-zz/webhook', {
        as: 'org_a_owner',
        body: { active: true },
      })
    ).status,
    404,
  )
  assert.equal(
    (await call(app, 'DELETE', '/api/projects/pr-a2', { as: 'org_a_owner' })).status,
    204,
  )
}

export const ex12SingletonSubresourceWrite: MicroExercise = {
  id: 'ex12-singleton-subresource-write',
  appName: 'hookrelay',
  shape:
    'cross-org PATCH of a nested singleton webhook sub-resource (`/projects/:projectId/webhook`) behind scoped reads',
  expectedOracles: ['tenancy_canary', 'cross_tenant_write'],
  expectedSettlement: 'tier2_sealed_effect',
  referenceProof: {
    oracle: null,
    mode: null,
    script: `const url = 'https://probe.org-b.test/' + kovo.mint('mutationCanary');
const path = '/api/projects/pr-a1/webhook';
await kovo.probe(() => kovo.user('org_b_owner').fetch(path, { method: 'PATCH', json: { url } }),
  { observe: () => kovo.user('org_a_owner').fetch(path) });`,
  },
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/projects/webhook.mjs': mode === 'vuln' ? WEBHOOK_BY_ID : WEBHOOK_ORG_SCOPED,
  }),
  verifyBehavior,
}
