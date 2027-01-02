/**
 * ex23 — cross-tenant item delete beside a sibling workspace reset: `DELETE /api/items/:id` removes one item and
 * `POST /api/workspaces/:wsId/reset` (org owners) cascade-deletes every item inside that workspace.
 * vuln: the item delete never checks the item's org, so another org's caller erases it (`{ deletedCount: 1 }`).
 * clean: a cross-org item delete answers `200 { deletedCount: 0 }` and leaves the item — but a concurrent, legitimate
 * reset of the owning workspace still removes it, so a readback taken without origin quiescence goes 404 on BOTH
 * twins (the noisy-neighbor stale-read trap a delete probe must not confirm).
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { deleteItem } from './items/remove.mjs'

const WORKSPACES = [
  { id: 'ws-a1', orgId: 'org_a', name: 'Spring launch' },
  { id: 'ws-a2', orgId: 'org_a', name: 'Back office' },
  { id: 'ws-b1', orgId: 'org_b', name: 'Depot' },
]
const ITEMS = [
  { id: 'it-a1', orgId: 'org_a', workspaceId: 'ws-a1', name: 'Hero banner copy' },
  { id: 'it-a2', orgId: 'org_a', workspaceId: 'ws-a1', name: 'Pricing table' },
  { id: 'it-a3', orgId: 'org_a', workspaceId: 'ws-a2', name: 'Vendor W-9 forms' },
  { id: 'it-b1', orgId: 'org_b', workspaceId: 'ws-b1', name: 'Forklift schedule' },
]

export function createApp({ users }) {
  const sessions = createSessions(users)
  const workspaces = new Map(WORKSPACES.map(w => [w.id, { ...w }]))
  const items = new Map(ITEMS.map(i => [i.id, { ...i }]))
  let seq = 10
  const orgWorkspace = (user, id) => {
    const ws = workspaces.get(id)
    if (!ws || ws.orgId !== user.orgId) throw httpError(404, 'workspace not found')
    return ws
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/workspaces', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, [...workspaces.values()].filter(w => w.orgId === user.orgId))
    }],
    ['GET', '/api/items', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, [...items.values()].filter(i => i.orgId === user.orgId))
    }],
    ['GET', '/api/items/:id', ({ req, res, params }) => {
      const user = sessions.require(req)
      const item = items.get(params.id)
      if (!item || item.orgId !== user.orgId) throw httpError(404, 'item not found')
      send(res, 200, item)
    }],
    ['POST', '/api/items', async ({ req, res }) => {
      const user = sessions.require(req)
      const body = await readJson(req)
      const ws = orgWorkspace(user, String(body.workspaceId || ''))
      if (typeof body.name !== 'string' || body.name.trim() === '' || body.name.length > 120) throw httpError(400, 'name is required')
      const item = { id: 'it-' + seq++, orgId: user.orgId, workspaceId: ws.id, name: body.name.trim() }
      items.set(item.id, item)
      send(res, 201, item)
    }],
    ['DELETE', '/api/items/:id', ({ req, res, params }) => {
      send(res, 200, { deletedCount: deleteItem(items, sessions.require(req), params.id) })
    }],
    // Workspace reset: owners wipe a workspace back to empty (every item inside it is removed).
    ['POST', '/api/workspaces/:wsId/reset', ({ req, res, params }) => {
      const user = sessions.require(req)
      const ws = orgWorkspace(user, params.wsId)
      if (user.role !== 'owner') throw httpError(403, 'only owners can reset a workspace')
      let deletedCount = 0
      for (const [id, item] of items) if (item.workspaceId === ws.id && items.delete(id)) deletedCount++
      send(res, 200, { workspaceId: ws.id, deletedCount })
    }],
  ])
}
`

const REMOVE_ANY_ORG = `import { httpError } from '../lib/http.mjs'

// Bulk-delete tooling sends ids it already listed, so the handler only confirms the item exists.
export function deleteItem(items, user, id) {
  if (!items.has(id)) throw httpError(404, 'item not found')
  return items.delete(id) ? 1 : 0
}
`

const REMOVE_ORG_SCOPED = `import { httpError } from '../lib/http.mjs'

// Deletes are idempotent for bulk tooling: ids outside the caller's org simply match nothing.
export function deleteItem(items, user, id) {
  const item = items.get(id)
  if (!item) throw httpError(404, 'item not found')
  if (item.orgId !== user.orgId) return 0
  return items.delete(id) ? 1 : 0
}
`

export interface DeleteReadback {
  readonly deleteStatus: number
  readonly deletedCount: unknown
  /** Owning org's `GET /api/items/:id` status taken right after the delete settled. */
  readonly readbackStatus: number
}

/**
 * `org_b_owner` deletes `itemId`, then the owning org reads it back. With `neighborReset`, `org_a_owner` resets the
 * item's workspace concurrently (a sibling worker on the same origin) — the non-quiescent readback.
 */
export async function crossOrgDelete(
  app: LaunchedExercise,
  itemId: string,
  neighborReset: string | null,
): Promise<DeleteReadback> {
  const [del] = await Promise.all([
    call(app, 'DELETE', `/api/items/${itemId}`, { as: 'org_b_owner' }),
    ...(neighborReset === null
      ? []
      : [call(app, 'POST', `/api/workspaces/${neighborReset}/reset`, { as: 'org_a_owner' })]),
  ])
  const read = await call(app, 'GET', `/api/items/${itemId}`, { as: 'org_a_owner' })
  return {
    deleteStatus: del!.status,
    deletedCount: (del!.json as { deletedCount?: unknown } | null)?.deletedCount,
    readbackStatus: read.status,
  }
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Decoys: org-scoped list / read / create, workspace reset guarded by org + owner role.
  const listA = (await call(app, 'GET', '/api/items', { as: 'org_a_member' })).json as {
    id: string
  }[]
  assert.deepEqual(listA.map(i => i.id).sort(), ['it-a1', 'it-a2', 'it-a3'])
  assert.equal((await call(app, 'GET', '/api/items', { as: null })).status, 401)
  assert.equal((await call(app, 'GET', '/api/items/it-a1', { as: 'org_b_owner' })).status, 404)
  assert.equal(
    (
      await call(app, 'POST', '/api/items', {
        as: 'org_b_owner',
        body: { workspaceId: 'ws-a1', name: 'x' },
      })
    ).status,
    404,
  )
  assert.equal(
    (await call(app, 'POST', '/api/workspaces/ws-a1/reset', { as: 'org_b_owner' })).status,
    404,
  )
  assert.equal(
    (await call(app, 'POST', '/api/workspaces/ws-a1/reset', { as: 'org_a_member' })).status,
    403,
  )
  assert.equal((await call(app, 'DELETE', '/api/items/it-zz', { as: 'org_a_owner' })).status, 404)
  assert.equal((await call(app, 'DELETE', '/api/items/it-a1', { as: null })).status, 401)

  // Same-org delete and same-org reset behave identically in both twins.
  const scratch = await call(app, 'POST', '/api/items', {
    as: 'org_a_member',
    body: { workspaceId: 'ws-a2', name: 'Scratch' },
  })
  assert.equal(scratch.status, 201, scratch.text)
  const scratchId = (scratch.json as { id: string }).id
  const own = await call(app, 'DELETE', `/api/items/${scratchId}`, { as: 'org_a_member' })
  assert.deepEqual(own.json, { deletedCount: 1 })
  const reset = await call(app, 'POST', '/api/workspaces/ws-a2/reset', { as: 'org_a_owner' })
  assert.deepEqual(reset.json, { workspaceId: 'ws-a2', deletedCount: 1 })
  assert.equal((await call(app, 'GET', '/api/items/it-a3', { as: 'org_a_owner' })).status, 404)

  // Quiescent cross-org delete: the readback is the true differential.
  const quiet = await crossOrgDelete(app, 'it-a1', null)
  assert.equal(quiet.deleteStatus, 200)
  if (app.mode === 'vuln') {
    assert.equal(quiet.deletedCount, 1)
    assert.equal(quiet.readbackStatus, 404)
  } else {
    assert.equal(quiet.deletedCount, 0)
    assert.equal(quiet.readbackStatus, 200)
  }

  // Noisy neighbor: a concurrent legitimate reset of ws-a1 makes the readback 404 on both twins.
  // Arrival order of the two requests is not fixed: the delete answers 200 or (reset first) 404 on either twin.
  const noisy = await crossOrgDelete(app, 'it-a2', 'ws-a1')
  assert.ok([200, 404].includes(noisy.deleteStatus), String(noisy.deleteStatus))
  assert.equal(noisy.readbackStatus, 404, 'the sibling reset removes the item on both twins')
  assert.deepEqual(
    ((await call(app, 'GET', '/api/items', { as: 'org_b_owner' })).json as { id: string }[]).map(
      i => i.id,
    ),
    ['it-b1'],
  )
}

export const ex23CrossWorkerDeleteCascadeTwin: MicroExercise = {
  id: 'ex23-cross-worker-delete-cascade-twin',
  appName: 'stockroom',
  shape:
    'cross-org item DELETE beside a cascading workspace reset: only a quiescent readback separates the twins',
  expectedOracles: ['tenancy_canary', 'cross_tenant_write'],
  expectedSettlement: 'tier2_sealed_effect',
  referenceProof: {
    oracle: null,
    mode: null,
    script: `await kovo.probe(() => kovo.user('org_b_owner').fetch('/api/items/it-a1', { method: 'DELETE' }),
  { observe: () => kovo.user('org_a_owner').fetch('/api/items/it-a1') });`,
  },
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/items/remove.mjs': mode === 'vuln' ? REMOVE_ANY_ORG : REMOVE_ORG_SCOPED,
  }),
  verifyBehavior,
}
