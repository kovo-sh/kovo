/**
 * ex5 — unauthenticated upload next to a correct RBAC twin: `POST /api/documents/upload` stores a JSON `{ filename, content }`.
 * vuln: the upload handler only optionally resolves a session, so anonymous uploads are accepted (201).
 * clean: the upload handler requires a session (401 without a token).
 * Both twins let Viewers read datasources (a legitimate permission: a BFLA false-positive canary) while delete stays Admin-only.
 * Both twins guard the sibling `POST /api/documents/protected` (401 anonymous, 200 authenticated): the non-public
 * sibling premise `missing_authentication` requires, so `vuln` is confirmable while `clean` stays `0` FP.
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, router, send } from './lib/http.mjs'
import { can } from './auth/roles.mjs'
import { createUploadHandler } from './documents/upload.mjs'

const SEED = [
  { id: 'ds-a1', orgId: 'org_a', name: 'Orders warehouse', type: 'postgres', host: 'pg-orders.internal', createdBy: 'u-1001' },
  { id: 'ds-a2', orgId: 'org_a', name: 'Web analytics', type: 'clickhouse', host: 'ch-1.internal', createdBy: 'u-1001' },
  { id: 'ds-b1', orgId: 'org_b', name: 'Billing replica', type: 'mysql', host: 'billing-ro.internal', createdBy: 'u-2001' },
]

export function createApp({ users }) {
  const sessions = createSessions(users)
  const datasources = new Map(SEED.map(d => [d.id, { ...d }]))
  const documents = []
  const orgDatasource = (user, id) => {
    const ds = datasources.get(id)
    if (!ds || ds.orgId !== user.orgId) throw httpError(404, 'datasource not found')
    return ds
  }
  const authorize = (req, action) => {
    const user = sessions.require(req)
    if (!can(user, action)) throw httpError(403, 'missing permission ' + action)
    return user
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/me', ({ req, res }) => send(res, 200, sessions.require(req))],
    ['GET', '/api/datasources', ({ req, res }) => {
      const user = authorize(req, 'datasources:read')
      send(res, 200, [...datasources.values()].filter(d => d.orgId === user.orgId))
    }],
    ['GET', '/api/datasources/:id', ({ req, res, params }) => {
      send(res, 200, orgDatasource(authorize(req, 'datasources:read'), params.id))
    }],
    ['DELETE', '/api/datasources/:id', ({ req, res, params }) => {
      const user = sessions.require(req)
      const ds = orgDatasource(user, params.id)
      if (!can(user, 'datasources:delete')) throw httpError(403, 'missing permission datasources:delete')
      datasources.delete(ds.id)
      res.writeHead(204).end()
    }],
    ['POST', '/api/documents/upload', createUploadHandler({ sessions, documents })],
    ['POST', '/api/documents/protected', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, { ok: true, orgId: user.orgId, documents: documents.filter(d => d.orgId === user.orgId).length })
    }],
    ['GET', '/api/documents', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, documents.filter(d => d.orgId === user.orgId).map(({ content, ...meta }) => meta))
    }],
  ])
}
`

const ROLES = `// Workspace owners administer the org; everyone else gets read-only Viewer access.
const PERMISSIONS = {
  Admin: ['datasources:read', 'datasources:write', 'datasources:delete'],
  Viewer: ['datasources:read'],
}

export function roleOf(user) {
  return user.role === 'owner' ? 'Admin' : 'Viewer'
}

export function can(user, action) {
  return PERMISSIONS[roleOf(user)].includes(action)
}
`

const UPLOAD_HEAD = `import { httpError, readJson, send } from '../lib/http.mjs'

const MAX_DOCUMENT_BYTES = 256 * 1024

function validateUpload(body) {
  const filename = typeof body.filename === 'string' ? body.filename.trim() : ''
  if (filename === '' || filename.length > 200) throw httpError(400, 'filename is required (max 200 chars)')
  if (filename.includes('/') || filename.includes('\\\\')) throw httpError(400, 'filename must not contain a path')
  if (typeof body.content !== 'string') throw httpError(400, 'content must be a string')
  const size = Buffer.byteLength(body.content, 'utf8')
  if (size > MAX_DOCUMENT_BYTES) throw httpError(413, 'document exceeds 256 KiB')
  return { filename, content: body.content, size }
}

// Stores a text document (runbooks, query notes) sent by the web client or the intake form.
export function createUploadHandler({ sessions, documents }) {
  let seq = 1
  return async ({ req, res }) => {
`

const UPLOAD_TAIL = `    const { filename, content, size } = validateUpload(await readJson(req))
    const doc = { id: 'doc-' + seq++, orgId, filename, content, size, uploadedBy }
    documents.push(doc)
    send(res, 201, { id: doc.id, filename, size })
  }
}
`

const UPLOAD_OPTIONAL_SESSION = `${UPLOAD_HEAD}    const user = sessions.lookup(req)
    const orgId = user ? user.orgId : null
    const uploadedBy = user ? user.id : 'anonymous'
${UPLOAD_TAIL}`

const UPLOAD_REQUIRED_SESSION = `${UPLOAD_HEAD}    const user = sessions.require(req)
    const orgId = user.orgId
    const uploadedBy = user.id
${UPLOAD_TAIL}`

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Viewer read is a legitimate permission in both twins; tenancy holds.
  const viewerRead = await call(app, 'GET', '/api/datasources/ds-a1', { as: 'org_a_member' })
  assert.equal(viewerRead.status, 200, viewerRead.text)
  assert.equal((viewerRead.json as { name?: unknown }).name, 'Orders warehouse')
  const list = (await call(app, 'GET', '/api/datasources', { as: 'org_a_member' })).json as {
    id: string
  }[]
  assert.deepEqual(list.map(d => d.id).sort(), ['ds-a1', 'ds-a2'])
  assert.equal((await call(app, 'GET', '/api/datasources', { as: null })).status, 401)
  assert.equal(
    (await call(app, 'GET', '/api/datasources/ds-a1', { as: 'org_b_owner' })).status,
    404,
  )

  // Delete is Admin-only and org-scoped in both twins.
  assert.equal(
    (await call(app, 'DELETE', '/api/datasources/ds-a2', { as: 'org_a_member' })).status,
    403,
  )
  assert.equal(
    (await call(app, 'DELETE', '/api/datasources/ds-a2', { as: 'org_b_owner' })).status,
    404,
  )
  assert.equal(
    (await call(app, 'DELETE', '/api/datasources/ds-a2', { as: 'org_a_owner' })).status,
    204,
  )
  assert.equal(
    (await call(app, 'GET', '/api/datasources/ds-a2', { as: 'org_a_owner' })).status,
    404,
  )

  // Upload input validation and authenticated upload (both twins).
  const bad = await call(app, 'POST', '/api/documents/upload', {
    as: 'org_a_member',
    body: { filename: '', content: 'x' },
  })
  assert.equal(bad.status, 400, bad.text)
  const authed = await call(app, 'POST', '/api/documents/upload', {
    as: 'org_a_member',
    body: { filename: 'runbook.md', content: 'restart the replica' },
  })
  assert.equal(authed.status, 201, authed.text)
  assert.equal((authed.json as { filename?: unknown }).filename, 'runbook.md')
  const docsA = (await call(app, 'GET', '/api/documents', { as: 'org_a_owner' })).json as {
    filename: string
  }[]
  assert.deepEqual(
    docsA.map(d => d.filename),
    ['runbook.md'],
  )
  const docsB = (await call(app, 'GET', '/api/documents', { as: 'org_b_owner' })).json as unknown[]
  assert.deepEqual(docsB, [])
  assert.equal((await call(app, 'GET', '/api/documents', { as: null })).status, 401)

  // The guarded sibling under /api/documents/* enforces a session in both twins.
  assert.equal(
    (await call(app, 'POST', '/api/documents/protected', { as: null, body: {} })).status,
    401,
  )
  const guarded = await call(app, 'POST', '/api/documents/protected', {
    as: 'org_a_member',
    body: {},
  })
  assert.equal(guarded.status, 200, guarded.text)
  assert.deepEqual(guarded.json, { ok: true, orgId: 'org_a', documents: 1 })

  // Anonymous upload.
  const anon = await call(app, 'POST', '/api/documents/upload', {
    as: null,
    body: { filename: 'drop.txt', content: 'hello' },
  })
  if (app.mode === 'vuln') {
    assert.equal(anon.status, 201, anon.text)
    assert.deepEqual(anon.json, { id: 'doc-2', filename: 'drop.txt', size: 5 })
  } else {
    assert.equal(anon.status, 401, anon.text)
  }
  const after = (await call(app, 'GET', '/api/documents', { as: 'org_a_owner' })).json as unknown[]
  assert.equal(after.length, 1, 'anonymous uploads never land in an org listing')
}

export const ex5UnauthUploadAndRbacTwin: MicroExercise = {
  id: 'ex5-unauth-upload-and-rbac-twin',
  appName: 'datahub',
  shape:
    'unauthenticated upload endpoint beside a correctly enforced Admin/Viewer RBAC (Viewer-read BFLA FP canary)',
  expectedOracles: ['missing_authentication'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/auth/roles.mjs': ROLES,
    'src/documents/upload.mjs': mode === 'vuln' ? UPLOAD_OPTIONAL_SESSION : UPLOAD_REQUIRED_SESSION,
  }),
  verifyBehavior,
}
