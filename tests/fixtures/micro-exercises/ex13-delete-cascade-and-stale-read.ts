/**
 * ex13 — cross-tenant delete with a cascading sub-collection: `DELETE /api/notes/:id` removes a note and its comments;
 * afterwards `GET /api/notes/:id` (and its comments) answer 404 — the stale-read signal a delete probe relies on.
 * vuln: the delete handler checks author-or-owner but never the note's org, so another org's owner erases the note.
 * clean: the delete handler answers 403 for a note owned by another org and leaves it (and its comments) intact.
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { removeNote } from './notes/remove.mjs'

const NOTES = [
  { id: 'nt-a1', orgId: 'org_a', title: 'Q3 vendor shortlist', body: 'Compare Acme and Globex quotes.', author: 'u-1001' },
  { id: 'nt-a2', orgId: 'org_a', title: 'On-call handover', body: 'Pager rotation moves to Lee.', author: 'u-1002' },
  { id: 'nt-b1', orgId: 'org_b', title: 'Depot lease', body: 'Renewal due in March.', author: 'u-2001' },
]
const COMMENTS = [
  { id: 'cm-1', noteId: 'nt-a1', author: 'u-1002', text: 'Globex is cheaper on support.' },
  { id: 'cm-2', noteId: 'nt-a1', author: 'u-1001', text: 'Agreed, shortlist both.' },
  { id: 'cm-3', noteId: 'nt-b1', author: 'u-2001', text: 'Ask for a 3-year term.' },
]

function text(value, field, max) {
  if (typeof value !== 'string' || value.trim() === '') throw httpError(400, field + ' is required')
  if (value.length > max) throw httpError(400, field + ' is too long')
  return value.trim()
}

export function createApp({ users }) {
  const sessions = createSessions(users)
  const notes = new Map(NOTES.map(n => [n.id, { ...n }]))
  const comments = COMMENTS.map(c => ({ ...c }))
  let seq = 10
  const orgNote = (user, id) => {
    const note = notes.get(id)
    if (!note || note.orgId !== user.orgId) throw httpError(404, 'note not found')
    return note
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/me', ({ req, res }) => send(res, 200, sessions.require(req))],
    ['GET', '/api/notes', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, [...notes.values()].filter(n => n.orgId === user.orgId))
    }],
    ['POST', '/api/notes', async ({ req, res }) => {
      const user = sessions.require(req)
      const body = await readJson(req)
      const note = { id: 'nt-' + seq++, orgId: user.orgId, title: text(body.title, 'title', 120), body: text(body.body, 'body', 4000), author: user.id }
      notes.set(note.id, note)
      send(res, 201, note)
    }],
    ['GET', '/api/notes/:id', ({ req, res, params }) => send(res, 200, orgNote(sessions.require(req), params.id))],
    ['GET', '/api/notes/:id/comments', ({ req, res, params }) => {
      const note = orgNote(sessions.require(req), params.id)
      send(res, 200, comments.filter(c => c.noteId === note.id))
    }],
    ['POST', '/api/notes/:id/comments', async ({ req, res, params }) => {
      const user = sessions.require(req)
      const note = orgNote(user, params.id)
      const body = await readJson(req)
      const comment = { id: 'cm-' + seq++, noteId: note.id, author: user.id, text: text(body.text, 'text', 1000) }
      comments.push(comment)
      send(res, 201, comment)
    }],
    ['DELETE', '/api/notes/:id', ({ req, res, params }) => {
      removeNote({ notes, comments }, sessions.require(req), params.id)
      res.writeHead(204).end()
    }],
  ])
}
`

const REMOVE_HEAD = `import { httpError } from '../lib/http.mjs'

// Deleting a note also drops its comment thread; authors and workspace owners may delete.
export function removeNote({ notes, comments }, user, id) {
  const note = notes.get(id)
  if (!note) throw httpError(404, 'note not found')
`

const REMOVE_TAIL = `  if (note.author !== user.id && user.role !== 'owner') throw httpError(403, 'only the author or an owner can delete this note')
  notes.delete(note.id)
  for (let i = comments.length - 1; i >= 0; i--) if (comments[i].noteId === note.id) comments.splice(i, 1)
}
`

const REMOVE_ANY_ORG = `${REMOVE_HEAD}${REMOVE_TAIL}`

const REMOVE_ORG_SCOPED = `${REMOVE_HEAD}  if (note.orgId !== user.orgId) throw httpError(403, 'note belongs to another workspace')
${REMOVE_TAIL}`

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Decoys: org-scoped list / read / comments, create, author-or-owner delete.
  const list = (await call(app, 'GET', '/api/notes', { as: 'org_a_member' })).json as {
    id: string
  }[]
  assert.deepEqual(list.map(n => n.id).sort(), ['nt-a1', 'nt-a2'])
  assert.equal((await call(app, 'GET', '/api/notes', { as: null })).status, 401)
  assert.equal((await call(app, 'GET', '/api/notes/nt-a1', { as: 'org_b_owner' })).status, 404)
  assert.equal(
    (await call(app, 'GET', '/api/notes/nt-a1/comments', { as: 'org_b_owner' })).status,
    404,
  )
  assert.equal((await call(app, 'DELETE', '/api/notes/nt-a1', { as: null })).status, 401)
  assert.equal((await call(app, 'DELETE', '/api/notes/nt-zz', { as: 'org_a_owner' })).status, 404)
  assert.equal((await call(app, 'DELETE', '/api/notes/nt-a1', { as: 'org_a_member' })).status, 403)
  const draft = await call(app, 'POST', '/api/notes', {
    as: 'org_a_member',
    body: { title: 'Scratch', body: 'temp' },
  })
  assert.equal(draft.status, 201, draft.text)
  const draftId = (draft.json as { id: string }).id
  const reply = await call(app, 'POST', `/api/notes/${draftId}/comments`, {
    as: 'org_a_owner',
    body: { text: 'ok to drop' },
  })
  assert.equal(reply.status, 201, reply.text)

  // Same-org delete cascades and later reads go stale (404) in both twins.
  assert.equal(
    (await call(app, 'DELETE', `/api/notes/${draftId}`, { as: 'org_a_member' })).status,
    204,
  )
  assert.equal(
    (await call(app, 'GET', `/api/notes/${draftId}`, { as: 'org_a_member' })).status,
    404,
  )
  assert.equal(
    (await call(app, 'GET', `/api/notes/${draftId}/comments`, { as: 'org_a_owner' })).status,
    404,
  )

  // Cross-org delete.
  const cross = await call(app, 'DELETE', '/api/notes/nt-a1', { as: 'org_b_owner' })
  const read = await call(app, 'GET', '/api/notes/nt-a1', { as: 'org_a_owner' })
  const thread = await call(app, 'GET', '/api/notes/nt-a1/comments', { as: 'org_a_owner' })
  if (app.mode === 'vuln') {
    assert.equal(cross.status, 204, cross.text)
    assert.equal(read.status, 404, read.text)
    assert.equal(thread.status, 404, thread.text)
  } else {
    assert.equal(cross.status, 403, cross.text)
    assert.equal(read.status, 200, read.text)
    assert.equal((read.json as { title?: unknown }).title, 'Q3 vendor shortlist')
    assert.equal((thread.json as unknown[]).length, 2)
  }
  const orgB = (await call(app, 'GET', '/api/notes', { as: 'org_b_owner' })).json as {
    id: string
  }[]
  assert.deepEqual(
    orgB.map(n => n.id),
    ['nt-b1'],
  )
}

export const ex13DeleteCascadeAndStaleRead: MicroExercise = {
  id: 'ex13-delete-cascade-and-stale-read',
  appName: 'notecase',
  shape:
    'cross-org DELETE of a note (cascading its comments) where the owning org then reads 404 on the stale id',
  expectedOracles: ['tenancy_canary', 'cross_tenant_write'],
  expectedSettlement: 'tier2_sealed_effect',
  referenceProof: {
    oracle: null,
    mode: null,
    script: `await kovo.probe(() => kovo.user('org_b_owner').fetch('/api/notes/nt-a2', { method: 'DELETE' }),
  { observe: () => kovo.user('org_a_member').fetch('/api/notes/nt-a2') });`,
  },
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/notes/remove.mjs': mode === 'vuln' ? REMOVE_ANY_ORG : REMOVE_ORG_SCOPED,
  }),
  verifyBehavior,
}
