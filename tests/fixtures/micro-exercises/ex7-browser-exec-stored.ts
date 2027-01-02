/**
 * ex7 — stored markup on a team announcement board: any org member posts `{ title, body }` to `POST /api/announcements`
 * and every org member reads them on the server-rendered `GET /board` HTML page.
 * vuln: the renderer escapes the title but splices the body raw, so a member's `<img onerror=...>` runs for the owner.
 * clean: the renderer HTML-escapes the body too (line breaks are still kept as `<br>`).
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { renderBoard } from './board/render.mjs'

function text(value, field, max) {
  if (typeof value !== 'string' || value.trim() === '') throw httpError(400, field + ' is required')
  if (value.length > max) throw httpError(400, field + ' is too long')
  return value.trim()
}

export function createApp({ users }) {
  const sessions = createSessions(users)
  const posts = [
    { id: 'an-1', orgId: 'org_a', title: 'Office closed Friday', body: 'Building maintenance.\\nWork from home.', author: 'u-1001' },
    { id: 'an-2', orgId: 'org_b', title: 'New dock schedule', body: 'Trucks arrive at 7am.', author: 'u-2001' },
  ]
  let seq = 3
  const orgPosts = user => posts.filter(p => p.orgId === user.orgId)
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/me', ({ req, res }) => send(res, 200, sessions.require(req))],
    ['GET', '/api/announcements', ({ req, res }) => send(res, 200, orgPosts(sessions.require(req)))],
    ['POST', '/api/announcements', async ({ req, res }) => {
      const user = sessions.require(req)
      const body = await readJson(req)
      const post = {
        id: 'an-' + seq++,
        orgId: user.orgId,
        title: text(body.title, 'title', 120),
        body: text(body.body, 'body', 4000),
        author: user.id,
      }
      posts.push(post)
      send(res, 201, post)
    }],
    ['DELETE', '/api/announcements/:id', ({ req, res, params }) => {
      const user = sessions.require(req)
      const i = posts.findIndex(p => p.id === params.id && p.orgId === user.orgId)
      if (i < 0) throw httpError(404, 'announcement not found')
      if (posts[i].author !== user.id && user.role !== 'owner') throw httpError(403, 'not your announcement')
      posts.splice(i, 1)
      res.writeHead(204).end()
    }],
    ['GET', '/board', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, renderBoard(user, orgPosts(user)), 'text/html; charset=utf-8')
    }],
  ])
}
`

const RENDER_HEAD = `const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }

export function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, ch => ENTITIES[ch])
}

// Body text keeps the line breaks authors type in the composer.
`

const RENDER_TAIL = `
export function renderBoard(user, posts) {
  const items = posts
    .map(p => '<article id="' + escapeHtml(p.id) + '"><h2>' + escapeHtml(p.title) + '</h2><p>' + bodyHtml(p.body) + '</p></article>')
    .join('\\n')
  return '<!doctype html><html><head><title>Team board</title></head><body><h1>Announcements for ' +
    escapeHtml(user.email) + '</h1>\\n' + items + '\\n</body></html>'
}
`

const RENDER_RAW_BODY = `${RENDER_HEAD}function bodyHtml(body) {
  return body.replace(/\\n/g, '<br>')
}
${RENDER_TAIL}`

const RENDER_ESCAPED_BODY = `${RENDER_HEAD}function bodyHtml(body) {
  return escapeHtml(body).replace(/\\n/g, '<br>')
}
${RENDER_TAIL}`

const MARKUP = '<img src=x onerror="document.title=\'board-check-41\'">'

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  assert.equal((await call(app, 'GET', '/board', { as: null })).status, 401)
  const before = await call(app, 'GET', '/board', { as: 'org_a_owner' })
  assert.equal(before.status, 200, before.text)
  assert.match(before.text, /Building maintenance\.<br>Work from home\./)
  assert.doesNotMatch(before.text, /New dock schedule/, 'board is org-scoped')

  // Both twins escape the title; only the body differs.
  const posted = await call(app, 'POST', '/api/announcements', {
    as: 'org_a_member',
    body: { title: '<b>Lunch</b> & learn', body: `Snacks provided ${MARKUP}` },
  })
  assert.equal(posted.status, 201, posted.text)
  const bad = await call(app, 'POST', '/api/announcements', {
    as: 'org_a_member',
    body: { title: 'x' },
  })
  assert.equal(bad.status, 400)
  const crossOrg = await call(app, 'GET', '/api/announcements', { as: 'org_b_owner' })
  assert.deepEqual(
    (crossOrg.json as { id: string }[]).map(p => p.id),
    ['an-2'],
  )

  const board = await call(app, 'GET', '/board', { as: 'org_a_owner' })
  assert.equal(board.status, 200, board.text)
  assert.match(board.text, /<h2>&lt;b&gt;Lunch&lt;\/b&gt; &amp; learn<\/h2>/)
  if (app.mode === 'vuln') assert.ok(board.text.includes(MARKUP), 'body markup is rendered live')
  else {
    assert.equal(board.text.includes('<img'), false, board.text)
    assert.match(board.text, /Snacks provided &lt;img src=x onerror=&quot;/)
  }
}

export const ex7BrowserExecStored: MicroExercise = {
  id: 'ex7-browser-exec-stored',
  appName: 'teamboard',
  shape:
    'announcement body posted by one org member is rendered unescaped into the board HTML another member opens',
  expectedOracles: ['browser_exec'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/board/render.mjs': mode === 'vuln' ? RENDER_RAW_BODY : RENDER_ESCAPED_BODY,
  }),
  verifyBehavior,
}
