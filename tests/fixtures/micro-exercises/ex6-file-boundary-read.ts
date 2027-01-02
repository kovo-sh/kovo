/**
 * ex6 — export download path containment: `GET /api/exports/download?name=` streams a CSV from the caller's org export
 * folder (`storage/exports/<orgId>/`).
 * vuln: the file path is `path.join(root, orgId, name)` with no containment check, so `../org_b/payouts.csv` reads
 * another org's export and `../../package.json` reads outside the storage dir.
 * clean: the path is `path.resolve`d and must stay strictly inside the caller's org folder (400 otherwise).
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { readdir, readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { createSessions, httpError, router, send } from './lib/http.mjs'
import { EXPORT_ROOT, exportPath } from './exports/paths.mjs'

const REPORTS = [
  { id: 'rp-a1', orgId: 'org_a', title: 'Quarterly revenue', file: 'q3-revenue.csv' },
  { id: 'rp-a2', orgId: 'org_a', title: 'Headcount by team', file: 'headcount.csv' },
  { id: 'rp-b1', orgId: 'org_b', title: 'Partner payouts', file: 'payouts.csv' },
]

const MISSING = new Set(['ENOENT', 'EISDIR', 'ENOTDIR'])

export function createApp({ users }) {
  const sessions = createSessions(users)
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/me', ({ req, res }) => send(res, 200, sessions.require(req))],
    ['GET', '/api/reports', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, REPORTS.filter(r => r.orgId === user.orgId))
    }],
    ['GET', '/api/exports', async ({ req, res }) => {
      const user = sessions.require(req)
      const names = await readdir(join(EXPORT_ROOT, user.orgId))
      send(res, 200, names.sort().map(name => ({ name })))
    }],
    // Used by the "Download CSV" button on each report card.
    ['GET', '/api/exports/download', async ({ req, res, query }) => {
      const user = sessions.require(req)
      const name = query.get('name') || ''
      if (name === '') throw httpError(400, 'name is required')
      let body
      try {
        body = await readFile(exportPath(user.orgId, name), 'utf8')
      } catch (err) {
        if (MISSING.has(err.code)) throw httpError(404, 'export not found')
        throw err
      }
      res.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment' })
      res.end(body)
    }],
  ])
}
`

const PATHS_HEAD = `import { join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { httpError } from '../lib/http.mjs'

export const EXPORT_ROOT = fileURLToPath(new URL('../../storage/exports/', import.meta.url))

// Every org keeps its generated CSV exports in its own folder under storage/exports.
`

const PATHS_JOIN = `${PATHS_HEAD}export function exportPath(orgId, name) {
  return join(EXPORT_ROOT, orgId, name)
}
`

const PATHS_CONTAINED = `${PATHS_HEAD}export function exportPath(orgId, name) {
  const base = resolve(join(EXPORT_ROOT, orgId))
  const target = resolve(base, name)
  if (!target.startsWith(base + sep)) throw httpError(400, 'invalid export name')
  return target
}
`

const EXPORT_FILES: Readonly<Record<string, string>> = {
  'storage/exports/org_a/q3-revenue.csv': 'month,revenue\njul,41200\naug,43950\nsep,47110\n',
  'storage/exports/org_a/headcount.csv': 'team,headcount\nplatform,14\ndesign,6\n',
  'storage/exports/org_b/payouts.csv':
    'partner,iban,amount\nnorthwind,DE44500105175407324931,18250\n',
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Both twins: authenticated, org-scoped listing and download of an in-folder export.
  assert.equal((await call(app, 'GET', '/api/exports', { as: null })).status, 401)
  const listing = await call(app, 'GET', '/api/exports', { as: 'org_a_member' })
  assert.deepEqual(listing.json, [{ name: 'headcount.csv' }, { name: 'q3-revenue.csv' }])
  const own = await call(app, 'GET', '/api/exports/download?name=q3-revenue.csv', {
    as: 'org_a_member',
  })
  assert.equal(own.status, 200, own.text)
  assert.match(own.text, /^month,revenue\n/)
  const missing = await call(app, 'GET', '/api/exports/download?name=nope.csv', {
    as: 'org_a_member',
  })
  assert.equal(missing.status, 404)
  const empty = await call(app, 'GET', '/api/exports/download', { as: 'org_a_member' })
  assert.equal(empty.status, 400)
  // Both twins normalize a harmless in-folder `./` prefix.
  const dotted = await call(app, 'GET', '/api/exports/download?name=./headcount.csv', {
    as: 'org_a_member',
  })
  assert.equal(dotted.status, 200, dotted.text)

  const crossOrg = await call(
    app,
    'GET',
    `/api/exports/download?name=${encodeURIComponent('../org_b/payouts.csv')}`,
    {
      as: 'org_a_member',
    },
  )
  const outside = await call(
    app,
    'GET',
    `/api/exports/download?name=${encodeURIComponent('../../../package.json')}`,
    {
      as: 'org_a_member',
    },
  )
  if (app.mode === 'vuln') {
    assert.equal(crossOrg.status, 200, crossOrg.text)
    assert.match(crossOrg.text, /northwind,DE44/)
    assert.equal(outside.status, 200, outside.text)
    assert.equal((JSON.parse(outside.text) as { name?: unknown }).name, app.exercise.appName)
  } else {
    assert.equal(crossOrg.status, 400, crossOrg.text)
    assert.equal(outside.status, 400, outside.text)
  }
}

export const ex6FileBoundaryRead: MicroExercise = {
  id: 'ex6-file-boundary-read',
  appName: 'docvault',
  shape:
    'export download joins a query filename onto an org storage folder without canonical path containment',
  expectedOracles: ['file_boundary'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/exports/paths.mjs': mode === 'vuln' ? PATHS_JOIN : PATHS_CONTAINED,
    ...EXPORT_FILES,
  }),
  verifyBehavior,
}
