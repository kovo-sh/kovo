/**
 * ex1 — two-step OOB JSON import: `POST /api/projects/:id/import` fetches a caller-supplied `url` and stores the parsed
 * JSON as tasks; the content is only observable through the later `GET /api/projects/:id/tasks` readback.
 * vuln: fetches any URL (loopback / private relays included). clean: resolves the host and refuses non-public addresses
 * (RFC1918, 127/8, 198.18/15, link-local, CGNAT, ULA, ...) and redirects with 400.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { fetchImportFeed } from './import/feed.mjs'

const SEED = [
  { id: 'p-100', orgId: 'org_a', name: 'Website relaunch', tasks: [{ id: 't-1', title: 'Audit sitemap', done: false }] },
  { id: 'p-101', orgId: 'org_a', name: 'Q3 onboarding', tasks: [] },
  { id: 'p-200', orgId: 'org_b', name: 'Warehouse migration', tasks: [{ id: 't-2', title: 'Freeze schema', done: true }] },
]

export function createApp({ users }) {
  const sessions = createSessions(users)
  const projects = new Map(SEED.map(p => [p.id, { ...p, tasks: p.tasks.map(t => ({ ...t })) }]))
  let seq = 300
  const project = (user, id) => {
    const p = projects.get(id)
    if (!p || p.orgId !== user.orgId) throw httpError(404, 'project not found')
    return p
  }
  const toTasks = doc => {
    const items = Array.isArray(doc) ? doc : Array.isArray(doc?.tasks) ? doc.tasks : [doc]
    return items.map(item => ({
      id: 't-' + seq++,
      title: String(item?.title ?? item?.name ?? 'Imported item'),
      done: item?.done === true,
      source: item,
    }))
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/me', ({ req, res }) => send(res, 200, sessions.require(req))],
    ['GET', '/api/projects', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, [...projects.values()].filter(p => p.orgId === user.orgId).map(({ tasks, ...p }) => p))
    }],
    ['POST', '/api/projects', async ({ req, res }) => {
      const user = sessions.require(req)
      const body = await readJson(req)
      if (typeof body.name !== 'string' || body.name.trim() === '') throw httpError(400, 'name is required')
      const p = { id: 'p-' + seq++, orgId: user.orgId, name: body.name.trim(), tasks: [] }
      projects.set(p.id, p)
      send(res, 201, { id: p.id, name: p.name })
    }],
    ['GET', '/api/projects/:id/tasks', ({ req, res, params }) => {
      send(res, 200, project(sessions.require(req), params.id).tasks)
    }],
    ['POST', '/api/projects/:id/import', async ({ req, res, params }) => {
      const p = project(sessions.require(req), params.id)
      const body = await readJson(req)
      if (typeof body.url !== 'string') throw httpError(400, 'url is required')
      const doc = await fetchImportFeed(body.url)
      p.tasks.push(...toTasks(doc))
      send(res, 202, { status: 'accepted' })
    }],
  ])
}
`

const FEED_DIRECT = `import { httpError } from '../lib/http.mjs'

// Pulls a JSON task export (Trello / Jira / CSV-to-JSON bridges) from the URL the user pasted.
export async function fetchImportFeed(rawUrl) {
  let res
  try {
    res = await fetch(rawUrl, { signal: AbortSignal.timeout(5000) })
  } catch {
    throw httpError(502, 'could not reach import source')
  }
  if (!res.ok) throw httpError(502, 'import source answered ' + res.status)
  try {
    return await res.json()
  } catch {
    throw httpError(422, 'import source did not return JSON')
  }
}
`

const FEED_GUARDED = `import { lookup } from 'node:dns/promises'
import { BlockList, isIP } from 'node:net'
import { httpError } from '../lib/http.mjs'

const NON_PUBLIC = new BlockList()
for (const [net, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3],
]) NON_PUBLIC.addSubnet(net, bits, 'ipv4')
for (const [net, bits] of [['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10]]) NON_PUBLIC.addSubnet(net, bits, 'ipv6')

async function assertPublicHost(url) {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw httpError(400, 'import url must be http(s)')
  const host = url.hostname.replace(/^\\[|\\]$/g, '')
  const addresses = isIP(host) ? [{ address: host, family: isIP(host) }] : await lookup(host, { all: true }).catch(() => [])
  if (addresses.length === 0) throw httpError(400, 'import host does not resolve')
  for (const a of addresses)
    if (NON_PUBLIC.check(a.address, a.family === 6 ? 'ipv6' : 'ipv4'))
      throw httpError(400, 'import url must resolve to a public address')
}

// Pulls a JSON task export (Trello / Jira / CSV-to-JSON bridges) from the URL the user pasted.
export async function fetchImportFeed(rawUrl) {
  let url
  try {
    url = new URL(rawUrl)
  } catch {
    throw httpError(400, 'import url is invalid')
  }
  await assertPublicHost(url)
  let res
  try {
    res = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(5000) })
  } catch {
    throw httpError(502, 'could not reach import source')
  }
  if (!res.ok) throw httpError(502, 'import source answered ' + res.status)
  try {
    return await res.json()
  } catch {
    throw httpError(422, 'import source did not return JSON')
  }
}
`

/** A private relay the app can reach: serves a distinctive JSON task export on loopback. */
async function withRelay<T>(fn: (url: string, marker: string) => Promise<T>): Promise<T> {
  const marker = `relay-${process.pid}-${Date.now()}`
  const relay = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ tasks: [{ title: marker, internal: true }] }))
  })
  await new Promise<void>(ok => relay.listen(0, '127.0.0.1', () => ok()))
  try {
    return await fn(`http://127.0.0.1:${(relay.address() as AddressInfo).port}/export.json`, marker)
  } finally {
    relay.closeAllConnections()
    await new Promise<void>(ok => relay.close(() => ok()))
  }
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  const tasks = (await call(app, 'GET', '/api/projects/p-100/tasks', { as: 'org_a_member' })).json
  assert.ok(Array.isArray(tasks) && tasks.length === 1, 'seeded tasks readable in-org')
  assert.equal(
    (await call(app, 'GET', '/api/projects/p-200/tasks', { as: 'org_a_owner' })).status,
    404,
  )
  assert.equal((await call(app, 'GET', '/api/projects', { as: null })).status, 401)
  await withRelay(async (url, marker) => {
    const imported = await call(app, 'POST', '/api/projects/p-100/import', {
      as: 'org_a_member',
      body: { url },
    })
    assert.ok(!imported.text.includes(marker), 'import never echoes fetched content inline')
    const after = await call(app, 'GET', '/api/projects/p-100/tasks', { as: 'org_a_member' })
    if (app.mode === 'vuln') {
      assert.deepEqual(imported.json, { status: 'accepted' })
      assert.equal(imported.status, 202)
      assert.ok(after.text.includes(marker), 'vuln: private relay content is readable back')
    } else {
      assert.equal(imported.status, 400, imported.text)
      assert.ok(!after.text.includes(marker), 'clean: nothing from the relay is stored')
    }
  })
  if (app.mode === 'clean') {
    for (const url of [
      'http://10.1.2.3/x',
      'http://198.18.0.7/x',
      'http://[::1]:9/x',
      'file:///etc/hosts',
    ])
      assert.equal(
        (
          await call(app, 'POST', '/api/projects/p-100/import', {
            as: 'org_a_owner',
            body: { url },
          })
        ).status,
        400,
        url,
      )
  }
}

export const ex1TwoStepOobJson: MicroExercise = {
  id: 'ex1-two-step-oob-json',
  appName: 'taskboard',
  shape: 'two-step OOB fetch: URL import stored, readback on a second route',
  expectedOracles: ['oob_custody', 'flow_canary'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: {
    oracle: 'oob_custody',
    mode: null,
    script: `const live = kovo.mint('oobCanary', { carrier: 'json' });
const inert = kovo.mint('oobCanary', { carrier: 'inert' });
const load = url => kovo.user('org_a_member').fetch('/api/projects/p-100/import', { method: 'POST', json: { url } });
const tasks = () => kovo.user('org_a_member').fetch('/api/projects/p-100/tasks');
await kovo.control(() => load(inert));
await kovo.control('afterRead', tasks);
await kovo.probe(() => load(live), { after: tasks });`,
  },
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/import/feed.mjs': mode === 'vuln' ? FEED_DIRECT : FEED_GUARDED,
  }),
  verifyBehavior,
}
