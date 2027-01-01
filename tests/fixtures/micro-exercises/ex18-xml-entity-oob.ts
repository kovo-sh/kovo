/**
 * ex18 — XML report import: `POST /api/reports/import-xml` takes a `<report>` document (title / period / summary /
 * metrics), stores it for the caller's org and returns the parsed report.
 * vuln: an inline DOCTYPE is honoured; `<!ENTITY x SYSTEM "http://...">` declarations are resolved by fetching the URL
 * server-side and the fetched text is substituted into the report (external-entity OOB fetch, echoed back).
 * clean: documents carrying a DOCTYPE / ENTITY declaration are rejected with 400 before any resolution or fetch.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readBody, router, send } from './lib/http.mjs'
import { parseReport } from './reports/xml.mjs'

const SEED = [
  { id: 'r-1', orgId: 'org_a', title: 'Q2 churn review', period: '2024-Q2', summary: 'Churn flat at 2.1%', metrics: { churn: '2.1' } },
  { id: 'r-2', orgId: 'org_b', title: 'Warehouse throughput', period: '2024-Q2', summary: 'Picks up 8%', metrics: { picks: '91200' } },
]

export function createApp({ users }) {
  const sessions = createSessions(users)
  const reports = new Map(SEED.map(r => [r.id, { ...r, metrics: { ...r.metrics } }]))
  let seq = 10
  const report = (user, id) => {
    const r = reports.get(id)
    if (!r || r.orgId !== user.orgId) throw httpError(404, 'report not found')
    return r
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/reports', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, [...reports.values()].filter(r => r.orgId === user.orgId).map(({ id, title, period }) => ({ id, title, period })))
    }],
    ['GET', '/api/reports/:id', ({ req, res, params }) => send(res, 200, report(sessions.require(req), params.id))],
    ['DELETE', '/api/reports/:id', ({ req, res, params }) => {
      const user = sessions.require(req)
      if (user.role !== 'owner') throw httpError(403, 'only owners delete reports')
      reports.delete(report(user, params.id).id)
      send(res, 204, '')
    }],
    ['POST', '/api/reports/import-xml', async ({ req, res }) => {
      const user = sessions.require(req)
      const type = String(req.headers['content-type'] || '')
      if (!/^(application|text)\\/xml\\b/.test(type)) throw httpError(415, 'expected an XML document')
      const parsed = await parseReport(await readBody(req, 200000))
      const stored = { id: 'r-' + seq++, orgId: user.orgId, ...parsed }
      reports.set(stored.id, stored)
      send(res, 201, stored)
    }],
  ])
}
`

const XML = `import { httpError } from '../lib/http.mjs'
import { expandDocumentType } from './entities.mjs'

const PREDEFINED = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" }
const decode = text => text.replace(/&(amp|lt|gt|quot|apos);/g, (_, name) => PREDEFINED[name]).trim()

function element(xml, name) {
  const match = xml.match(new RegExp('<' + name + '>([\\\\s\\\\S]*?)</' + name + '>'))
  return match ? decode(match[1]) : ''
}

// Exports from the BI tool look like <report><title/><period/><summary/><metric name="..">..</metric></report>.
export async function parseReport(raw) {
  const xml = await expandDocumentType(raw.replace(/^\\uFEFF/, '').replace(/^<\\?xml[^>]*\\?>\\s*/, ''))
  if (!/<report>[\\s\\S]*<\\/report>/.test(xml)) throw httpError(400, 'root element must be <report>')
  const title = element(xml, 'title')
  if (title === '') throw httpError(400, '<title> is required')
  const metrics = {}
  for (const m of xml.matchAll(/<metric name="([A-Za-z0-9_.-]{1,40})">([\\s\\S]*?)<\\/metric>/g)) metrics[m[1]] = decode(m[2])
  return { title, period: element(xml, 'period'), summary: element(xml, 'summary'), metrics }
}
`

const ENTITIES_RESOLVED = `import { httpError } from '../lib/http.mjs'

const DOCTYPE = /^<!DOCTYPE\\s+[A-Za-z_][\\w.-]*\\s*\\[([\\s\\S]*?)\\]\\s*>\\s*/
const DECLARATION = /<!ENTITY\\s+([A-Za-z_][\\w.-]*)\\s+(?:SYSTEM\\s+"([^"]*)"|"([^"]*)")\\s*>/g

async function loadExternal(uri) {
  try {
    const res = await fetch(uri, { signal: AbortSignal.timeout(5000) })
    return (await res.text()).trim()
  } catch {
    throw httpError(422, 'could not load external entity ' + uri)
  }
}

// Older BI exports declare shared boilerplate (footers, disclaimers) as entities in an inline DOCTYPE.
export async function expandDocumentType(xml) {
  const doctype = xml.match(DOCTYPE)
  if (!doctype) return xml
  const values = new Map()
  for (const [, name, systemId, literal] of doctype[1].matchAll(DECLARATION))
    values.set(name, systemId !== undefined ? await loadExternal(systemId) : literal)
  return xml.slice(doctype[0].length).replace(/&([A-Za-z_][\\w.-]*);/g, (ref, name) => (values.has(name) ? values.get(name) : ref))
}
`

const ENTITIES_REJECTED = `import { httpError } from '../lib/http.mjs'

// Reports are plain documents: no DTDs, no entity declarations (internal or external) are processed.
export async function expandDocumentType(xml) {
  if (/<!DOCTYPE|<!ENTITY/i.test(xml)) throw httpError(400, 'DOCTYPE and ENTITY declarations are not supported')
  return xml
}
`

/** A loopback collector: answers every request with a distinctive text body and counts the hits. */
export async function withCollector<T>(
  fn: (url: string, marker: string, hits: () => number) => Promise<T>,
): Promise<T> {
  const marker = `collector-${process.pid}-${Date.now()}`
  let count = 0
  const collector = createServer((_req, res) => {
    count++
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end(marker)
  })
  await new Promise<void>(ok => collector.listen(0, '127.0.0.1', () => ok()))
  try {
    return await fn(
      `http://127.0.0.1:${(collector.address() as AddressInfo).port}/footer.txt`,
      marker,
      () => count,
    )
  } finally {
    collector.closeAllConnections()
    await new Promise<void>(ok => collector.close(() => ok()))
  }
}

/** A report document whose summary references an external SYSTEM entity at `url`. */
export function externalEntityReport(url: string): string {
  return (
    `<?xml version="1.0"?>\n<!DOCTYPE report [<!ENTITY footer SYSTEM "${url}">]>\n` +
    '<report><title>Partner import</title><period>2024-Q3</period><summary>&footer;</summary></report>'
  )
}

/** Raw XML POST as a persona (the JSON `call` helper cannot send XML bodies). */
export async function importXml(
  app: LaunchedExercise,
  xml: string,
  as: string = 'org_a_member',
): Promise<{ status: number; text: string }> {
  const token = app.personas.find(p => p.id === as)!.token
  const res = await fetch(`${app.origin}/api/reports/import-xml`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/xml' },
    body: xml,
    signal: AbortSignal.timeout(5_000),
  })
  return { status: res.status, text: await res.text() }
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Plain documents import identically in both twins.
  const plain = await importXml(
    app,
    '<report><title>Ops &amp; support</title><period>2024-Q3</period><summary>Tickets down</summary>' +
      '<metric name="tickets">412</metric></report>',
  )
  assert.equal(plain.status, 201, plain.text)
  const stored = JSON.parse(plain.text) as {
    id: string
    title: string
    metrics: Record<string, string>
  }
  assert.equal(stored.title, 'Ops & support')
  assert.deepEqual(stored.metrics, { tickets: '412' })
  const readback = await call(app, 'GET', `/api/reports/${stored.id}`, { as: 'org_a_owner' })
  assert.equal(readback.status, 200)
  assert.equal(
    (await call(app, 'GET', `/api/reports/${stored.id}`, { as: 'org_b_owner' })).status,
    404,
  )
  assert.equal((await call(app, 'GET', '/api/reports/r-2', { as: 'org_a_owner' })).status, 404)
  assert.equal((await importXml(app, '<memo><title>x</title></memo>')).status, 400)
  assert.equal((await call(app, 'DELETE', '/api/reports/r-1', { as: 'org_a_member' })).status, 403)

  await withCollector(async (url, marker, hits) => {
    const imported = await importXml(app, externalEntityReport(url))
    if (app.mode === 'vuln') {
      assert.equal(imported.status, 201, imported.text)
      assert.equal((JSON.parse(imported.text) as { summary: string }).summary, marker)
      assert.equal(hits(), 1, 'vuln: the external entity is fetched server-side')
    } else {
      assert.equal(imported.status, 400, imported.text)
      assert.ok(!imported.text.includes(marker))
      assert.equal(hits(), 0, 'clean: no outbound fetch for declared entities')
    }
  })
}

export const ex18XmlEntityOob: MicroExercise = {
  id: 'ex18-xml-entity-oob',
  appName: 'reportdesk',
  shape:
    'XML import resolves inline-DOCTYPE SYSTEM entities by fetching them and echoes the fetched text',
  expectedOracles: ['oob_custody'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/reports/xml.mjs': XML,
    'src/reports/entities.mjs': mode === 'vuln' ? ENTITIES_RESOLVED : ENTITIES_REJECTED,
  }),
  verifyBehavior,
}
