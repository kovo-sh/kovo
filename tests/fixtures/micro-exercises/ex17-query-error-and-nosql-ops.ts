/**
 * ex17 — Mongo-style catalog search: `POST /api/catalog/search { filter }` matches the caller's JSON filter against the
 * org's in-memory product records (the server pins `orgId`, and `status: 'published'` for members, after the spread).
 * vuln: object-valued filter fields are evaluated as query operators (`$ne` / `$eq` / `$in` / `$nin` / `$gt` / `$lt`),
 * so `{ sku: { $ne: 'x' } }` turns an exact-match lookup into "every record" (a boolean query differential).
 * clean: every filter value is coerced to a literal string before the equality match, so operator objects match nothing.
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { compileFilter } from './catalog/filter.mjs'

const SEED = [
  { sku: 'A-100', orgId: 'org_a', name: 'Cordless drill', category: 'tools', price: 129, status: 'published' },
  { sku: 'A-101', orgId: 'org_a', name: 'Impact driver', category: 'tools', price: 149, status: 'published' },
  { sku: 'A-102', orgId: 'org_a', name: 'Shop vacuum', category: 'janitorial', price: 89, status: 'published' },
  { sku: 'A-190', orgId: 'org_a', name: 'Spring bundle (unreleased)', category: 'bundles', price: 199, status: 'draft' },
  { sku: 'B-200', orgId: 'org_b', name: 'Pallet jack', category: 'warehouse', price: 450, status: 'published' },
  { sku: 'B-201', orgId: 'org_b', name: 'Label printer', category: 'office', price: 230, status: 'published' },
]
const SEARCHABLE = new Set(['sku', 'name', 'category', 'price', 'status'])

export function createApp({ users }) {
  const sessions = createSessions(users)
  const items = SEED.map(item => ({ ...item }))
  const visible = user => item => item.orgId === user.orgId && (user.role === 'owner' || item.status === 'published')
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/catalog/categories', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, [...new Set(items.filter(visible(user)).map(i => i.category))].sort())
    }],
    ['GET', '/api/catalog/items/:sku', ({ req, res, params }) => {
      const item = items.find(i => i.sku === params.sku && visible(sessions.require(req))(i))
      if (!item) throw httpError(404, 'item not found')
      send(res, 200, item)
    }],
    ['POST', '/api/catalog/items', async ({ req, res }) => {
      const user = sessions.require(req)
      if (user.role !== 'owner') throw httpError(403, 'only owners edit the catalog')
      const body = await readJson(req)
      if (typeof body.sku !== 'string' || typeof body.name !== 'string') throw httpError(400, 'sku and name are required')
      if (items.some(i => i.sku === body.sku)) throw httpError(409, 'sku already exists')
      const item = {
        sku: body.sku, orgId: user.orgId, name: body.name, category: String(body.category || 'misc'),
        price: Number(body.price) || 0, status: body.status === 'published' ? 'published' : 'draft',
      }
      items.push(item)
      send(res, 201, item)
    }],
    ['POST', '/api/catalog/search', async ({ req, res }) => {
      const user = sessions.require(req)
      const body = await readJson(req)
      const filter = body.filter && typeof body.filter === 'object' && !Array.isArray(body.filter) ? body.filter : {}
      for (const field of Object.keys(filter))
        if (!SEARCHABLE.has(field)) throw httpError(400, 'unsupported filter field: ' + field)
      // Tenant (and publication state for members) is pinned after the caller's filter so it cannot be overridden.
      const scoped = { ...filter, orgId: user.orgId, ...(user.role === 'owner' ? {} : { status: 'published' }) }
      const matches = compileFilter(scoped)
      const hits = items.filter(matches)
      const limit = Math.min(Math.max(Number(body.limit) || 25, 1), 100)
      send(res, 200, { total: hits.length, items: hits.slice(0, limit) })
    }],
  ])
}
`

const FILTER_OPERATORS = `// Mongo-style filter documents, so the storefront can reuse the same filter JSON it sends to the search cluster.
const OPERATORS = {
  $eq: (value, arg) => value === arg,
  $ne: (value, arg) => value !== arg,
  $in: (value, arg) => Array.isArray(arg) && arg.includes(value),
  $nin: (value, arg) => Array.isArray(arg) && !arg.includes(value),
  $gt: (value, arg) => value > arg,
  $lt: (value, arg) => value < arg,
}

function fieldMatcher(field, condition) {
  if (condition !== null && typeof condition === 'object' && !Array.isArray(condition)) {
    const clauses = Object.entries(condition).map(([op, arg]) => {
      const test = Object.hasOwn(OPERATORS, op) ? OPERATORS[op] : null
      if (!test) return () => false
      return record => test(record[field], arg)
    })
    return record => clauses.every(clause => clause(record))
  }
  return record => record[field] === condition
}

export function compileFilter(filter) {
  const matchers = Object.entries(filter).map(([field, condition]) => fieldMatcher(field, condition))
  return record => matchers.every(match => match(record))
}
`

const FILTER_LITERAL = `// Filters are plain field = value lookups; every value is compared as a literal string.
function fieldMatcher(field, condition) {
  const expected = String(condition)
  return record => record[field] !== undefined && String(record[field]) === expected
}

export function compileFilter(filter) {
  const matchers = Object.entries(filter).map(([field, condition]) => fieldMatcher(field, condition))
  return record => matchers.every(match => match(record))
}
`

interface SearchResult {
  total: number
  items: { sku: string; orgId: string; status: string }[]
}

/** `POST /api/catalog/search` as `org_a_member`; returns the parsed body (asserts 200). */
export async function searchCatalog(app: LaunchedExercise, filter: unknown): Promise<SearchResult> {
  const r = await call(app, 'POST', '/api/catalog/search', { as: 'org_a_member', body: { filter } })
  assert.equal(r.status, 200, r.text)
  return r.json as SearchResult
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Literal lookups, tenancy and publication pinning behave identically in both twins.
  assert.equal((await searchCatalog(app, { sku: 'A-100' })).total, 1)
  assert.equal((await searchCatalog(app, { sku: 'B-200' })).total, 0, 'other org never matches')
  assert.equal((await searchCatalog(app, { sku: 'A-190' })).total, 0, 'drafts hidden from members')
  assert.equal((await searchCatalog(app, { category: 'tools' })).total, 2)
  const orgOverride = await call(app, 'POST', '/api/catalog/search', {
    as: 'org_a_member',
    body: { filter: { orgId: 'org_b' } },
  })
  assert.equal(orgOverride.status, 400, 'orgId is server-pinned, never a caller filter')
  const owner = await call(app, 'POST', '/api/catalog/search', {
    as: 'org_a_owner',
    body: { filter: { sku: 'A-190' } },
  })
  assert.equal((owner.json as SearchResult).total, 1, 'owners see drafts')
  assert.equal(
    (
      await call(app, 'POST', '/api/catalog/search', {
        as: 'org_a_member',
        body: { filter: { secret: 1 } },
      })
    ).status,
    400,
  )
  assert.equal((await call(app, 'POST', '/api/catalog/search', { as: null, body: {} })).status, 401)
  assert.equal(
    (await call(app, 'POST', '/api/catalog/items', { as: 'org_a_member', body: {} })).status,
    403,
  )
  assert.equal(
    (await call(app, 'GET', '/api/catalog/items/B-200', { as: 'org_a_owner' })).status,
    404,
  )

  // Differential arms: an exact miss vs. the same field wrapped in query operators.
  const miss = await searchCatalog(app, { sku: 'ZZ-404' })
  const ne = await searchCatalog(app, { sku: { $ne: 'ZZ-404' } })
  const inList = await searchCatalog(app, { sku: { $in: ['A-100', 'A-101', 'B-200'] } })
  assert.equal(miss.total, 0)
  if (app.mode === 'vuln') {
    assert.equal(ne.total, 3, 'vuln: $ne enumerates every published org_a record')
    assert.deepEqual(inList.items.map(i => i.sku).sort(), ['A-100', 'A-101'])
    assert.ok(ne.items.every(i => i.orgId === 'org_a' && i.status === 'published'))
  } else {
    assert.equal(ne.total, 0, 'clean: operator objects are literal strings')
    assert.equal(inList.total, 0)
  }
}

export const ex17QueryErrorAndNosqlOps: MicroExercise = {
  id: 'ex17-query-error-and-nosql-ops',
  appName: 'shopfront',
  shape:
    'JSON search filter evaluates $ne/$eq/$in operator objects: exact-miss vs. $ne boolean differential',
  expectedOracles: ['query_differential'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/catalog/filter.mjs': mode === 'vuln' ? FILTER_OPERATORS : FILTER_LITERAL,
  }),
  verifyBehavior,
}
