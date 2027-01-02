/**
 * `routeFunctionOf` names a function handed over with a route only when nothing else in that argument list could be the
 * one that answers, an argument the code graph could not resolve included. Real graph build over a temp dir.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { buildCodeGraph, routeFunctionOf } from '../src/server/discovery/code-graph/index.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'

/** What stands around the route calls; `guard` is on line 1, `list` on line 2. */
const HEAD = [
  'function guard(req, res, next) { next() }',
  'function list(req, res) { res.json([]) }',
  'const wrapped = wrapper(async (req, res) => { res.json([]) })',
]

/** The line `routeFunctionOf` names for each route call, anchored on that call (`null`: no function). */
async function namedLines(calls: readonly string[]): Promise<(number | null)[]> {
  const root = mkdtempSync(join(tmpdir(), 'kovo-route-function-'))
  try {
    const repo = join(root, 'repo')
    mkdirSync(repo)
    calls.forEach((call, i) =>
      writeFileSync(join(repo, `app${i}.mjs`), `${[...HEAD, call].join('\n')}\n`),
    )
    const db = join(root, 'graph.sqlite')
    await buildCodeGraph(repo, db, null, UNRECORDED_TURN0)
    const read = (path: string): string => readFileSync(join(repo, path), 'utf8')
    return calls.map((_, i) => {
      const anchors = [`app${i}.mjs:${HEAD.length + 1}`]
      return routeFunctionOf(db, read, { method: 'GET', template: '/items', anchors })?.line ?? null
    })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

test('an argument the graph could not resolve leaves the route without a function', async () => {
  const calls = [
    "router.get('/items', guard, wrapped)",
    "router.get('/items', wrapped, guard)",
    "router.get('/items', guard, items.unknown)",
    "router.get('/items', guard, wrapper(wrapped))",
    "router.get('/items', guard, makeHandler())",
    "router.get('/items', guard, handlers['list'])",
    "router.get('/items', chain(guard, wrapped))",
    "router.get('/items', chain(guard), wrapped)",
    "router.get('/items', (req, res, next) => { log(')'); next() }, wrapped)",
    "router.route('/items', get(guard).post(wrapped))",
    "router.route('/items', post(wrapped).get(guard))",
  ]
  const named = await namedLines(calls)
  assert.deepEqual(
    calls.filter((_, i) => named[i] !== null),
    [],
  )
})

test('wrappers, receivers and plain data beside the one function leave it certain', async () => {
  const calls = [
    "router.get('/items', list)",
    "router.get('/items', wrapper(list))",
    "router.get('/items', limit(60)(list), 'a, (b', 5)",
    "router.get(base, '/items', list, { name: 'items' })",
    "router.get('/items', wrapper((req, res) => { res.json([')', req.id]) }), { 'max': 5 })",
  ]
  assert.deepEqual(await namedLines(calls), [2, 2, 2, 2, 4])
})
