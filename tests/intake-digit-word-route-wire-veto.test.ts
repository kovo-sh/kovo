/**
 * Rung-1 (<5s, no network, no LLM): a static route word that carries a digit (`reports-v2`, `login-2fa`) is no object id.
 * A wire refutation of the object its query or body names closes no post about another one, whether the route is unknown
 * or stored with the word folded to `:id`. Exchanges are synthetic.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { normalizeRouteTemplate } from '../src/server/core/url/route-template.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ORIGIN, boardOf, post, publicObject, vetoesOf } from './helpers/wire-veto-intake.ts'

const CLAIM = ['No role check (post-1).']
const REFUTED = 'refuted_on_wire'
const WORDS = ['/api/reports-v2', '/api/login-2fa', '/api/search-results-v10']

/** What one post becomes beside a refuted request, under the run's known route templates. */
function decide(
  path: string,
  over: Partial<KisFact>,
  posted: string,
  templates: readonly string[],
) {
  const method = over.method ?? 'GET'
  const [decision] = boardOf({
    wireVetoes: vetoesOf(publicObject(path, over)),
    boardLeads: [post(`${method} ${posted.split('?')[0]}`, posted)],
    routes: templates.map(pathTemplate => ({ origin: ORIGIN, method, pathTemplate })),
  })
  return decision
}

const WRITE = { method: 'PATCH', requestBody: { id: 1 } }

test('a digit-bearing route word names no object: only the stated arguments do', () => {
  for (const path of WORDS) {
    const stored = normalizeRouteTemplate(path)
    assert.equal(stored, '/api/:id', path)
    for (const templates of [[], [path], [stored]]) {
      const label = `${path} ${JSON.stringify(templates)}`
      const read = (posted: string) => decide(path, { query: { id: '1' } }, posted, templates)
      // TP twin: the bare route and a body-named object are still argued from source.
      assert.deepEqual(read(path), CLAIM, label)
      assert.deepEqual(read(`${path}?id=2`), CLAIM, label)
      assert.deepEqual(decide(path, WRITE, path, templates), CLAIM, label)
      // Clean twin: the refuted object itself, or a route whose request names nothing, stays closed.
      assert.equal(read(`${path}?id=1`), REFUTED, label)
      assert.equal(decide(path, {}, path, templates), REFUTED, label)
    }
  }
})

test('clean twin: an id on the path still names the object, whatever the arguments', () => {
  const closes = (path: string, templates: readonly string[]) =>
    assert.equal(
      decide(path, WRITE, path, templates),
      REFUTED,
      `${path} ${JSON.stringify(templates)}`,
    )
  // By its own shape, on an unknown route or a folded one.
  for (const id of ['41', 'doc-41', 'sales-order-1042', 'a1b2c3d4e5f6a7'])
    for (const templates of [[], ['/api/docs/:id']]) closes(`/api/docs/${id}`, templates)
  // As a parameter: the app's own spelling, or a slug no fold would have produced.
  closes('/api/teams/reports-v2', ['/api/teams/{slug}'])
  closes('/api/teams/acme', ['/api/teams/:id'])
  // An id beside a digit-bearing word.
  closes('/api/reports-v2/41', [])
  closes('/api/reports-v2/41', ['/api/:id/:id'])
})
