/**
 * Rung-1 (<5s, no network, no LLM): a wire refutation of an object named in the query or the body speaks for that object
 * alone. `GET /api/doc?id=1` being public closes no post about `?id=2` or about `/api/doc` as a whole, while a post naming
 * `?id=1`, or an operation whose request names nothing, stays `refuted_on_wire`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { SealedEffectSource } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  ORIGIN,
  boardOf,
  post,
  postedLeads,
  publicObject,
  vetoesOf,
} from './helpers/wire-veto-intake.ts'

const CLAIM = ['No role check (post-1).']
const REFUTED = 'refuted_on_wire'

/** One post beside a refuted request, from a selector veto and from a refused lead alike. */
function decide(path: string, over: Partial<KisFact>, method: string, posted: string) {
  const refuted = publicObject(path, { method, ...over })
  const boardLeads = [post(`${method} ${posted.split('?')[0]}`, posted)]
  const wireVetoes = vetoesOf(refuted)
  assert.equal(wireVetoes.length, 1)
  const [byVeto] = boardOf({ wireVetoes, boardLeads })
  assert.deepEqual(boardOf({ boardLeads }, [refuted]), [byVeto])
  return byVeto
}

test('a query-named public object closes only the post that states the same query', () => {
  const doc = (posted: string, over: Partial<KisFact> = { query: { id: '1' } }) =>
    decide('/api/doc', over, 'GET', posted)
  // TP twin: another object, or the route as a whole, is still argued from source.
  for (const posted of ['/api/doc?id=2', '/api/doc?id={id}', '/api/doc', '/api/doc?id=1&id=2'])
    assert.deepEqual(doc(posted), CLAIM, posted)
  // Clean twin: the public object itself never comes back.
  assert.equal(doc('/api/doc?id=1'), REFUTED)
  const scoped = { query: { id: '1', view: 'full' } }
  assert.equal(doc('/api/doc?view=full&id=1', scoped), REFUTED)
  assert.deepEqual(doc('/api/doc?view=full', scoped), CLAIM)
  const repeated = {
    queryPairs: [
      ['id', '1'],
      ['id', '2'],
    ],
  } as const
  assert.equal(doc('/api/doc?id=1&id=2', repeated), REFUTED)
  assert.deepEqual(doc('/api/doc?id=2', repeated), CLAIM)
})

test('a query filter is never assumed: it closes the post that states it, and leaves the bare route open', () => {
  const list = (posted: string) => decide('/api/catalog', { query: { page: '1' } }, 'GET', posted)
  assert.equal(list('/api/catalog?page=1'), REFUTED)
  assert.deepEqual(list('/api/catalog'), CLAIM)
  // The bare route refuted beside it closes the bare post again.
  const wireVetoes = vetoesOf(
    publicObject('/api/catalog', { query: { page: '1' } }),
    publicObject('/api/catalog'),
  )
  const boardLeads = [post('GET /api/catalog', '/api/catalog')]
  assert.deepEqual(boardOf({ wireVetoes, boardLeads }), [REFUTED])
})

test('an id on the path names the object: other arguments reopen a post only by contradicting it', () => {
  const doc = (posted: string) => decide('/api/docs/1', { query: { view: 'full' } }, 'GET', posted)
  for (const posted of ['/api/docs/1', '/api/docs/1?view=full', '/api/docs/1?lang=en'])
    assert.equal(doc(posted), REFUTED, posted)
  assert.deepEqual(doc('/api/docs/1?view=audit'), CLAIM)
  const patched = { requestBody: { title: 'New' } }
  assert.equal(decide('/api/docs/1', patched, 'PATCH', '/api/docs/1'), REFUTED)
})

test('an id with no numeric shape is still the object: by its own shape, or as a parameter of the declared route', () => {
  const refuted = (path: string, templates: readonly string[]) =>
    boardOf({
      wireVetoes: vetoesOf(publicObject(path, { method: 'PATCH', requestBody: { title: 'New' } })),
      boardLeads: [post(`PATCH ${path}`, path)],
      routes: templates.map(pathTemplate => ({ origin: ORIGIN, method: 'PATCH', pathTemplate })),
    })
  assert.deepEqual(refuted('/api/docs/doc-41', []), [REFUTED])
  assert.deepEqual(refuted('/api/teams/acme', ['/api/teams/{slug}']), [REFUTED])
  // TP twin: every segment of the declared route is literal, so only the body names the object.
  assert.deepEqual(refuted('/api/teams/rename', ['/api/teams/rename', '/api/teams/{slug}']), [
    CLAIM,
  ])
})

test('a body-named write that changed no row closes no post; a write naming nothing does', () => {
  // SYNTHETIC: a DB sensor that bracketed the write cleanly and saw it change no row.
  const noop: SealedEffectSource = {
    runId: 'run',
    port: {
      kind: 'bound',
      effectForProbe: (_run, probeExchangeId) => ({
        kind: 'db_row_noop',
        probeExchangeId,
        plane: 'db_row',
        custody: 'bracketed_clean',
        captureIntegrity: 'complete',
        attestationSha256: 'b'.repeat(64),
      }),
    },
  }
  const MINT = 'kovo_rb_0123456789abcdef'
  const write = (requestBody: unknown, requestHeaders: Record<string, string> = {}) => {
    const path = '/api/doc/archive'
    const attempt = publicObject(path, { method: 'POST', requestBody, requestHeaders })
    const [probe] = attempt.facts
    const claims = { ...attempt.claims, readbackMarker: MINT, transcript: ['p'] }
    const lead = { ...attempt, facts: [probe!], claims }
    return boardOf({ boardLeads: [post(`POST ${path}`, path)] }, [lead], noop)
  }
  const form = { 'content-type': 'application/x-www-form-urlencoded' }
  assert.deepEqual(write({ id: 1 }), [CLAIM])
  assert.deepEqual(write('id=1', form), [CLAIM])
  assert.deepEqual(write([1]), [CLAIM])
  assert.deepEqual(write('<doc>1</doc>'), [CLAIM])
  // Clean twin: no body, an empty one, or one holding only the host's own mint names no object.
  for (const body of [undefined, '', {}, '{}', { label: MINT }])
    assert.deepEqual(write(body), [REFUTED], JSON.stringify(body))
  assert.deepEqual(write(`label=${MINT}`, form), [REFUTED])
})

test('the query a worker posts survives the board and the store', async t => {
  const { boardLeads } = await postedLeads(t, ['GET /api/doc?id=1', 'GET /api/doc?id=2'])
  assert.equal(boardLeads.length, 2)
  const wireVetoes = vetoesOf(publicObject('/api/doc', { query: { id: '1' } }))
  const [published, secret] = boardLeads
  assert.deepEqual(boardOf({ wireVetoes, boardLeads: [published!] }), [REFUTED])
  assert.deepEqual(boardOf({ wireVetoes, boardLeads: [secret!] }), [['No role check.']])
})
