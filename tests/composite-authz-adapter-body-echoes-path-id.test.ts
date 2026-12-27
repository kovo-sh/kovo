/**
 * `targetsOf` (`src/server/kernel/authz/owner-planted-wire.ts`) on a REST write whose body repeats the id of its own path
 * (`PUT /api/items/<id>` with `{"id":"<id>",…}`), as many generated clients send it. The path still names the one target.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { askedBy, targetsOf, type Entry } from '../src/server/kernel/authz/owner-planted-wire.ts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const WRITE = corpus.find(c => c.id === 'aks-w1d-part2-composite-owner-planted-write-tp')!
type Ex = CorpusCase['exchanges'][number]
const exOf = (id: string): Ex => WRITE.exchanges.find(e => e.id === id)!
const lastSegment = (e: Ex): string => String(e.pathAndQuery).split('/').at(-1)!
const [OWN, SIBLING] = [lastSegment(exOf('hop2_prb')), lastSegment(exOf('hop2_ctl'))]
const SENT = exOf('hop2_prb').requestJson as Record<string, unknown>

const patched = (over: Readonly<Record<string, Partial<Ex>>>): CorpusCase => ({
  ...WRITE,
  exchanges: WRITE.exchanges.map(e => ({ ...e, ...over[e.id] })),
})
/** The write chain with each of the prober's bodies repeating the id its own path names. */
const echoed = (over: Readonly<Record<string, Partial<Ex>>> = {}): CorpusCase =>
  patched({
    hop2_ctl: { requestJson: { id: SIBLING, ...SENT } },
    hop2_prb: { requestJson: { id: OWN, ...SENT }, ...over.hop2_prb },
    ...(over.hop2_rb ? { hop2_rb: over.hop2_rb } : {}),
  })

const JSON_TYPE = 'application/json'
const FORM_TYPE = 'application/x-www-form-urlencoded'
const targets = (
  path: string,
  requestBody: string,
  type = JSON_TYPE,
  id = '41',
): readonly string[] => {
  const step = { id: 'w', arm: 'probe', method: 'PUT', route: path, status: 200, requestBody }
  const requestHeaders = { 'content-type': type }
  const asked = askedBy({
    exchangeId: 'w',
    step: { ...step, requestHeaders },
  } as unknown as Entry)
  assert.ok(asked, `${path} decodes`)
  return targetsOf(asked, [id])
}

describe('a REST write whose body repeats the id of its own path', () => {
  it('TP twin: confirms the write with and without the echo', () => {
    for (const c of [WRITE, echoed()]) {
      const r = replayCase(c)
      assert.equal(r.confirmed, true, r.reason)
    }
  })

  it('clean twin: rejects the echoed write when the app refuses it, or the owner reads their own text back', () => {
    const denied = { status: 403, body: '{"error":"forbidden"}' }
    const unchanged = { body: exOf('hop1_ex').body }
    assert.equal(replayCase(echoed({ hop2_rb: unchanged })).confirmed, false, 'unchanged')
    assert.equal(
      replayCase(echoed({ hop2_prb: denied, hop2_rb: unchanged })).confirmed,
      false,
      'denied',
    )
  })

  it('clean twin: rejects a write that names the object in its body alone', () => {
    const at = { pathAndQuery: '/api/belege' }
    const c = patched({
      hop2_ctl: { ...at, requestJson: { id: SIBLING, ...SENT } },
      hop2_prb: { ...at, requestJson: { id: OWN, ...SENT } },
    })
    assert.equal(replayCase(c).confirmed, false)
  })

  it('TP twin: the path or query id stays the target beside a JSON or a form echo', () => {
    assert.deepEqual(targets('/api/notes/41', '{"text":"x"}'), ['41'])
    assert.deepEqual(targets('/api/notes/41', '{"id":41,"text":"x"}'), ['41'])
    assert.deepEqual(targets('/api/notes/41', '{"note":{"id":"41"},"text":"x"}'), ['41'])
    assert.deepEqual(targets('/api/notes/41/edit', '{"id":41}'), ['41'])
    assert.deepEqual(targets('/api/notes/41', 'id=41&text=x', FORM_TYPE), ['41'])
    assert.deepEqual(targets('/api/notes?id=41', '{"id":41}'), ['41'])
  })

  it('clean twin: a body id is no target, nor is a parent or a doubled address id, echoed or not', () => {
    for (const body of ['{"text":"x"}', '{"id":41}']) {
      assert.deepEqual(targets('/api/notes', body), [], body)
      assert.deepEqual(targets('/api/notes/7', body), [], body)
      assert.deepEqual(targets('/api/folders/41/notes/7', body), [], body)
      assert.deepEqual(targets('/api/folders/41/notes/41', body), [], body)
      assert.deepEqual(targets('/api/notes/41?parent=41', body), [], body)
    }
  })
})
