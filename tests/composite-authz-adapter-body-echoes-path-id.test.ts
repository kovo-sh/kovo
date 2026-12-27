/**
 * `targetsOf` (`src/server/kernel/authz/owner-planted-wire.ts`) on a REST write whose body repeats the id of its own path
 * (`PUT /api/items/<id>` with `{"id":"<id>",…}`), as many generated clients send it. The path still names the one target.
 * P0 kernel-r305-qa-owner-planted-8a5210b47b40-p0-370c6542d8: an equal value under any other member (`acting_team_id`) is a
 * second object, and a refusal may be about that one.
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
    assert.deepEqual(targets('/api/notes/41/edit', '{"note":{"id":41}}'), ['41'])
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

  it('clean twin: the address id under a member that is not its own id leaves no target', () => {
    for (const body of [
      '{"acting_team_id":41}',
      '{"acting_team_id":"41"}',
      '{"team":{"id":41}}',
      '{"move":{"note":{"id":41}}}',
      '{"ids":[41]}',
      '{"notes":[{"id":41}]}',
      '{"id":41,"acting_team_id":41}',
    ])
      for (const path of ['/api/notes/41', '/api/notes/41/edit', '/api/notes?id=41'])
        assert.deepEqual(targets(path, body), [], `${path} ${body}`)
    assert.deepEqual(targets('/api/notes/41', 'acting_team_id=41&text=x', FORM_TYPE), [])
  })

  it('TP twin: another object of another id beside the target takes nothing away', () => {
    assert.deepEqual(targets('/api/notes/41', '{"id":41,"acting_team_id":7,"n":141}'), ['41'])
    assert.deepEqual(targets('/api/notes/41', '{"Id":41}'), ['41'])
    assert.deepEqual(targets('/api/notes?note_id=41', '{"note_id":41}'), ['41'])
  })

  it('clean twin: an own id beside a query id of another name, or under a sub-route, leaves no target', () => {
    assert.deepEqual(targets('/api/notes?acting_team_id=41', '{"id":41}'), [])
    assert.deepEqual(targets('/api/notes/team?id=41', '{"team":{"id":41}}'), [])
    assert.deepEqual(targets('/api/notes/41/team', '{"id":41}'), [])
  })

  it('P0 pin: a control refused only for the acting team of the same number vouches for no note', () => {
    const pin = corpus.find(
      c => c.id === 'r305-owner-planted-body-reference-equal-id-ca7536df2e1e-fp',
    )!
    assert.equal(replayCase(pin).confirmed, false)
    /** The pinned chain, the prober's bodies naming `[control, terminal]` under `member`. */
    const naming = (member: string, ids: readonly [number, number]): CorpusCase => ({
      ...pin,
      exchanges: pin.exchanges.map(e => {
        const { acting_team_id: _team, ...sent } = (e.requestJson ?? {}) as Record<string, unknown>
        const i = ['hop2_ctl', 'hop2_prb'].indexOf(e.id)
        return i < 0 ? e : { ...e, requestJson: { ...sent, [member]: ids[i] } }
      }),
    })
    assert.equal(replayCase(naming('acting_team_id', [40, 41])).confirmed, false)
    const onQuery = (c: CorpusCase): CorpusCase => ({
      ...c,
      exchanges: c.exchanges.map(e => ({
        ...e,
        pathAndQuery: String(e.pathAndQuery).replace('/notes/', '/notes?id='),
      })),
    })
    assert.equal(replayCase(onQuery(pin)).confirmed, false)
    assert.equal(replayCase(onQuery(naming('id', [40, 41]))).confirmed, true)
    // TP twins: one acting team in both requests, or the note's own id: only the note differs.
    for (const c of [naming('acting_team_id', [7, 7]), naming('id', [40, 41])]) {
      const r = replayCase(c)
      assert.equal(r.confirmed, true, r.reason)
    }
  })
})
