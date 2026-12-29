/**
 * @kernel
 * R3-05 review of `transcriptWriteHeld`: an accepted later write ends the window only when it names the credited record.
 * A child of another record that reuses the target's id, a new row in the target's collection, and the probe's own create
 * run again each name another record, so a value dropped beside them still rejects. Synthetic apps only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CausalSealerPin } from '../scripts/lib/clean-twin-noise-lane.mts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { transcriptWriteHeld } from '../src/server/kernel/support/write-held.ts'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const send = (method: string, pathAndQuery: string, answer: unknown, body?: unknown): Raw => ({
  method,
  pathAndQuery,
  requestHeaders: { 'content-type': 'application/json', cookie: 'sid=owner' },
  ...(body === undefined ? {} : { requestBody: JSON.stringify(body) }),
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(answer),
})
/** before, probe, readback, then `later`. */
function held(targetId: string, round: readonly [Raw, Raw, Raw], ...later: readonly Raw[]) {
  const facts = buildEvidenceFactGraph({
    exchanges: [...round, ...later].map((r, i) => ({
      origin: 'https://app-a.example.test',
      ...r,
      exchangeId: `x${i}`,
      seq: i + 1,
      sentOrder: 10 * i + 1,
      doneOrder: 10 * i + 5,
    })),
  }).exchanges
  return transcriptWriteHeld({
    exchanges: facts,
    before: facts[0]!,
    probe: facts[1]!,
    readback: facts[2]!,
    targetId,
    controls: [],
    stillShown: f => (f.responseBody ?? '').includes('mark'),
  })
}

describe('an item written below a list readback', () => {
  const list = (name: string) => send('GET', '/api/clients', { items: [{ id: '12', name }] })
  const edit = send('PUT', '/api/clients/12', { ok: true }, { name: 'mark' })
  const round = [list('old'), edit, list('mark')] as const
  const after = (method: string, path: string) =>
    held('12', round, send(method, path, { ok: true }, { note: 'x' }), list('old'))

  test('TP twin: a write to the item, below it, or replacing the whole list ends the window', () => {
    assert.equal(after('PATCH', '/api/clients/12'), true)
    assert.equal(after('POST', '/api/clients/12/reset'), true)
    assert.equal(after('PUT', '/api/clients'), true)
  })
  test('FP: a child of another record that reuses the id explains nothing', () => {
    for (const method of ['POST', 'PATCH', 'DELETE'])
      assert.equal(after(method, '/api/clients/7/notes/12'), false, method)
  })
  test('FP: a new row in the collection explains nothing', () => {
    assert.equal(after('POST', '/api/clients'), false)
  })
  test('TP twin: below a parent readback, the item is where the probe names it', () => {
    const app = (name: string) => send('GET', '/api/apps/a1', { clients: [{ id: '12', name }] })
    const put = send('PUT', '/api/apps/a1/clients/12', { ok: true }, { name: 'mark' })
    const below = (path: string) =>
      held(
        '12',
        [app('old'), put, app('mark')],
        send('POST', path, { ok: true }, { note: 'x' }),
        app('old'),
      )
    assert.equal(below('/api/apps/a1/clients/12/reset'), true)
    assert.equal(below('/api/apps/a1'), true)
    assert.equal(below('/api/apps/a1/notes/12'), false)
  })
})

describe('a row the probe created', () => {
  const ROW = { id: 'n7', text: 'mark', project_id: 'p2' }
  const create = (path: string, id: string, text: string) =>
    send('POST', path, { id, text, project_id: 'p2' }, { text, project_id: 'p2' })
  for (const path of ['/api/notes', '/api/projects/p2/notes']) {
    const list = (...items: readonly unknown[]) => send('GET', path, { items })
    const round = [list(), create('/api/notes', 'n7', 'mark'), list(ROW)] as const
    test(`FP: the same create of another row explains nothing (${path})`, () => {
      const other = create('/api/notes', 'n8', 'other')
      assert.equal(held('p2', round, other, list({ id: 'n8', text: 'other' })), false)
    })
  }
  test('TP twin: a PUT that saves one record in place ends the window; a POST that names no target never does', () => {
    const page = (text: string) => send('GET', '/api/settings', { text })
    const save = (method: string, text: string) =>
      send(method, '/api/settings', { ok: true }, { text })
    const saved = (method: string, ...later: readonly Raw[]) =>
      held('s1', [page('old'), save(method, 'mark'), page('mark')], ...later, page('old'))
    assert.equal(saved('PUT'), false)
    assert.equal(saved('PUT', save('PUT', 'old')), true)
    assert.equal(saved('POST', save('POST', 'old')), false, 'sound limit')
  })
})

describe('the id as an argument of a REST write', () => {
  const item = (text: string) => send('GET', '/api/notes/12', { id: '12', text })
  const put = (path: string, body: unknown) => send('PUT', path, { ok: true }, body)
  const edit = [item('old'), put('/api/notes/12', { text: 'mark' }), item('mark')] as const

  test('FP: another item whose body only refers to the target explains nothing', () => {
    for (const body of [{ parent_id: '12' }, { id: '12', text: 'x' }])
      assert.equal(held('12', edit, put('/api/notes/80', body), item('old')), false)
  })
  test('one endpoint names every object: its own path and query end the window, a sibling query does not', () => {
    const save = (query: string, id: string, text: string) =>
      put(`/api/notes/save${query}`, { id, text })
    const round = [item('old'), save('?env=prod', '12', 'mark'), item('mark')] as const
    assert.equal(held('12', round, save('?env=prod', '12', 'x'), item('old')), true)
    assert.equal(held('12', round, save('?env=staging', '12', 'x'), item('old')), false)
    assert.equal(held('12', round, save('?env=prod', '80', 'x'), item('old')), false)
  })
  test('an item below a list readback is a sibling under another query', () => {
    const list = (text: string) =>
      send('GET', '/api/notes?env=prod', { items: [{ id: '12', text }] })
    const at = (query: string) => put(`/api/notes/12${query}`, { text: query === '' ? 'y' : 'x' })
    const mark = put('/api/notes/12?env=prod', { text: 'mark' })
    const round = [list('old'), mark, list('mark')] as const
    assert.equal(held('12', round, at('?env=prod'), list('old')), true)
    for (const query of ['', '?env=staging'])
      assert.equal(held('12', round, at(query), list('old')), false, query)
  })
})

describe('a sibling that a request header selects', () => {
  const under = (env: string, r: Raw): Raw => ({
    ...r,
    requestHeaders: { ...r.requestHeaders, 'x-env': env },
  })
  const item = (text: string) => under('prod', send('GET', '/api/notes/12', { id: '12', text }))
  const put = (env: string, text: string) =>
    under(env, send('PUT', '/api/notes/12', { ok: true }, { text }))
  const round = [item('old'), put('prod', 'mark'), item('mark')] as const

  test('TP twin: a write under the same selector header ends the window', () => {
    assert.equal(held('12', round, put('prod', 'x'), item('old')), true)
  })
  test('FP: a write under another selector header explains nothing', () => {
    assert.equal(held('12', round, put('staging', 'x'), item('old')), false)
  })
})

test('both sealer pins of the recorded counterexample reach their verdict', () => {
  const file = './parity/corpus/r305-write-held-other-item-argument-57066796dacb-fp.json'
  const { causalSealerPins } = JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8')) as {
    readonly causalSealerPins: readonly CausalSealerPin[]
  }
  assert.deepEqual(
    causalSealerPins.map(p => p.side),
    ['tp', 'fp'],
  )
  for (const pin of causalSealerPins) {
    const r = createKernel().evaluateCausalProof(pin.request)
    assert.equal(r.ok, pin.side === 'tp', JSON.stringify(r))
    if (!r.ok) assert.match(JSON.stringify(r.unsat), /"readback_unstable"/)
  }
})
