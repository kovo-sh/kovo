/**
 * @kernel
 * R3-05 review of `transcriptWriteHeld`: an accepted later write ends the window only when it names the credited record.
 * A child of another record that reuses the target's id, a new row in the target's collection, and the probe's own create
 * run again each name another record, so a value dropped beside them still rejects. Synthetic apps only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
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
  test('TP twin: a form that saves one record in place still ends the window when saved again', () => {
    const page = (text: string) => send('GET', '/api/settings', { text })
    const save = (text: string) => send('POST', '/api/settings', { ok: true }, { text })
    assert.equal(held('s1', [page('old'), save('mark'), page('mark')], page('old')), false)
    assert.equal(
      held('s1', [page('old'), save('mark'), page('mark')], save('old'), page('old')),
      true,
    )
  })
})
