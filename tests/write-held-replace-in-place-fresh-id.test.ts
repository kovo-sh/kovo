/**
 * @kernel
 * A `PUT` that replaces a singleton in place may answer with a new revision's row id. The wire does not tell it from a `PUT`
 * that adds a row, so the same `PUT` sent again fails closed (`recall-0fb4689cf4`, an accepted sound limit); a `PATCH` or
 * `DELETE` of the singleton's own path still ends the window. A create that adds a row beside the
 * others, sent again, names another row whatever its method: a value dropped beside it still rejects. Synthetic apps only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { transcriptWriteHeld } from '../src/server/kernel/support/write-held.ts'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const send = (
  method: string,
  pathAndQuery: string,
  answer: unknown,
  body?: unknown,
  status = 200,
): Raw => ({
  method,
  pathAndQuery,
  requestHeaders: { 'content-type': 'application/json', cookie: 'sid=owner' },
  ...(body === undefined ? {} : { requestBody: JSON.stringify(body) }),
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(answer),
})
/** before, probe, readback, then `later`. */
function held(round: readonly [Raw, Raw, Raw], ...later: readonly Raw[]): boolean {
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
    targetId: 'p2',
    controls: [],
    stillShown: f => (f.responseBody ?? '').includes('mark'),
  })
}

describe('a singleton whose PUT re-mints its row id', () => {
  const PATH = '/api/projects/p2/policy'
  const shapes: Readonly<Record<string, (id: string, text: string) => unknown>> = {
    bare: (id, text) => ({ id, text }),
    wrapped: (id, text) => ({ policy: { id, text, tags: [{ id: 't1' }] }, warnings: [] }),
  }
  for (const [name, row] of Object.entries(shapes)) {
    const read = (id: string, text: string) => send('GET', PATH, row(id, text))
    const put = (id: string, text: string, status = 200) =>
      send('PUT', PATH, row(id, text), { text }, status)
    const round = [read('r1', 'old'), put('r2', 'mark'), read('r2', 'mark')] as const

    test(`TP twin: a PATCH of the same path ends the window (${name})`, () => {
      const patch = send('PATCH', PATH, row('r2', 'old'), { text: 'old' })
      assert.equal(held(round, patch, read('r2', 'old')), true)
    })
    test(`sound limit: the same PUT sent again explains nothing (${name})`, () => {
      assert.equal(held(round, put('r3', 'old'), read('r3', 'old')), false)
    })
    test(`FP: a value dropped with no later write still rejects (${name})`, () => {
      assert.equal(held(round, read('r1', 'old')), false)
    })
    test(`FP: a refused PUT, or one sent only after the drop, explains nothing (${name})`, () => {
      assert.equal(held(round, put('r3', 'old', 403), read('r1', 'old')), false)
      assert.equal(held(round, read('r1', 'old'), put('r3', 'old')), false)
    })
  }
})

describe('a create that adds a row beside the others', () => {
  const PATH = '/api/projects/p2/notes'
  type Row = { readonly id: string; readonly text: string }
  const shapes: Readonly<Record<string, (rows: readonly Row[]) => unknown>> = {
    list: rows => rows,
    'wrapped list': rows => ({ items: rows }),
    'map by id': rows => ({ items: Object.fromEntries(rows.map(r => [r.id, r])) }),
  }
  const [old, mark, other] = [
    { id: 'n1', text: 'old' },
    { id: 'n2', text: 'mark' },
    { id: 'n3', text: 'other' },
  ]
  for (const method of ['POST', 'PUT'])
    for (const [name, shape] of Object.entries(shapes)) {
      const read = (...rows: readonly Row[]) => send('GET', PATH, shape(rows))
      const create = (row: Row) => send(method, PATH, row, { text: row.text })

      test(`FP: the same ${method} create of another row explains nothing (${name})`, () => {
        const round = [read(old), create(mark), read(old, mark)] as const
        assert.equal(held(round, create(other), read(old, other)), false)
        assert.equal(held(round, create(other), read(old, mark, other)), true)
      })
      test(`FP: nor does it in a collection that was empty (${method}, ${name})`, () => {
        const round = [read(), create(mark), read(mark)] as const
        assert.equal(held(round, create(other), read(other)), false)
      })
    }

  test('FP: a POST that shows only its newest row is no replace in place', () => {
    const read = (row: Row) => send('GET', PATH, row)
    const create = (row: Row) => send('POST', PATH, row, { text: row.text })
    assert.equal(held([read(old), create(mark), read(mark)], create(other), read(old)), false)
  })
})
