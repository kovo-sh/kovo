/**
 * @kernel
 * R3-05 P0 kernel-r305-qa-write-held-re-038cdb468115-p0-63f4c9774c: the query is part of what a later write names. A
 * write to the readback's path under another query may address a sibling, so a value dropped beside it still rejects,
 * whether or not the probe minted a row id. The same query, however spelled, still ends the window. Synthetic apps only.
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

const PATH = '/api/projects/p2/policy'
const PROD = `${PATH}?env=prod&view=full`
const SAME = [PROD, `${PATH}?view=full&env=prod`, `${PATH}?env=%70rod&view=full`]
const SIBLINGS = [
  PATH,
  `${PATH}?env=staging&view=full`,
  `${PATH}?env=prod`,
  `${PROD}&env=staging`,
  `${PATH}?project=p2&env=staging`,
]
const answers: Readonly<Record<string, (id: string, text: string) => unknown>> = {
  'mints a new row id': (id, text) => ({ id, text }),
  'keeps the row': (_id, text) => ({ id: 'r1', text }),
  'names no row': (_id, text) => ({ text }),
}

for (const [name, row] of Object.entries(answers))
  describe(`a singleton the query selects, whose PUT ${name}`, () => {
    const read = (id: string, text: string, at = PROD) => send('GET', at, row(id, text))
    const put = (id: string, text: string, at = PROD) => send('PUT', at, row(id, text), { text })
    const round = [read('r1', 'old'), put('r2', 'mark'), read('r2', 'mark')] as const

    test('FP: a write under another query explains nothing', () => {
      for (const at of SIBLINGS)
        assert.equal(held(round, put('r3', 'other', at), read('r1', 'old')), false, at)
    })
    test('TP twin: a write under the same query ends the window', () => {
      const patch = (at: string) => send('PATCH', at, row('r2', 'other'), { text: 'other' })
      for (const at of SAME) assert.equal(held(round, patch(at), read('r2', 'other')), true, at)
      for (const at of SIBLINGS)
        assert.equal(held(round, patch(at), read('r2', 'other')), false, at)
    })
    test('the probe sent again under the same query ends it only when it minted no row', () => {
      const mints = name === 'mints a new row id'
      for (const at of SAME)
        assert.equal(held(round, put('r3', 'other', at), read('r3', 'other')), !mints, at)
    })
    test('TP twin: a sibling write beside a value that still shows changes nothing', () => {
      const other = put('r3', 'other', SIBLINGS[1])
      assert.equal(held(round, other, read('r2', 'mark')), true)
    })
  })

describe('the probe and the readback send different queries', () => {
  const read = (text: string) => send('GET', `${PATH}?view=full`, { text })
  const put = (text: string, at = PATH) => send('PUT', at, { ok: true }, { text })
  const round = [read('old'), put('mark'), read('mark')] as const

  test("TP twin: a later write under the probe's own query ends the window", () => {
    assert.equal(held(round, put('old'), read('old')), true)
  })
  test('FP: one under a query neither sent does not', () => {
    assert.equal(held(round, put('old', `${PATH}?env=staging`), read('old')), false)
  })
})

describe('the probe writes below the readback', () => {
  const project = (text: string) => send('GET', '/api/projects/p2', { id: 'p2', policy: { text } })
  const put = (text: string, at = PROD) => send('PUT', at, { ok: true }, { text })
  const round = [project('old'), put('mark'), project('mark')] as const

  test("TP twin: the probe's own request target written again ends the window", () => {
    assert.equal(held(round, put('old'), project('old')), true)
  })
  test('FP: its sibling under another query does not', () => {
    assert.equal(held(round, put('x', `${PATH}?env=staging`), project('old')), false)
  })
})
