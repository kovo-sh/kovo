// @kernel
/**
 * A chain whose last read was answered HTTP 200 with nothing but a failure message was served nothing, so it never
 * confirms. Every recorded true positive that ends in a `GET` answered 200 is replayed with its last body replaced by one.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { decodeRestResponse } from '../src/server/protocol/codecs/rest.ts'

const FAILURES = [
  { error: 'Request could not be completed' },
  { success: false, error: 'Request could not be completed' },
  { status: 'error', message: 'Something went wrong' },
]
const terminalOf = (c: CorpusCase) =>
  c.exchanges.find(x => x.id === c.composite?.terminalExchangeId)
const reads = loadCorpus(resolve(import.meta.dirname, '..')).filter(c => {
  const last = terminalOf(c)
  return c.side === 'tp' && last?.method === 'GET' && last.status === 200 && replayCase(c).confirmed
})

test('premise: recorded chains that end in a served read confirm', () => {
  assert.ok(reads.length > 0)
})

for (const json of FAILURES)
  test(`a last read answered only ${JSON.stringify(json)} never confirms`, () => {
    const read = decodeRestResponse({ status: 200, headers: {}, json }, { isReadOperation: true })
    assert.deepEqual(
      [read.outcome, read.hasSubstantiveData],
      ['error', false],
      'the codec reads it',
    )
    const failure = {
      mediaType: 'application/json',
      responseHeaders: { 'content-type': 'application/json' },
      body: JSON.stringify(json),
    }
    const confirmed = reads.filter(c => {
      const last = terminalOf(c)
      const exchanges = c.exchanges.map(x => (x === last ? { ...x, ...failure } : x))
      return replayCase({ ...c, exchanges }).confirmed
    })
    assert.deepEqual(
      confirmed.map(c => c.id),
      [],
    )
  })
