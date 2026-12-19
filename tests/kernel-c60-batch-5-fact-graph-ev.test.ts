/**
 * C60-BATCH-5-FACT-GRAPH-TYPES-BUILDER: the fact-graph data model (`fact-graph/types.ts`) no longer imports the sealed
 * host-window comparator; `FactExchange.hostOrder` is validated stamp data only, and every order comparison over it runs
 * inside the EvidenceView seal (`sealFactCustodyView`, `legacy_host_window` custody).
 *
 * The rejecting corpus case `r305-c60-batch-5-fact-graph-straddle-fp` carries builder -> seal pins: a victim share
 * grant whose stamps are degenerate / inverted / negative / one-sided stays unstamped, so a stamped probe window holds
 * it (fail closed); a grant sent before the probe completed straddles the window; a clean twin grant that completed
 * before the seed was sent is placed outside it. Lossless wire decoding: raw request text wins over the folded record.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { sealFactCustodyView } from '../src/server/kernel/support/scoped-capability-lattice.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-batch-5-fact-graph-straddle-fp'

interface PinExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly sentOrder: number | null
  readonly doneOrder: number | null
}
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly grant: PinExchange
  readonly expected: {
    readonly grantHostOrder: { readonly sent: number; readonly done: number } | null
    readonly mayLieIn: boolean
  }
}
interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly factGraphPins: readonly Pin[]
  readonly factGraphWindow: { readonly open: PinExchange; readonly close: PinExchange }
}

const corpus = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as CorpusCase

const raw = (x: PinExchange, extra: Partial<RawFactExchangeInput>): RawFactExchangeInput => ({
  ...x,
  origin: 'http://127.0.0.1:4400',
  method: 'GET',
  status: 200,
  responseBody: '{"ok":true}',
  ...extra,
})

function placeGrant(pin: Pin): { readonly grant: FactExchange; readonly mayLieIn: boolean } {
  const { open, close } = corpus.factGraphWindow
  const grant = raw(pin.grant, {
    method: 'POST',
    pathAndQuery: '/api/notes/note_a1/shares',
    status: 201,
    requestBody: '{"tenant":"tenant-b"}',
  })
  const arms = [
    raw(open, { method: 'POST', pathAndQuery: '/api/notes', status: 201 }),
    raw(close, { pathAndQuery: '/api/notes/note_a1' }),
  ]
  const exchanges = [...arms, grant].sort((a, b) => Number(a.seq) - Number(b.seq))
  const graph = buildEvidenceFactGraph({ exchanges })
  assert.equal(graph.integrity.ok, true, `${pin.id}: fixture integrity`)
  const byId = (id: string): FactExchange => {
    const f = graph.exchangesById.get(id)
    assert.ok(f, `${pin.id}: ${id} built`)
    return f
  }
  const view = sealFactCustodyView(graph.exchanges)
  assert.ok(view, `${pin.id}: fact graph seals`)
  const g = byId(pin.grant.exchangeId)
  return { grant: g, mayLieIn: view.mayLieIn(g, byId(open.exchangeId), byId(close.exchangeId), []) }
}

test('c60 batch 5 corpus case is a rejecting FP pin over both fact-graph files', () => {
  assert.equal(corpus.id, CASE_ID)
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  for (const f of [
    'src/server/kernel/fact-graph/types.ts',
    'src/server/kernel/fact-graph/builder.ts',
  ])
    assert.ok(corpus.covers.files.includes(f), `covers ${f}`)
  assert.ok(corpus.factGraphPins.some(p => p.side === 'fp'))
  assert.ok(corpus.factGraphPins.some(p => p.side === 'tp'))
})

for (const pin of corpus.factGraphPins) {
  test(`c60 batch 5 fact-graph pin ${pin.id} (${pin.side})`, () => {
    const { grant, mayLieIn } = placeGrant(pin)
    assert.deepEqual(grant.hostOrder, pin.expected.grantHostOrder)
    if (grant.hostOrder !== null)
      assert.ok(Object.isFrozen(grant.hostOrder), 'validated stamps are frozen')
    assert.equal(mayLieIn, pin.expected.mayLieIn)
    // An FP pin never lets the grant be placed outside the window (the veto it explains stands).
    if (pin.side === 'fp') assert.equal(mayLieIn, true)
  })
}

test('c60 batch 5: wholly unstamped transcripts keep the completion-seq window (strictly inside holds)', () => {
  const ex = (exchangeId: string, seq: number): RawFactExchangeInput =>
    raw({ exchangeId, seq, sentOrder: null, doneOrder: null }, {})
  const graph = buildEvidenceFactGraph({
    exchanges: [ex('o', 1), ex('x', 2), ex('c', 3), ex('y', 4)],
  })
  const view = sealFactCustodyView(graph.exchanges)
  assert.ok(view)
  const f = (id: string): FactExchange => graph.exchangesById.get(id)!
  assert.equal(view.mayLieIn(f('x'), f('o'), f('c'), []), true)
  assert.equal(view.mayLieIn(f('y'), f('o'), f('c'), []), false)
})

test('c60 batch 5: unsequenced and non-monotonic input fails fact-graph integrity closed', () => {
  const ex = (exchangeId: string, seq: number): RawFactExchangeInput =>
    raw({ exchangeId, seq, sentOrder: null, doneOrder: null }, {})
  const g = buildEvidenceFactGraph({ exchanges: [ex('a', 2), ex('b', 1), ex('c', -1), ex('a', 3)] })
  assert.equal(g.integrity.ok, false)
  assert.deepEqual(g.integrity.nonMonotonicSeqIds, ['b'])
  assert.deepEqual(g.integrity.missingSeqIds, ['c'])
  assert.deepEqual(g.integrity.duplicateExchangeIds, ['a'])
})

test('c60 batch 5: raw request wire text wins over the folded pre-parsed record (lossless decode)', () => {
  const base = { exchangeId: 'w', seq: 1, sentOrder: null, doneOrder: null }
  const wire = buildEvidenceFactGraph({
    exchanges: [
      raw(base, { method: 'POST', requestBody: '{"id":"wire"}', requestJson: { id: 'record' } }),
    ],
  }).exchanges[0]!
  assert.deepEqual(wire.requestJson, { id: 'wire' })
  // A record with no wire text is kept as the lossy fallback; nothing is synthesized from it as wire text.
  const lossy = buildEvidenceFactGraph({
    exchanges: [raw(base, { method: 'POST', requestJson: { id: 'record' } })],
  }).exchanges[0]!
  assert.deepEqual(lossy.requestJson, { id: 'record' })
  assert.equal(lossy.requestBody, null)
  const view = sealFactCustodyView([lossy])
  assert.ok(view)
  assert.deepEqual(view.requestPayload(lossy), { kind: 'lossy' })
})
