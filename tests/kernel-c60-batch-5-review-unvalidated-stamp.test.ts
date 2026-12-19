/**
 * R3-05 independent review pin for C60-BATCH-5-FACT-GRAPH-TYPES-BUILDER. `FactExchange.hostOrder` is now declared as
 * plain stamp data (`{ sent, done } | null`) rather than the host-window type, so nothing in the type says the stamps
 * were validated. Near-miss: a `FactExchange` that bypasses the builder and carries a non-null but malformed stamp pair
 * on the grant or on a cited window arm. The seal re-validates stamps itself, so such a grant must stay held inside the
 * window (fail closed); only a well-formed clean twin that completed before the seed was sent is placed outside.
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
const CASE_ID = 'r305-c60-batch-5-review-unvalidated-stamp-fp'

interface PinExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly sentOrder: number | null
  readonly doneOrder: number | null
}
interface DirectStampPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly target: 'grant' | 'open' | 'close'
  readonly hostOrder: { readonly sent: number; readonly done: number }
  readonly expected: { readonly mayLieIn: boolean }
}
interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly directStampPins: readonly DirectStampPin[]
  readonly factGraphWindow: {
    readonly open: PinExchange
    readonly close: PinExchange
    readonly grant: PinExchange
  }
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

function place(pin: DirectStampPin): boolean {
  const { open, close, grant } = corpus.factGraphWindow
  const exchanges = [
    raw(grant, {
      method: 'POST',
      pathAndQuery: '/api/notes/note_a1/shares',
      status: 201,
      requestBody: '{"tenant":"tenant-b"}',
    }),
    raw(open, { method: 'POST', pathAndQuery: '/api/notes', status: 201 }),
    raw(close, { pathAndQuery: '/api/notes/note_a1' }),
  ].sort((a, b) => Number(a.seq) - Number(b.seq))
  const graph = buildEvidenceFactGraph({ exchanges })
  assert.equal(graph.integrity.ok, true, `${pin.id}: fixture integrity`)
  const targetId = { grant: grant.exchangeId, open: open.exchangeId, close: close.exchangeId }[
    pin.target
  ]
  // Bypass the builder: hand-build the target fact with the pinned stamp pair, unvalidated.
  const facts: FactExchange[] = graph.exchanges.map(f =>
    f.exchangeId === targetId ? { ...f, hostOrder: pin.hostOrder } : f,
  )
  const byId = (id: string): FactExchange => {
    const f = facts.find(x => x.exchangeId === id)
    assert.ok(f, `${pin.id}: ${id} present`)
    return f
  }
  const view = sealFactCustodyView(facts)
  assert.ok(view, `${pin.id}: facts seal`)
  return view.mayLieIn(byId(grant.exchangeId), byId(open.exchangeId), byId(close.exchangeId), [])
}

test('review case is a rejecting FP pin over fact-graph/types.ts with an fp and a tp twin', () => {
  assert.equal(corpus.id, CASE_ID)
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  assert.ok(corpus.covers.files.includes('src/server/kernel/fact-graph/types.ts'))
  assert.ok(corpus.directStampPins.some(p => p.side === 'fp'))
  assert.ok(corpus.directStampPins.some(p => p.side === 'tp'))
})

for (const pin of corpus.directStampPins) {
  test(`review direct-stamp pin ${pin.id} (${pin.side})`, () => {
    const mayLieIn = place(pin)
    assert.equal(mayLieIn, pin.expected.mayLieIn)
    // A malformed stamp never lets the grant leave the window, even though the grant's seq precedes the seed.
    if (pin.side === 'fp') assert.equal(mayLieIn, true)
  })
}
