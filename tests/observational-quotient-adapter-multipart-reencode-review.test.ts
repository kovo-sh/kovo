/**
 * @kernel
 * R3-05 independent review of the `query_differential` multipart part binding (8a470409): a `multipart/*` body binds
 * only when its part / head / frame leaves re-encode the wire text byte for byte. Each fp pin of
 * `r305-qdiff-multipart-reencode-binding-8a470409-fp` changes only envelope framing bytes on the false arms (delimiter
 * padding the decoder skips, close-delimiter padding, a bare-LF close delimiter) and must reject with its recorded
 * code; the multipart clean twin confirms. Synthetic (`app-a` / `app-b`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { assertQdiffPin, type QdiffPin } from './helpers/query-diff-canaries.ts'

const CASE = 'r305-qdiff-multipart-reencode-binding-8a470409-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly qdiffPins: readonly QdiffPin[]
}

describe('query_differential multipart framing bytes outside the slot never confirm (@kernel)', () => {
  it('corpus pin: every fp pin rejects with its recorded code (also with host canaries); the twin confirms', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes(
        'src/server/kernel/causal/adapters/observational-quotient-adapter.ts',
      ),
    )
    assert.equal(corpus.qdiffPins.filter(p => p.side === 'fp').length, 3)
    assert.equal(corpus.qdiffPins.filter(p => p.side === 'tp').length, 1)
    for (const p of corpus.qdiffPins) {
      const v = assertQdiffPin(p)
      if (p.expected.reasonCode !== undefined)
        assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
    }
  })
})
