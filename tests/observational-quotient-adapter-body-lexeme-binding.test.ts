/**
 * @kernel
 * R3-05 independent review of the `query_differential` request-plane binding fix: a JSON body leaf is `String(value)`,
 * so `body#shape` carries each scalar's type and a number lexeme the decode folds never binds (`wireTextIdentity`), and
 * a multipart body's part headers ride no name -> value decode, so each part header block is its own leaf. Each fp pin of
 * `r305-qdiff-body-lexeme-binding-ef387efaab-fp` confirmed before; it rejects now, and each JSON clean twin confirms.
 * Synthetic (`app-a` / `app-b`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { assertQdiffPin, type QdiffPin } from './helpers/query-diff-canaries.ts'

const CASE = 'r305-qdiff-body-lexeme-binding-ef387efaab-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly qdiffPins: readonly QdiffPin[]
}

describe('query_differential binds JSON scalar types, number lexemes and multipart part headers (@kernel)', () => {
  it('corpus pin: every fp pin rejects with its recorded code (also with host canaries); every twin confirms', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes(
        'src/server/kernel/causal/adapters/observational-quotient-adapter.ts',
      ),
    )
    assert.equal(corpus.qdiffPins.filter(p => p.side === 'fp').length, 3)
    for (const p of corpus.qdiffPins) {
      const v = assertQdiffPin(p)
      if (p.expected.reasonCode !== undefined)
        assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
    }
  })
})
