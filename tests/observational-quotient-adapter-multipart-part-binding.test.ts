/**
 * @kernel
 * kernel-r305-p2-2d4a2-delete-3220f9ab9b57 P0 fix-forward: a `multipart/*` body binds one leaf per part content, one per
 * raw part header block and one envelope frame (boundary, EOL, preamble, epilogue), and binds only when those leaves
 * re-encode the wire text byte for byte. A slot inside one part value is that part's scalar (never the whole body,
 * which the carrier guard reads as a query-DSL clause), so the pinned multipart clean twin confirms again, while a false
 * arm that changes any other multipart byte (part filename, part content-type, a sibling part, the preamble) never
 * confirms, and an envelope that does not re-encode exactly fails closed. Synthetic (`app-a` / `app-b`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  settleQueryDiffFixture,
  withHostCanaries,
  type QdiffPin,
  type QueryDiffExchange,
  type QueryDiffInput,
} from './helpers/query-diff-canaries.ts'

const CASE = 'r305-qdiff-review-body-envelope-token-asymmetry-fp'
const TWIN = 'r305-qdiff-review-multipart-symmetric-twin'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as { readonly qdiffPins: readonly QdiffPin[] }
const twin = corpus.qdiffPins.find(p => p.id === TWIN)
assert.ok(twin, TWIN)
const clean: QueryDiffInput = withHostCanaries(twin.input)

const PART_HEAD =
  'Content-Disposition: form-data; name="q"; filename="query.txt"\r\nContent-Type: text/plain'
const rewrite = (e: QueryDiffExchange, from: string, to: string): QueryDiffExchange => {
  const body = e.requestBody ?? ''
  assert.ok(body.includes(from), `${e.exchangeId}: ${from}`)
  return { ...e, requestBody: body.replace(from, to) }
}
const editFalseArms = (
  edit: (e: QueryDiffExchange) => QueryDiffExchange,
  i: QueryDiffInput = clean,
): QueryDiffInput => ({
  ...i,
  pair1: { ...i.pair1, falseStep: edit(i.pair1.falseStep) },
  pair2: { ...i.pair2, falseStep: edit(i.pair2.falseStep) },
})
const editAllArms = (edit: (e: QueryDiffExchange) => QueryDiffExchange): QueryDiffInput => ({
  ...clean,
  baseline: edit(clean.baseline),
  pair1: { trueStep: edit(clean.pair1.trueStep), falseStep: edit(clean.pair1.falseStep) },
  pair2: { trueStep: edit(clean.pair2.trueStep), falseStep: edit(clean.pair2.falseStep) },
})
const SIBLING = '--kovoQA\r\nContent-Disposition: form-data; name="page"\r\n\r\n1\r\n--kovoQA--'

describe('query_differential binds multipart part values, part headers and the envelope frame (@kernel)', () => {
  it('the multipart clean twin (slot = one part value) confirms', () => {
    const v = settleQueryDiffFixture(clean)
    assert.equal(v.reasonCode, 'confirmed', v.reason)
  })

  it('a sibling non-slot part on every arm keeps the slot on the one part value and confirms', () => {
    const v = settleQueryDiffFixture(
      editAllArms(e => rewrite(e, '--kovoQA--', `--kovoQA\r\n${SIBLING.slice(10)}`)),
    )
    assert.equal(v.reasonCode, 'confirmed', v.reason)
  })

  it('false arms that change any multipart byte outside the slot part value never confirm', () => {
    const variants: Record<string, (e: QueryDiffExchange) => QueryDiffExchange> = {
      part_filename: e => rewrite(e, 'filename="query.txt"', 'filename="query.xml"'),
      part_content_type: e => rewrite(e, PART_HEAD, PART_HEAD.replace('text/plain', 'text/csv')),
      sibling_part: e => rewrite(e, '--kovoQA--', `--kovoQA\r\n${SIBLING.slice(10)}`),
      preamble: e => ({ ...e, requestBody: `note\r\n${e.requestBody ?? ''}` }),
      epilogue: e => ({ ...e, requestBody: `${e.requestBody ?? ''}trailer` }),
    }
    for (const [name, edit] of Object.entries(variants)) {
      const v = settleQueryDiffFixture(editFalseArms(edit))
      assert.equal(v.confirmed, false, `${name}: ${v.reasonCode}`)
    }
  })

  it('an envelope that does not re-encode byte for byte (delimiter padding) fails closed', () => {
    const v = settleQueryDiffFixture(editAllArms(e => rewrite(e, '--kovoQA\r\n', '--kovoQA \r\n')))
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'request_truncated', v.reason)
  })
})
