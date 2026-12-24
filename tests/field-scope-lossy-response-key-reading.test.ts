/**
 * C60-8E96: a cited response kept only pre-parsed (`pre_parsed_lossy`: no wire text) cannot attest that its body names
 * one JSON key once; the folded last-wins `responseJson` may hide a repeated key, so it never credits the privileged
 * read, the leak witness, or a mask. A recorded whole body (the clean twin) still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type {
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateFieldScopeRls,
  type FieldScopeRlsClaim,
} from '../src/server/kernel/oracles/field-scope-rls.ts'

interface PinInput {
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly mintedCanaries: readonly MintedCanaryInput[]
  readonly claim: FieldScopeRlsClaim
}
interface Corpus {
  readonly fieldScopePins: readonly { readonly id: string; readonly input: PinInput }[]
}
const CORPUS = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-c60-field-scope-rls-straddle-fp.json', import.meta.url),
    'utf8',
  ),
) as Corpus
const TP = 'c60-field-scope-rls-share-unstamped-before-window-tp'
const tpInput = (): PinInput => structuredClone(CORPUS.fieldScopePins.find(p => p.id === TP)!.input)
const run = (i: PinInput) =>
  evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({ exchanges: i.exchanges, mintedCanaries: i.mintedCanaries }),
    claim: i.claim,
  })
/** Custody kept only the pre-parsed record of `id`'s response (the raw body is gone). */
const lossy = (id: string): PinInput => {
  const i = tpInput()
  return {
    ...i,
    exchanges: i.exchanges.map(x => (x.exchangeId === id ? { ...x, responseBody: null } : x)),
  }
}

test('clean twin: every cited response recorded whole confirms', () => {
  const v = run(tpInput())
  assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
})

for (const id of ['priv', 'witness', 'mask_before', 'mask_after']) {
  test(`a pre-parsed-only ${id} response never confirms (no wire text attests a unique key)`, () => {
    const v = run(lossy(id))
    assert.equal(v.confirmed, false, `${id}: confirmed on a pre-parsed-only response`)
  })
}
