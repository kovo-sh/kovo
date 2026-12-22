/**
 * @kernel
 * c60-a69af2433d: `query_differential` request headers are unslotted per-request nonces only when their values are
 * witnessed uncorrelated with arm polarity (`unslottedHeaders` in the `observational_quotient` adapter): sent on every
 * arm (both baselines included), fresh and pairwise distinct on the four injected arms, and with no word-token riding
 * both arms of one polarity and neither of the other. Every other header is a `header:` request leaf, so a header that
 * tracks the injection or its polarity never lets an inert slot take the credit. Synthetic (`app-a` / `app-b`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  assertQdiffPin,
  qdiffPinInput,
  settleQueryDiffFixture,
  type QdiffPin,
  type QueryDiffExchange,
  type QueryDiffInput,
} from './helpers/query-diff-canaries.ts'

const CASE = 'r305-c60-a69af2433d-oq-unslotted-headers-fp'
const ADAPTER = 'src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
const read = <T>(dir: string): T =>
  JSON.parse(readFileSync(new URL(`./parity/${dir}/${CASE}.json`, import.meta.url), 'utf8')) as T
const corpus = read<{
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly qdiffPins: readonly QdiffPin[]
}>('corpus')

const pinById = (suffix: string): QdiffPin => {
  const p = corpus.qdiffPins.find(x => x.id === `c60-a69af2433d-${suffix}`)
  assert.ok(p, suffix)
  return p
}
/** The plain GET twin (slot = `q`), host canaries attached: every variant below edits only its request headers. */
const TWIN = qdiffPinInput(pinById('no_header-twin'))
type ArmKey = 'b1' | 't1' | 'f1' | 't2' | 'f2'
const withHeader = (name: string, values: Partial<Record<ArmKey, string>>): QueryDiffInput => {
  const put = (e: QueryDiffExchange): QueryDiffExchange => {
    const v = values[e.exchangeId as ArmKey]
    return v === undefined ? e : { ...e, requestHeaders: { ...e.requestHeaders, [name]: v } }
  }
  return {
    ...TWIN,
    baseline: put(TWIN.baseline),
    pair1: { trueStep: put(TWIN.pair1.trueStep), falseStep: put(TWIN.pair1.falseStep) },
    pair2: { trueStep: put(TWIN.pair2.trueStep), falseStep: put(TWIN.pair2.falseStep) },
  }
}
const verdict = (input: QueryDiffInput) => settleQueryDiffFixture(input)

describe('c60-a69af2433d: unslotted request headers are polarity-uncorrelated nonces only (@kernel)', () => {
  it('corpus pin: both fp pins reject (also with host canaries); both twins confirm', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes(ADAPTER))
    assert.equal(read<{ id: string }>('pin-signatures').id, CASE)
    assert.equal(corpus.qdiffPins.filter(p => p.side === 'fp').length, 2)
    assert.equal(corpus.qdiffPins.filter(p => p.side === 'tp').length, 2)
    for (const p of corpus.qdiffPins) {
      const v = assertQdiffPin(p)
      if (p.expected.reasonCode !== undefined)
        assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
    }
  })

  it('a header the baselines never carry is a request leaf, even with fresh pairwise-distinct injected values', () => {
    const injectedOnly = { t1: 'k-4f2a91', f1: 'k-c83d07', t2: 'k-19e6b4', f2: 'k-a57f30' }
    const v = verdict(withHeader('x-app-a-key', injectedOnly))
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'slot_unresolved')
  })

  it('a baseline-carried header with a word riding one polarity only is a request leaf (either polarity)', () => {
    const base = { b1: 'drill k0' }
    const trueWord = { t1: '7404 open', f1: '7904', t2: '5126 open', f2: '5826' }
    const falseWord = { t1: '7404', f1: '7904 closed', t2: '5126', f2: '5826 closed' }
    for (const values of [trueWord, falseWord]) {
      const v = verdict(withHeader('x-app-b-shelf', { ...base, ...values }))
      assert.equal(v.confirmed, false, JSON.stringify(values))
      assert.equal(v.reasonCode, 'slot_unresolved', JSON.stringify(values))
    }
  })

  it('a header repeating a value across injected arms, or reusing the baseline value, stays a request leaf', () => {
    const repeated = { b1: 'n0', t1: 'n1', f1: 'n2', t2: 'n1', f2: 'n3' }
    assert.equal(verdict(withHeader('x-app-a-seq', repeated)).confirmed, false)
    const baselineReused = { b1: 'n0', t1: 'n0', f1: 'n2', t2: 'n4', f2: 'n3' }
    assert.equal(verdict(withHeader('x-app-a-seq', baselineReused)).confirmed, false)
  })

  it('a genuine per-request nonce on every arm stays unslotted: the twin confirms (TP preserved)', () => {
    assert.equal(verdict(TWIN).confirmed, true)
    // A word shared by every arm (both polarities) never splits them; distinct opaque ids never do.
    const nonce = {
      b1: 'trace 0b7c1e',
      t1: 'trace 4f2a91',
      f1: 'trace c83d07',
      t2: 'trace 19e6b4',
      f2: 'trace a57f30',
    }
    const v = verdict(withHeader('x-app-a-trace', nonce))
    assert.equal(v.reasonCode, 'confirmed', v.reason)
    // A word shared by one arm of each polarity (t1 and f2) is no polarity split either.
    const crossed = { b1: 'n0', t1: 'n1 east', f1: 'n2 west', t2: 'n3 west', f2: 'n4 east' }
    assert.equal(verdict(withHeader('x-app-a-route', crossed)).reasonCode, 'confirmed')
  })
})
