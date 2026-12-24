/**
 * P0 89e8a512d8 / dd156a7955 (R3-05 post-merge review of the `parseJsonOrBody` removal): a repeated identical key left an
 * upstream own-session mint and a pre-probe baseline `unread`, and the own-session-mint veto (`guardJson`) and the
 * zero-delta readback veto (`readbackStateFingerprint`) lapsed on the missing reading. Both now read every client
 * reading (`vetoJsonReadings`).
 *
 * Pins: corpus cases `r305-p0-repeated-key-own-session-mint-26e42b976ecc-fp` and
 * `r305-p0-repeated-key-zero-delta-baseline-26e42b976ecc-fp`, and the clean-twin mutator family
 * `r305_aj_repeated_identical_key_veto`: over the pins' single-reading twins and every rejecting composite FP corpus
 * case with a post-chain readback, every mutant must still reject.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { repeatedIdenticalKeyBody } from '../scripts/lib/clean-twin-mutators-r305-aj-repeated-identical-key-veto.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MINT_PIN = 'r305-p0-repeated-key-own-session-mint-26e42b976ecc-fp'
const ZERO_DELTA_PIN = 'r305-p0-repeated-key-zero-delta-baseline-26e42b976ecc-fp'
const REJECT = 'terminal_impact/terminal_impact_unproven'
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_aj_repeated_identical_key_veto',
)
const subjectOf = (c: CorpusCase): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: 'composite_receipt',
  input: c,
})
type Ex = { id: string; body?: string }
const exchangesOf = (c: CorpusCase): Ex[] => (c as unknown as { exchanges: Ex[] }).exchanges
const readbackIdsOf = (c: CorpusCase): readonly string[] =>
  (c as unknown as { composite?: { postChainReadbackIds?: string[] } }).composite
    ?.postChainReadbackIds ?? []
/** `c` with every response body re-serialized as one unique JSON document (its single-reading twin). */
const singleReadingTwin = (c: CorpusCase): CorpusCase =>
  ({
    ...c,
    id: `${c.id}-single-reading-twin`,
    exchanges: exchangesOf(c).map(e => {
      if (typeof e.body !== 'string') return e
      try {
        return { ...e, body: JSON.stringify(JSON.parse(e.body)) }
      } catch {
        return e
      }
    }),
  }) as unknown as CorpusCase

const corpus = loadCorpus(ROOT)
const byId = (id: string): CorpusCase => {
  const c = corpus.find(x => x.id === id)
  assert.ok(c, `missing corpus case ${id}`)
  return c
}
const pins = [byId(MINT_PIN), byId(ZERO_DELTA_PIN)]
const twins = pins.map(singleReadingTwin)
const seeds = [
  ...twins,
  ...corpus.filter(
    c =>
      c.side === 'fp' &&
      replayRoute(c) === 'composite' &&
      readbackIdsOf(c).length > 0 &&
      !replayCase(c).confirmed,
  ),
]

describe('P0 89e8a512d8 / dd156a7955: a repeated identical key never lapses a veto', () => {
  it('pins both P0 corpus cases; their single-reading twins reject on the same veto', () => {
    for (const c of [...pins, ...twins])
      assert.deepEqual(replayCase(c), { confirmed: false, reason: REJECT }, c.id)
  })

  it('registers both repeat shapes, and a repeat keeps the one value every reading reads', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), ['nested', 'top_level'])
    const doc = '{"id":"prj_1","owner":{"user":"usr_1","role":"member"}}'
    for (const shape of ['top_level', 'nested'] as const) {
      const body = repeatedIdenticalKeyBody(doc, shape)
      assert.ok(body !== null && body !== doc, shape)
      assert.deepEqual(JSON.parse(body), JSON.parse(doc), shape)
    }
    assert.equal(repeatedIdenticalKeyBody('plain text', 'top_level'), null)
    assert.equal(repeatedIdenticalKeyBody('{"flat":1}', 'nested'), null)
    // A body already repeating a key keeps its divergent readings: never re-serialized through a last-wins fold.
    assert.equal(repeatedIdenticalKeyBody('{"o":"a","n":1,"o":"b"}', 'top_level'), null)
  })

  for (const p of points) {
    it(`${p.variant}: every applicable rejecting seed still rejects`, () => {
      const mutants = seeds.flatMap(c => {
        const r = p.mutate(subjectOf(c))
        return r.applied ? [[c, r.mutated] as const] : []
      })
      // The flat mint response has no nested object, so only `top_level` reaches it; both reach the baseline twin.
      for (const twin of p.variant === 'top_level' ? twins : twins.slice(1))
        assert.ok(
          mutants.some(([c]) => c.id === twin.id),
          `${p.variant} misses ${twin.id}`,
        )
      for (const [seed, mutated] of mutants) {
        assert.equal(mutated.kind, 'oracle_input')
        const input = (mutated as { input: CorpusCase }).input
        assert.equal(replayCase(input).confirmed, false, `${p.variant} on ${seed.id}`)
      }
    })
  }

  it('skips a subject that is not a composite case with an upstream JSON object, with a reason', () => {
    for (const p of points) {
      for (const s of [
        { kind: 'oracle_input', oracle: 'tenancy_canary', input: {} },
        { kind: 'kis', snapshot: {} },
        subjectOf({ ...twins[0]!, exchanges: [] } as unknown as CorpusCase),
      ] as FuzzSubject[]) {
        const r = p.mutate(s)
        assert.equal(r.applied, false)
        if (!r.applied) assert.ok(r.reason.length > 0)
      }
    }
  })
})
