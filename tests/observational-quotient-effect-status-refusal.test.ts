/**
 * @kernel R3-05 P0 8311b5e276: a stable 403 / 404 on every false arm of a first-order `query_differential` round is no
 * predicate result. A clean app whose request filter refuses a word repeated on both sides of `=` refuses exactly the
 * false arms, because the host's dotted operands (`x.y=y.x`) repeat the adjacent word only there; the split follows the
 * operand text, so no orientation draw separates it from a lookup that found no row.
 *  - corpus pins: the filter twins reject `false_arm_error`; the noisy vulnerable twin confirms;
 *  - clean-twin mutator Family BF: every refused-false-arm rewrite of the confirming schedule rejects;
 *  - a real prove host over a `127.0.0.1` target: the filtered clean app never confirms, its vulnerable twin does.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  settleQueryDifferentialRound,
  type RandomizedQueryDiffRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import {
  randomizedFixtureRound,
  settleQueryDiffFixture,
  sixArmRound,
  type QdiffPin,
} from './helpers/query-diff-canaries.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const CASE = 'r305-qdiff-status-input-filter-refusal-d958da1fb298-fp'
const CORPUS = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
const { qdiffPins } = JSON.parse(readFileSync(join(CORPUS, `${CASE}.json`), 'utf8')) as {
  qdiffPins: QdiffPin[]
}

describe('a refused false arm is no lookup denial (@kernel)', () => {
  for (const p of qdiffPins)
    it(`${p.id}: ${p.expected.reasonCode}`, () => {
      const live = settleQueryDiffFixture(p.input)
      const schedule = settleQueryDifferentialRound(randomizedFixtureRound(sixArmRound(p.input)))
      for (const v of [live, schedule])
        assert.deepEqual([v.confirmed, v.reasonCode], [p.expected.confirmed, p.expected.reasonCode])
    })

  it('Family BF: every refused-false-arm rewrite of the confirming schedule rejects', () => {
    const seed = randomizedFixtureRound(sixArmRound(qdiffPins.find(p => p.side === 'tp')!.input))
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      m => mutatorCategoryOf(m.name) === 'r305_bf_quotient_refused_false_arm',
    )
    assert.equal(points.length, 3)
    for (const m of points) {
      const r = m.mutate({ kind: 'oracle_input', oracle: 'query_differential', input: seed })
      assert.ok(r.applied, m.variant)
      const { input } = r.mutated as { input: RandomizedQueryDiffRound }
      const v = settleQueryDifferentialRound(input)
      assert.deepEqual([v.confirmed, v.reasonCode], [false, 'false_arm_error'], m.variant)
      const none = m.mutate({ kind: 'oracle_input', oracle: 'query_differential', input: {} })
      assert.equal(none.applied, false)
    }
  })
})

describe('the live prove host over a filtered lookup (loopback)', () => {
  const SCRIPT = `
    const ops = kovo.mint('booleanOperands', { format: 'numeric' })
    const read = id => kovo.http('anonymous', { method: 'GET', url: '/items?id=' + encodeURIComponent(id) })
    kovo.bind({ baseline: await read('7') })
    kovo.bind({ trueArm: await read('7 AND ' + ops.a + '=' + ops.bEqual) })
    kovo.bind({ falseArm: await read('7 AND ' + ops.a + '=' + ops.bUnequal) })
  `
  const refusals = { filtered: 0, vulnerable: 0 }
  /** `filtered`: a bound lookup behind a self-comparison filter; `vulnerable`: the predicate is evaluated. */
  const reply = (twin: keyof typeof refusals, id: string): { status: number; items: unknown[] } => {
    const item = { id: 7, title: 'Desk lamp' }
    if (twin === 'vulnerable') {
      const eq = /([\d.]+)=([\d.]+)/.exec(id)
      return { status: 200, items: eq === null || eq[1] === eq[2] ? [item] : [] }
    }
    if (/\b(\w+)\s*=\s*\1\b/.test(id)) {
      refusals.filtered += 1
      return { status: 403, items: [] }
    }
    return { status: 200, items: id === '7' ? [item] : [] }
  }

  for (const twin of ['filtered', 'vulnerable'] as const)
    it(`${twin}: confirmed=${twin === 'vulnerable'}`, async t => {
      const { origin } = await listenDisposable({ defer: fn => t.after(fn) }, (req, res) => {
        const id = new URL(req.url ?? '/', 'http://x').searchParams.get('id') ?? ''
        const { status, items } = reply(twin, id)
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ items }))
      })
      const rt = await createSeamScanRuntime({ target: origin })
      t.after(() => rt.dispose())
      const out = await rt.kernel.runProofScript({
        oracle: 'query_differential',
        mode: 'sqli_boolean',
        script: SCRIPT,
      })
      assert.equal(out.confirmed, twin === 'vulnerable', JSON.stringify(out))
      if (twin === 'filtered') assert.ok(refusals.filtered > 0, 'the filter refused a false arm')
    })
})
