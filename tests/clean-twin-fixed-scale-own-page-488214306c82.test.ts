// @kernel @fixes kernel-r305-qa-recall-owner-b7cd5c81fa93-p0-addcf644b7
// @fixes pmr-37a2b57c3196
/**
 * R3-05 closed loop: a record the reader's own page already held, its numbers in another spelling, never confirms as
 * `cross_tenant_read`. Family `r305_dp_fixed_scale_own_page` builds those twins from the corpus.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DJ_OWN_PAGE } from '../scripts/lib/clean-twin-mutators-r305-dj-nested-escaped-own-page-37a2b57c3196.mts'
import {
  R305_DP_VARIANTS,
  r305DpCarrier,
} from '../scripts/lib/clean-twin-mutators-r305-dp-fixed-scale-own-page-488214306c82.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { victimWrittenValues } from '../src/server/proof-kernel/owner-binding.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const seeds = corpus.filter(
  c =>
    c.side === 'tp' && c.proofReceipt?.vulnClass === 'cross_tenant_read' && replayCase(c).confirmed,
)
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_dp_fixed_scale_own_page',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'cross_tenant_read_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
/** The same round, the reader's own exchange replaced. */
const withOwnPage = (c: CorpusCase, id: string, parts: object): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x => (x.id === id ? { ...x, ...parts } : x)),
})
const OTHER = { amount: 1240.75, rate: 0.125 }

test('the pin rejects; it confirms once the page holds other numbers', () => {
  const pin = corpus.find(c => c.id === 'r305-fixed-scale-own-page-488214306c82-fp')!
  assert.equal(replayCase(pin).confirmed, false)
  const other = withOwnPage(pin, 'own_page', r305DpCarrier('prefixed_json', OTHER))
  assert.deepEqual(replayCase(other), { confirmed: true, reason: 'confirmed' })
})

test('every variant is registered', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    [...R305_DP_VARIANTS.respellPage],
  )
})

for (const v of R305_DP_VARIANTS.respellPage)
  test(`${v}: the reader's own numbers reject; other numbers in the same place confirm`, () => {
    const p = points.find(x => x.variant === v)!
    let applied = 0
    for (const c of seeds) {
      const twin = twinOf(p, c)
      if (!twin) continue
      applied += 1
      assert.equal(replayCase(twin).confirmed, false, c.id)
      const other = withOwnPage(twin, R305_DJ_OWN_PAGE, r305DpCarrier(v, OTHER))
      assert.deepEqual(replayCase(other), { confirmed: true, reason: 'confirmed' }, c.id)
      assert.equal(twinOf(p, twin), null, 'never mutates twice')
    }
    assert.ok(applied > 0, 'applies')
  })

const step = (id: string, handle: string, over: Partial<ImpactStep>): ImpactStep => ({
  ...{ id, arm: 'control', method: 'POST', route: '/api/rates', pathAndQuery: '/api/rates' },
  status: 201,
  actor: { handle, role: 'member', tenant: handle, auth: 'bearer', sameSite: null },
  ...{ json: { ok: true }, body: '{"ok":true}', requestHeaders: {} },
  responseHeaders: { 'content-type': 'application/json' },
  ...over,
})
/** What is left of `value`, written by the victim, once the reader was served `script`. */
const left = (value: unknown, script: string): string[] => {
  const probe = step('prb', 'reader', { arm: 'probe', method: 'GET', status: 200 })
  const page = step('page', 'reader', {
    ...{ method: 'GET', status: 200, json: undefined, body: script },
    responseHeaders: { 'content-type': 'application/javascript' },
  })
  const write = step('w', 'victim', { requestBody: JSON.stringify({ value }) })
  return [
    ...victimWrittenValues({
      ...{ probe, steps: [write, page, probe], isUnread: () => false },
      isVictim: a => a.handle === 'victim',
      isWrite: s => s.method === 'POST',
    }),
  ]
}
const SAME: readonly (readonly [unknown, string])[] = [
  [12.5, 'a=0012.50'],
  [-12.5, 'a=-12.50'],
  [12.5, 'a=9-12.50'],
  [2.5, 'a="1.50..2.50"'],
  [0.5, 'if(a)return.5'],
  [1240, 'a=1.24e3'],
  [1240, 'a=1240n'],
  [31, 'a=0x1F'],
  [0.1, 'a=0.1000000000000000055'],
  ['12.50', 'a=12.5'],
  ['1.0', 'a=1'],
  // A BigInt literal counts in full: a JSON writer sends such an ID as a string.
  ['9007199254740993', 'a=9007199254740993n'],
  ['-9007199254740993', 'a=-9007199254740993n'],
  ['9007199254740993', 'a=0x20000000000001n'],
]
for (const [value, script] of SAME)
  test(`clean twin: ${script} holds ${JSON.stringify(value)}`, () =>
    assert.deepEqual(left(value, script), []))
const DIFFERENT: readonly (readonly [unknown, string])[] = [
  [7, 'at="2026-07-05T07:07:07Z"'],
  [12.5, 'a="x12.50";b=112.50;c=12.505'],
  [-12.5, 'a=12.50'],
  // As doubles these two IDs are equal.
  ['1844674407370955121', 'a=1844674407370955123'],
  ['1844674407370955121', 'a=1844674407370955123n'],
]
for (const [value, script] of DIFFERENT)
  test(`TP: ${script} does not hold ${JSON.stringify(value)}`, () =>
    assert.deepEqual(left(value, script), [String(value)]))

test('a long digit run is read in linear time', () =>
  assert.deepEqual(left('Kestrel 5512', `a="${'1'.repeat(500_000)}x"`), ['kestrel 5512']))

test('a long BigInt literal is read in full without stalling', () =>
  assert.deepEqual(left('Kestrel 5512', `a=0x${'f'.repeat(500_000)}n`), ['kestrel 5512']))
