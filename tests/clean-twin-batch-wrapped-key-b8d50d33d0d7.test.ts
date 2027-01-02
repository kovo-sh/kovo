// @kernel @fixes pmr-b8d50d33d0d7
/**
 * R3-05 closed loop: an earlier request binds a keyed control's `Idempotency-Key` also when an idempotency-named field
 * holds it inside a longer value, or when markup may hide it. Family
 * `r305_df_batch_wrapped_key` rebuilds the P0s from confirming cases. Also kernel-r305-qa-batch-control-d293ed8faf6e-p0-5eea7d657f and -p0-378f31df57.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DF_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-df-batch-wrapped-key-b8d50d33d0d7.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

type Exchange = CorpusCase['exchanges'][number]
const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const byId = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const SEED = byId('r305-recall-337b093d71-batch-echoed-key-tp')
const PIN = byId('r305-batch-wrapped-idempotency-key-b8d50d33d0d7-fp')
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_df_batch_wrapped_key',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
const confirmed = (c: CorpusCase): boolean => replayCase(c).confirmed
/** The pinned round, its earlier delete sent with this `Idempotency-Key`. */
const afterKey = (key: string): boolean =>
  confirmed({
    ...PIN,
    exchanges: PIN.exchanges.map((x, i) =>
      i === 0 ? { ...x, requestHeaders: { ...x.requestHeaders, 'idempotency-key': key } } : x,
    ),
  })

test('FP: both pinned rounds reject', () => {
  assert.equal(confirmed(PIN), false)
  assert.equal(confirmed(byId('r305-batch-xml-entity-key-b8d50d33d0d7-fp')), false)
})

const wrapped: Record<string, (key: string) => string> = {
  bare: k => k,
  quoted: k => `"${k}"`,
  'a list member': k => `op-000001, ${k}`,
  'scheme-prefixed': k => `token ${k}`,
  'a quoted item with a parameter': k => `"${k}";v=1`,
  'a bare item with a parameter': k => `${k};v=1`,
  'a named pair': k => `key=${k}`,
  'a parameterised list member': k => `op-000001, "${k}";v=1`,
  'an unpaired quote': k => `x"${k}`,
  'percent-encoded alone': k => k.replace('-', '%2D'),
  scoped: k => `org-a:delete:${k}`,
  'an embedded document': k => `{"token":"${k}"}`,
  'percent-encoded': k => `token%20${k.replace('-', '%2D')}`,
}
for (const [name, wrap] of Object.entries(wrapped))
  test(`${name}: the control key refuses; another key confirms`, () => {
    assert.equal(afterKey(wrap('op-7f31c2')), false)
    assert.equal(afterKey(wrap('OP-7F31C2')), false)
    assert.equal(afterKey(wrap('op-19ab44')), true)
  })

test('TP: a longer plain key that only starts or ends with the control key is another key', () => {
  for (const key of ['op-7f31c2-delete', 'run-op-7f31c2', '"op-7f31c2_delete"'])
    assert.equal(afterKey(key), true, key)
})

test('every variant is registered, applies to the confirming seed, and no mutant confirms', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    Object.values(R305_DF_VARIANTS).flat(),
  )
  assert.equal(confirmed(SEED), true)
  for (const p of points) {
    assert.ok(twinOf(p, SEED), `${p.variant} applies`)
    for (const c of corpus.filter(x => x.side === 'tp')) {
      const twin = twinOf(p, c)
      if (twin) assert.equal(confirmed(twin), false, `${p.variant} ${c.id}`)
    }
  }
})

test('TP twin: every mutant confirms once its earlier exchange wraps another key', () => {
  for (const p of points.filter(x => x.name === 'wrapNamedKey')) {
    const [primer, ...rest] = twinOf(p, SEED)!.exchanges
    const other = JSON.parse(
      JSON.stringify(primer).replaceAll('clean-twin-df-1', 'clean-twin-df-9'),
    ) as Exchange
    const res = replayCase({ ...SEED, exchanges: [other, ...rest] })
    assert.equal(res.confirmed, true, `${p.variant} ${res.reason}`)
  }
})

/** The entity pin, its earlier XML delete naming its key by this text. */
const afterXml = (key: string): boolean => {
  const pin = byId('r305-batch-xml-entity-key-b8d50d33d0d7-fp')
  return confirmed({
    ...pin,
    exchanges: pin.exchanges.map((x, i) =>
      i === 0 ? { ...x, requestJson: `<delete><key>${key}</key></delete>` } : x,
    ),
  })
}
test('XML markup that may hide a key refuses; plain XML naming another key confirms', () => {
  for (const key of ['op&amp;7f31c2', 'op<![CDATA[&]]>7f31c2', 'op<?x?>-19ab44', 'a &lt; b'])
    assert.equal(afterXml(key), false, key)
  assert.equal(afterXml('op-19ab44'), true)
})
