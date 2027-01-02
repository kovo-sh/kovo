// @kernel @fixes kernel-r305-qa-recall-337b09-4194cb44cd5c-p0-9c043c5bfb
/**
 * R3-05 closed loop: a keyed batch arm answered live only when no earlier exchange bound its key, under any name. Family
 * `r305_dd_batch_alias_key` rebuilds the P0 from confirming cases, whose own twins still confirm.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DD_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dd-batch-alias-key-6b15d8210db6.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

type Exchange = CorpusCase['exchanges'][number]
const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const byId = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const SEED = byId('r305-recall-337b093d71-batch-echoed-key-tp')
const PIN = byId('r305-batch-alias-key-echo-6b15d8210db6-fp')
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_dd_batch_alias_key',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
/** `c` with its first exchange changed. */
const withFirst = (c: CorpusCase, over: Partial<Exchange>): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map((x, i) => (i === 0 ? { ...x, ...over } : x)),
})
const confirmed = (c: CorpusCase): boolean => replayCase(c).confirmed
const JSON_TYPE = { 'content-type': 'application/json' }

test('FP: the pinned round rejects; its noisy twin whose earlier exchange binds another key confirms', () => {
  assert.equal(confirmed(PIN), false)
  assert.equal(
    confirmed(
      withFirst(PIN, {
        requestHeaders: { ...JSON_TYPE, 'x-request-token': 'op-19ab44' },
        responseHeaders: { ...JSON_TYPE, 'idempotency-key': 'op-19ab44' },
      }),
    ),
    true,
  )
})

test('every variant is registered, applies to the confirming seed, and no mutant confirms', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    Object.values(R305_DD_VARIANTS).flat(),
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

test('TP twin: every mutant confirms once its earlier exchange holds another key', () => {
  for (const p of points) {
    const twin = twinOf(p, SEED)!
    const [primer, ...rest] = twin.exchanges
    const other = JSON.parse(
      JSON.stringify(primer).replaceAll(/clean-twin-dd-\d/g, 'clean-twin-dd-9'),
    ) as Exchange
    const res = replayCase({ ...twin, exchanges: [other, ...rest] })
    assert.equal(res.confirmed, true, `${p.variant} ${res.reason}`)
  }
})

test('an earlier answer naming the key in a JSON member, or hiding its members, refuses', () => {
  const answers: Record<string, readonly [body: string, confirms: boolean]> = {
    'the control key': ['{"error":"forbidden","meta":{"idempotencyKey":"op-7f31c2"}}', false],
    'a repeated member': ['{"error":"forbidden","error":"denied"}', false],
    'another key': ['{"error":"forbidden","meta":{"idempotencyKey":"op-19ab44"}}', true],
    'no JSON at all': ['<p>Forbidden</p>', true],
  }
  for (const [name, [body, confirms]] of Object.entries(answers))
    assert.equal(confirmed(withFirst(SEED, { body })), confirms, name)
})
