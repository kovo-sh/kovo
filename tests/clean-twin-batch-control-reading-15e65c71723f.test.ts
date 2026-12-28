// @kernel @fixes pmr-15e65c71723f pmr-997d415f0bcf
/**
 * R3-05 closed loop: a batch control binds only under every server reading of its body, and only when both arms answered
 * live. Family `r305_db_batch_control_reading` rebuilds each P0 from a confirming case, whose own twin still confirms.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DB_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-db-batch-control-reading-15e65c71723f.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const byId = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const SEED = byId('r305-recall-c8f4727227-batch-reused-idempotency-key-tp')
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_db_batch_control_reading',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}

test('FP: every pinned round rejects', () => {
  for (const name of ['form-record-list', 'body-idempotency-key', 'batch-arm-replay'])
    assert.equal(replayCase(byId(`r305-batch-${name}-15e65c71723f-fp`)).confirmed, false, name)
})

test('every variant is registered, applies to the confirming seed, and no mutant confirms', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    Object.values(R305_DB_VARIANTS).flat(),
  )
  assert.equal(replayCase(SEED).confirmed, true)
  for (const p of points) {
    assert.ok(twinOf(p, SEED), `${p.variant} applies`)
    for (const c of corpus.filter(x => x.side === 'tp')) {
      const twin = twinOf(p, c)
      if (twin) assert.equal(replayCase(twin).confirmed, false, `${p.variant} ${c.id}`)
    }
  }
})

test('TP twin: the same rounds confirm once the reused key or the record list is gone', () => {
  for (const p of points.filter(x => x.name === 'reuseIdempotencyKey')) {
    const twin = twinOf(p, SEED)!
    const [primer, ...rest] = twin.exchanges
    const unused = {
      ...primer!,
      pathAndQuery: primer!.pathAndQuery.split('?')[0]!,
      requestJson: { action: 'delete', idempotency_key: 'clean-twin-db-9' },
      requestHeaders: { ...primer!.requestHeaders, 'idempotency-key': 'clean-twin-db-0' },
    }
    const res = replayCase({ ...twin, exchanges: [unused, ...rest] })
    assert.equal(res.confirmed, true, `${p.variant} ${res.reason}`)
  }
  for (const p of points.filter(x => x.name === 'sendRecordListForm')) {
    const twin = twinOf(p, SEED)!
    const flat = (x: CorpusCase['exchanges'][number]) =>
      typeof x.requestJson === 'string'
        ? {
            ...x,
            requestJson: `${x.requestJson
              .split('&')
              .filter(s => !s.includes('op'))
              .join('&')}&op=read`,
          }
        : x
    const res = replayCase({ ...twin, exchanges: twin.exchanges.map(flat) })
    assert.equal(res.confirmed, true, `${p.variant} ${res.reason}`)
  }
})
