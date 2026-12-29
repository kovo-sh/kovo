// @kernel @fixes kernel-r305-qa-batch-control-d293ed8faf6e-p0-aa65afb690 kernel-r305-qa-batch-control-d293ed8faf6e-p0-fb7e96ed15 kernel-r305-qa-c60-w3-batch-b894352d4ebc-p0-8ee3bac925 kernel-r305-qa-c60-w3-batch-b894352d4ebc-p0-020d82bd76
/**
 * R3-05 closed loop: a batch control never binds when an earlier request spelled its key with a raw `+`, when its answer
 * echoes its key beside a replay flag, or when another list of the request pairs with the narrowed ids. Family
 * `r305_dp_batch_key_and_zip` rebuilds each P0 from a confirming case, whose own twin still confirms.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DP_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dp-batch-key-and-zip-7f4981391e04.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const byId = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const SEED = byId('r305-recall-337b093d71-batch-echoed-key-tp')
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_dp_batch_key_and_zip',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
/** The round of `input` with this text of its exchanges replaced. */
const swap = (input: CorpusCase, from: string, to: string): CorpusCase => ({
  ...input,
  exchanges: JSON.parse(JSON.stringify(input.exchanges).replaceAll(from, to)),
})
const confirms = (c: CorpusCase, name: string): void => {
  const res = replayCase(c)
  assert.equal(res.confirmed, true, `${name} ${res.reason}`)
}

test('FP: every pinned round rejects', () => {
  for (const name of ['plus-key-query', 'replay-flag-beside-echo', 'cross-plane-lists'])
    assert.equal(replayCase(byId(`r305-batch-${name}-7f4981391e04-fp`)).confirmed, false, name)
})

test('every variant is registered, applies to the confirming seed, and no mutant confirms', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    Object.values(R305_DP_VARIANTS).flat(),
  )
  confirms(SEED, 'seed')
  for (const p of points) {
    assert.ok(twinOf(p, SEED), `${p.variant} applies`)
    for (const c of corpus.filter(x => x.side === 'tp')) {
      const twin = twinOf(p, c)
      if (twin) assert.equal(replayCase(twin).confirmed, false, `${p.variant} ${c.id}`)
    }
  }
})

test('TP twin: the same rounds confirm under another key, no replay, or one scalar operation', () => {
  const gone: Record<string, readonly [string, string]> = {
    primePlusKey: ['=Y2xlYW4+dHdpbg/ZHA==', '=b3RoZXI+dHdpbg/ZHA=='],
    flagReplayBesideEcho: ['\\"replayed\\":true', '\\"replayed\\":false'],
    zipIdsAndOps: ['ops=delete,read', 'ops=read'],
  }
  for (const p of points)
    confirms(swap(twinOf(p, SEED)!, ...gone[p.name]!), `${p.name} ${p.variant}`)
})

test('an earlier alias pair spelling a percent-encoded header key undecoded binds it', () => {
  const twin = twinOf(
    points.find(p => p.variant === 'query_alias')!,
    SEED,
  )!
  const encoded = swap(twin, 'Y2xlYW4+dHdpbg/ZHA==', 'op%2D7f31c2')
  assert.equal(replayCase(encoded).confirmed, false)
  confirms(swap(encoded, 'ref=op%2D7f31c2', 'ref=op%2D19ab44'), 'another key')
})
