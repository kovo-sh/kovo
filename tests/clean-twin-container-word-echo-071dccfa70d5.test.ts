/**
 * @kernel R3-05 rule 8 closed loop for P0s kernel-r305-qa-owner-planted-985da41f1e48-p0-0658f9022a and -p0-4244f36c81: an
 * owner moves the container of the planted record, named by a word, under a parent that is already shared. The word was
 * dropped as its path's own-id echo, so the move read as a share of the parent alone and the inherited read confirmed.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_BW_MOVE_ID } from '../scripts/lib/clean-twin-mutators-r305-bw-container-word-echo-071dccfa70d5.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const byId = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const SEED = byId('aks-w1d-composite-authz-terminal-tp')
const PINS = ['create', 'write'].map(side =>
  byId(`r305-owner-planted-${side}-container-echo-071dccfa70d5-fp`),
)
/** `c` with the owner's move sent as given. */
const withMove = (c: CorpusCase, pathAndQuery: string, requestJson: object): CorpusCase =>
  ({
    ...c,
    exchanges: c.exchanges.map(e =>
      e.id === R305_BW_MOVE_ID ? { ...e, pathAndQuery, requestJson } : e,
    ),
  }) as CorpusCase

test('FP pins: a move of the container a body names by its word explains the read', () => {
  for (const pin of PINS) assert.equal(replayCase(pin).confirmed, false, pin.id)
})

test('clean twin: every spelling of the typed echo keeps the move suspect', () => {
  for (const echo of [
    { workspace_id: 'hafen' },
    { workspaceId: 'hafen' },
    { workspace: { id: 'hafen' } },
  ]) {
    const c = withMove(PINS[1]!, '/api/workspaces/hafen/move', {
      ...echo,
      parent_id: 'inv_9Zx8Cv7b',
    })
    assert.equal(replayCase(c).confirmed, false, JSON.stringify(echo))
  }
})

test('TP twin: a write that names only sibling objects still explains nothing', () => {
  const other = 'inv_3Rt6Yh2n'
  for (const pin of PINS) {
    const writes: readonly (readonly [string, object])[] = [
      ['/api/shares', { parent_id: 'inv_9Zx8Cv7b' }],
      [`/api/invoices/${other}/move`, { invoice_id: other, parent_id: 'inv_9Zx8Cv7b' }],
    ]
    for (const [path, body] of writes) {
      const r = replayCase(withMove(pin, path, body))
      assert.equal(r.confirmed, true, `${pin.id} ${path}: ${r.reason}`)
    }
  }
})

test('clean twin Family BW: every variant applies to the read TP and rejects', () => {
  assert.equal(replayCase(SEED).confirmed, true)
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_bw_container_word_echo',
  )
  assert.deepEqual(points.map(p => p.variant).sort(), ['create_echo', 'write_echo'])
  for (const p of points) {
    const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: SEED })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', p.variant)
    assert.equal(replayCase(r.mutated.input as CorpusCase).confirmed, false, p.variant)
  }
})
