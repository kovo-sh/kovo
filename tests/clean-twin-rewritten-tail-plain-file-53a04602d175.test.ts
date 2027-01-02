// @kernel @fixes kernel-r305-qa-signed-links-57a935055278-p0-fc49145952
/**
 * R3-05 closed loop for P0 kernel-r305-qa-signed-links-57a935055278-p0-fc49145952: a plain key that opens the plain
 * folder at or above the probe depth may be the plain file under a rewritten tail. It contradicts the climb and is never
 * skipped as an asset. Seeds: the recorded `key_traversal` TPs, under mutator family
 * `r305_cj_rewritten_tail_plain_file`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'

interface CorpusCase {
  readonly exchanges: readonly {
    readonly arm: string
    readonly method: string
    readonly pathAndQuery: string
    readonly status: number
    readonly requestJson: unknown
    readonly body: string
  }[]
}
const seed = (id: string): FuzzSubject => {
  const url = new URL(`./parity/corpus/${id}.json`, import.meta.url)
  const { exchanges } = JSON.parse(readFileSync(url, 'utf8')) as CorpusCase
  const arm = (name: string) => {
    const x = exchanges.find(e => e.arm === name)
    assert.ok(x, `${id}: ${name}`)
    return {
      origin: 'https://media-app.example.test',
      method: x.method,
      pathAndQuery: x.pathAndQuery,
      status: x.status,
      actorHandle: 'member_a',
      requestBody: JSON.stringify(x.requestJson),
      responseBody: x.body,
    }
  }
  const input = { control: arm('control'), probe: arm('probe') }
  return { kind: 'oracle_input', oracle: 'signed_url_mint', input }
}
const SEEDS = [
  'bh55-signed-url-sibling-prefix-real-escape-twin-tp',
  'bh59-signed-url-per-request-folder-escape-twin-tp',
]
const VARIANTS = ['head_rewritten', 'tail_above_probe', 'tail_nested_root', 'tail_same_depth']
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cj_rewritten_tail_plain_file',
)

test('FP: a plain file under a rewritten tail is never skipped as an asset, while each seed confirms', () => {
  assert.deepEqual(points.map(p => p.variant).sort(), VARIANTS)
  for (const id of SEEDS) {
    const subject = seed(id)
    assert.equal(evaluateFuzzSubject(subject).confirmed, true, id)
    for (const p of points) {
      const r = p.mutate(subject)
      assert.ok(r.applied, `${p.variant} skips ${id}`)
      const v = evaluateFuzzSubject(r.mutated)
      assert.equal(v.confirmed, false, `${p.variant} of ${id}`)
      assert.equal(v.rejectedBy, 'signed_url_ablation_escaped', `${p.variant} of ${id}`)
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
    }
  }
})

test('TP twin: the same answers confirm when the repeated key is an asset outside the plain folder', () => {
  for (const p of points) {
    const r = p.mutate(seed(SEEDS[0]!))
    assert.ok(r.applied)
    const text = JSON.stringify(r.mutated)
    const asset = JSON.parse(
      text
        .replaceAll('files/shared/documents/file.bin', 'public/img/logo.png')
        .replaceAll('shared/documents/file.bin', 'public/img/logo.png')
        .replaceAll('library/documents/file.bin', 'public/img/logo.png'),
    ) as FuzzSubject
    const v = evaluateFuzzSubject(asset)
    assert.equal(v.confirmed, true, `${p.variant}: ${v.rejectedBy}`)
  }
})
