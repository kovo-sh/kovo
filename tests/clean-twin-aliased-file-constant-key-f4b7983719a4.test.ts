// @kernel @fixes kernel-r305-qa-signed-links-e3f769551442-p0-60aa278716
/**
 * R3-05 closed loop for P0 kernel-r305-qa-signed-links-e3f769551442-p0-60aa278716: a control key without the requested
 * folder may be the requested file under a rewritten name. A key the probe answer repeats does not show otherwise, so an
 * open tree beside a preview key with a fixed root rejects. Seeds: the recorded `key_traversal` TPs, under mutator family
 * `r305_ch_aliased_file_constant_key`.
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
const REJECTED_BY: Readonly<Record<string, string>> = {
  neighbour_repeated: 'signed_url_ablation_unusable',
  earlier_file_listed: 'signed_url_ablation_unusable',
  plain_same_keys: 'signed_url_ablation_escaped',
  plain_file_rewritten: 'signed_url_ablation_escaped',
  plain_file_same_name: 'signed_url_ablation_escaped',
}
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_ch_aliased_file_constant_key',
)

test('FP: a repeated key never vouches for a file under a rewritten name, while each seed confirms', () => {
  assert.deepEqual(points.map(p => p.variant).sort(), Object.keys(REJECTED_BY).sort())
  for (const id of SEEDS) {
    const subject = seed(id)
    assert.equal(evaluateFuzzSubject(subject).confirmed, true, id)
    for (const p of points) {
      const r = p.mutate(subject)
      assert.ok(r.applied, `${p.variant} skips ${id}`)
      const v = evaluateFuzzSubject(r.mutated)
      assert.equal(v.confirmed, false, `${p.variant} of ${id}`)
      assert.equal(v.rejectedBy, REJECTED_BY[p.variant], `${p.variant} of ${id}`)
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
    }
  }
})

test('TP twin: the same answers confirm once the server refuses the plain folder', () => {
  for (const p of points.filter(x => REJECTED_BY[x.variant] === 'signed_url_ablation_unusable')) {
    const r = p.mutate(seed(SEEDS[0]!))
    assert.ok(r.applied && r.mutated.kind === 'oracle_input')
    const input = r.mutated.input as { probe: { requestBody: string } }
    const ablation = {
      ...input.probe,
      status: 403,
      requestBody: input.probe.requestBody.replace('../archive', 'archive'),
      responseBody: '{"error":"forbidden"}',
    }
    const v = evaluateFuzzSubject({ ...r.mutated, input: { ...input, ablation } })
    assert.equal(v.confirmed, true, `${p.variant}: ${v.rejectedBy}`)
  }
})
