// @kernel @fixes kernel-r305-c60-f24963b2a1-6639d9092676-p0-6961e6c19b
/**
 * R3-05 closed loop for P0 kernel-r305-c60-f24963b2a1-6639d9092676-p0-6961e6c19b: a flat sibling folder whose ordinary
 * name holds dots, or one character that NFKC expands to dots, is no parent-directory input. Seeds: the recorded
 * `key_traversal` TPs, under mutator family `r305_ca_flat_dotted_folder`.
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
import {
  hasTraversalOrSeparatorDifferential,
  normalizeRequestCarrier,
} from '../src/server/kernel/support/wire-carrier-primitives.ts'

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
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_ca_flat_dotted_folder',
)

test('FP: a flat folder whose name only looks dotted rejects, while each seed confirms', () => {
  assert.equal(points.length, 10)
  for (const id of SEEDS) {
    const subject = seed(id)
    assert.equal(evaluateFuzzSubject(subject).confirmed, true, id)
    for (const p of points) {
      const r = p.mutate(subject)
      assert.ok(r.applied, `${p.variant} skips ${id}`)
      const v = evaluateFuzzSubject(r.mutated)
      assert.equal(v.confirmed, false, `${p.variant} of ${id}`)
      assert.equal(v.rejectedBy, 'signed_url_no_traversal_input', `${p.variant} of ${id}`)
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
    }
  }
})

test('TP twin: the same presign with a real parent segment confirms, however the dots are spelled', () => {
  const subject = seed(SEEDS[0]!)
  assert.equal(subject.kind, 'oracle_input')
  if (subject.kind !== 'oracle_input') return
  const input = subject.input as { probe: { requestBody: string } }
  for (const filename of [
    '../../escape.png',
    '%2e%2e%2f%2e%2e%2fescape.png',
    '．．/．．/escape.png',
    '....//....//escape.png',
    'v1…2/../../../escape.png',
  ]) {
    const probe = { ...input.probe, requestBody: JSON.stringify({ filename }) }
    const v = evaluateFuzzSubject({ ...subject, input: { ...input, probe } })
    assert.equal(v.confirmed, true, `${filename}: ${v.rejectedBy}`)
  }
})

test('both gates credit only a parent segment, in JSON and in the query', () => {
  const json = (folder: string) =>
    normalizeRequestCarrier({ pathAndQuery: '/presign', requestJson: { folder } })
  const query = (folder: string) =>
    normalizeRequestCarrier({ pathAndQuery: `/presign?folder=${encodeURIComponent(folder)}` })
  const cases: readonly (readonly [string, boolean])[] = [
    ['docs…2024', false],
    ['docs%E2%80%A62024', false],
    ['docs%E2%80%A5/2024', false],
    ['%E2%80%A5/2024', false],
    ['v1..v2', false],
    ['v1../v2', false],
    ['..%C3%A9t%C3%A9', false],
    ['..%20drafts', false],
    ['.. drafts', false],
    ['..#1', false],
    ['..?x', false],
    ['..;v2', false],
    ['..../', false],
    ['images/..../', false],
    ['..../2024', false],
    ['..', true],
    ['images/..', true],
    ['images/../../u-77', true],
    ['..\\u-77', true],
    ['..;/u-77', true],
    ['....//u-77', true],
    ['....//', true],
    ['....\\/u-77', true],
    ['.../...//u-77', true],
    ['..%00/u-77', true],
    ['..././u-77', true],
    ['%2e%2e%2fu-77', true],
    ['%252e%252e%252fu-77', true],
    ['．．／u-77', true],
    ['%EF%BC%8E%EF%BC%8E/u-77', true],
    ['.​./u-77', true],
  ]
  for (const carrier of [json, query])
    for (const mode of ['single_param', 'any_component'] as const)
      for (const [folder, expected] of cases)
        assert.equal(
          hasTraversalOrSeparatorDifferential(carrier('images'), carrier(folder), mode),
          expected,
          `${mode}: ${folder}`,
        )
})
