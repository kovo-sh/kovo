// @kernel @fixes pmr-8a74d66a94b7
/**
 * R3-05 closed loop: a letter-only handle a stream issues to the prober stays the prober's identity, whatever text holds it
 * (two JSON documents, a framed document, HTML, key=value, a greeting). Family `r305_cj_malformed_stream_leaf` has the
 * owner's setup name that handle, so every mutant must reject; a stream that never named it still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_CJ_HANDLE,
  R305_CJ_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-cj-malformed-stream-leaf-8a74d66a94b7.mts'
import { patchExchanges, type FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

const caseOf = (id: string): PinnedCorpusCase =>
  JSON.parse(readFileSync(`tests/parity/corpus/${id}.json`, 'utf8')) as PinnedCorpusCase
const PINS = {
  'r305-sse-malformed-event-quoted-leaf-8a74d66a94b7-fp': /prober_identity_in_anchor/,
  'r305-sse-review-escaped-mailbox-per-line-8a74d66a94b7-fp': /prober_identity_in_anchor/,
  'r305-sse-structured-text-handle-seated-8a74d66a94b7-fp': /prober_identity_in_window_write/,
  'r305-sse-greeting-handle-seated-8a74d66a94b7-fp': /prober_identity_in_window_write/,
}
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cj_malformed_stream_leaf',
)
function seed(): FuzzSubject {
  const c = caseOf('v10-tenancy-canary-sanitized-subset-full-object-read-tp')
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
  return { kind: 'oracle_input', oracle: 'tenancy_canary', input: structuredClone(input) }
}
const judge = (input: unknown) => judgeRecordedGrants(input as TenancyCanaryInput)
const inputOf = (s: FuzzSubject): unknown => {
  assert.ok(s.kind === 'oracle_input')
  return s.input
}
const UNNAMED = 'data: Connected to notifications.\n\n'

test('FP pin: a record that names the handle a stream issued to the reader rejects', () => {
  for (const [id, veto] of Object.entries(PINS)) {
    const v = judge(corpusTenancyInput(caseOf(id)))
    assert.equal(v.confirmed, false, id)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', id)
    assert.match(v.reason, veto, id)
  }
})

test('TP twin: the same rounds confirm when the stream never named the handle', () => {
  for (const id of Object.keys(PINS)) {
    const c = caseOf(id)
    const exchanges = c.exchanges.map(x => (x.id === 'stream' ? { ...x, body: UNNAMED } : x))
    const v = judge(corpusTenancyInput({ ...c, exchanges }))
    assert.equal(v.confirmed, true, `${id}: ${v.reason}`)
  }
})

test('family r305_cj_malformed_stream_leaf: the seed confirms and every mutant rejects', () => {
  assert.equal(judge(inputOf(seed())).confirmed, true)
  assert.equal(points.length, R305_CJ_VARIANTS.nameHandleOfMalformedStream.length)
  for (const p of points) {
    const label = String(p.variant)
    const r = p.mutate(seed())
    assert.ok(r.applied, `${label}: ${r.applied ? '' : r.reason}`)
    const v = judge(inputOf(r.mutated))
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', label)
    assert.match(v.reason, /prober_identity_in_anchor/, label)
    const greeted = judge(
      patchExchanges(inputOf(r.mutated), x =>
        x.path === '/events' ? { ...x, responseBody: UNNAMED } : null,
      ),
    )
    assert.equal(greeted.confirmed, true, `${label}: ${greeted.reason}`)
  }
})

test('family r305_cj_malformed_stream_leaf skips a subject that is no read-mode tenancy input', () => {
  for (const oracle of ['intra_tenant_rbac', 'tenancy_canary'] as const)
    assert.equal(points[0]!.mutate({ kind: 'oracle_input', oracle, input: {} }).applied, false)
})
