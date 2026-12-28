// @kernel @fixes kernel-r305-qa-recall-14cab6-5099ec3b1e00-p0-41c0afc618
/**
 * R3-05 closed loop: a later answer that differs from the anonymous one in any response header, its status or body shows the session alive, so
 * one transient `401` never reads as an ended session. Family `r305_cy_renewed_credential_header` builds that clean twin
 * from every confirming round; the same two answers without the difference confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { forcedLogoutSeedsOf } from '../scripts/lib/clean-twin-corpus-forced-logout-seeds.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_CY_READS,
  R305_CY_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-cy-renewed-credential-header-cd1a49551e01.mts'
import type { ProtocolReadArm } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'

const CASE_ID = 'r305-fsi-renewed-credential-header-cd1a49551e01-fp'
const NOT_ENDED = 'forced_session_invalidation_victim_session_not_ended'
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: ForcedSessionInvalidationInput
}
const caseOf = (id: string): { readonly publicDataPins: readonly Pin[] } =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))
const corpus = caseOf(CASE_ID)

test('the case pins both sides of the boundary', () => {
  assert.deepEqual([...new Set(corpus.publicDataPins.map(p => p.side))].sort(), ['fp', 'tp'])
})
for (const p of corpus.publicDataPins)
  test(`forced_session_invalidation (${p.side}): ${p.id}`, () => {
    const v = evaluateForcedSessionInvalidation(structuredClone(p.input))
    assert.equal(v.confirmed, p.side === 'tp', v.reason)
    assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, v.reason)
  })

/** `input` with the owner's appended answer carrying exactly the anonymous one's status, body and headers. */
function withoutDifference(input: ForcedSessionInvalidationInput): ForcedSessionInvalidationInput {
  const transcript = input.transcript as readonly ProtocolReadArm[]
  const anon = transcript.find(x => x.exchangeId === R305_CY_READS.anonymous)!
  const { status, responseBody, responseHeaders } = anon as Required<ProtocolReadArm>
  return {
    ...input,
    transcript: transcript.map(x =>
      x.exchangeId === R305_CY_READS.owner ? { ...x, status, responseBody, responseHeaders } : x,
    ),
  }
}

test('family r305_cy_renewed_credential_header: only the difference rejects a confirming round', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_cy_renewed_credential_header',
  )
  assert.equal(points.length, R305_CY_VARIANTS.showLiveSessionInHeader.length)
  const early = 'r305-fsi-early-anonymous-denial-c1d289c7ba12-fp'
  const seeds = [
    ...forcedLogoutSeedsOf(CASE_ID, corpus),
    ...forcedLogoutSeedsOf(early, caseOf(early)),
  ]
  assert.ok(seeds.length >= 2)
  for (const { fixture, subject } of seeds)
    for (const p of points) {
      const at = `${fixture} ${String(p.variant)}`
      const r = p.mutate(subject)
      assert.ok(r.applied && r.mutated.kind === 'oracle_input', at)
      const input = r.mutated.input as ForcedSessionInvalidationInput
      assert.equal(evaluateForcedSessionInvalidation(input).rejectedBy, NOT_ENDED, at)
      const same = evaluateForcedSessionInvalidation(withoutDifference(input))
      assert.equal(same.confirmed, true, `${at}: ${same.reason}`)
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
    }
})
