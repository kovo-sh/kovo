// @kernel
/**
 * R3-05 closed loop for P0 kernel-r305-qa-route-keyed-b-4de5cf6afc88-p0-84faca2724: a selector header repeated under two
 * spellings is order-significant (RFC 9110 5.3), so an arm that sends the repeat in the opposite order may address another
 * object and never binds. Family `r305_dq_repeated_selector_order` rebuilds the round from every confirming corpus pin.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_DQ_VARIANTS,
  repeatSelector,
} from '../scripts/lib/clean-twin-mutators-r305-dq-repeated-selector-order-130d7e9a9e81.mts'
import { isRec, type FuzzSubject, type MutationResult } from '../scripts/lib/clean-twin-subject.mts'
import { loadCorpus } from '../scripts/lib/tp-invariance-replay.mts'
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../src/server/kernel/oracles/protocol-state.ts'
import {
  nonCredHeadersCover,
  nonCredHeadersMatch,
} from '../src/server/kernel/support/request-credentials.ts'

const plane = (...lines: readonly (readonly [string, string])[]) => ({
  requestHeaders: Object.fromEntries(lines),
  attestedAuthHeaders: [],
})
const [A, B, OTHER] = [
  ['X-Org-Id', 'org-a'],
  ['x-org-id', 'org-b'],
  ['x-client', 'web'],
] as const
const noSkip = () => false

test('@kernel FP: a repeat in the opposite order never binds, on either comparator', () => {
  assert.equal(nonCredHeadersMatch(plane(A, B), plane(B, A)), false)
  assert.equal(nonCredHeadersCover(plane(A, B), plane(B, A), noSkip), false)
})

test('@kernel TP twin: the same repeat binds wherever unrelated headers stand', () => {
  assert.equal(nonCredHeadersMatch(plane(A, B, OTHER), plane(OTHER, A, B)), true)
  assert.equal(nonCredHeadersMatch(plane(A, OTHER, B), plane(A, B, OTHER)), true)
  assert.equal(nonCredHeadersCover(plane(A, B, OTHER), plane(OTHER, A, B), noSkip), true)
})

test('@kernel FP: a masked value never binds beside a repeat, on either comparator', () => {
  for (const masked of [plane(A, B, ['x-tenant', '[redacted]']), plane(A, ['x-org-id', '***'])]) {
    assert.equal(nonCredHeadersMatch(masked, masked), false)
    assert.equal(nonCredHeadersCover(masked, masked, noSkip), false)
  }
  // An anonymous control that drops the masked header still cannot prove what it dropped.
  assert.equal(
    nonCredHeadersCover(plane(A, B, ['x-tenant', '[redacted]']), plane(A, B), noSkip),
    false,
  )
})

const ORACLES: readonly unknown[] = ['step_up_bypass', 'authority_twin_mass_assign']
const verdictOf = (s: FuzzSubject): boolean => {
  assert.ok(s.kind === 'oracle_input')
  const request = { oracle: s.oracle, input: s.input } as ProtocolStateOracleRequest
  return evaluateProtocolStateOracle(request).confirmed
}
const mutantOf = (r: MutationResult): FuzzSubject | null => (r.applied ? r.mutated : null)

test('@kernel TP twin: visible selectors beside a repeat confirm, and masking one rejects at the target', () => {
  const pin = loadCorpus(new URL('..', import.meta.url).pathname).find(
    c => c.id === 'r305-masked-selector-beside-repeat-4de5cf6afc88-fp',
  )
  const rounds: unknown = pin && Object.entries(pin).find(([k]) => k === 'r305Pins')?.[1]
  assert.ok(Array.isArray(rounds))
  assert.equal(rounds.length, 3)
  for (const r of rounds) {
    const request = { oracle: r.oracle, input: r.input } as ProtocolStateOracleRequest
    const verdict = evaluateProtocolStateOracle(request)
    assert.equal(verdict.confirmed, r.side === 'tp', r.id)
    assert.equal(verdict.rejectedBy ?? undefined, r.expectedRejectedBy, r.id)
  }
})

/** Every recorded round of the two judges that still confirms once each arm repeats the selector in one order. */
const seeds = loadCorpus(new URL('..', import.meta.url).pathname).flatMap(c =>
  Object.values(c)
    .flatMap((v): unknown[] => (Array.isArray(v) ? v : []))
    .flatMap(p => {
      if (!isRec(p) || p.side !== 'tp' || !ORACLES.includes(p.oracle)) return []
      const subject = { kind: 'oracle_input', oracle: String(p.oracle), input: p.input } as const
      const twin = mutantOf(repeatSelector(subject, null))
      return twin !== null && verdictOf(twin) ? [{ id: `${c.id}#${String(p.id)}`, subject }] : []
    }),
)

test('@kernel FP: family r305_dq_repeated_selector_order, every mutant of a confirming round rejects', () => {
  const family = CLEAN_TWIN_MUTATORS.filter(
    m => mutatorCategoryOf(m.name) === 'r305_dq_repeated_selector_order',
  )
  assert.equal(family.length, R305_DQ_VARIANTS.swapRepeatedSelector.length)
  const reached = new Set<string>()
  for (const { id, subject } of seeds)
    for (const m of family) {
      const mutant = mutantOf(m.mutate(subject))
      if (mutant === null) continue
      assert.equal(verdictOf(mutant), false, `${id} ${String(m.variant)}`)
      reached.add(`${subject.oracle} ${String(m.variant)}`)
    }
  assert.deepEqual([...reached].sort(), [
    'authority_twin_mass_assign after_readback',
    'authority_twin_mass_assign before_readback',
    'step_up_bypass after_readback',
    'step_up_bypass before_readback',
    'step_up_bypass denied_control',
  ])
})
