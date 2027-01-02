/**
 * @kernel
 * R3-05 closed loop (rule 8) for P0 `kernel-r305-fl-anchor-prg-li-07c1f19092b0-p0-7e7b2ffd60`: clean-twin Family Z
 * (`listLetterSiblingOnPrgLanding`, `scripts/lib/clean-twin-mutators-r305-z-prg-letter-sibling.mts`) appends, to every
 * HTML page served on a PRG `Location` path, a link swapping the digit-bearing id slot for a letter-only sibling id.
 * The seed is the corpus pin `r305-fl-anchor-prg-letter-sibling-f6ce15281007-fp` with its sibling listing removed and
 * its nav moved off the id slot (the digit-id landing page renders the canary beside links outside `/console/entries/*`
 * only): it stays an open policy, and so must every Family Z mutant (nothing binds a landing page any more),
 * so a later class-based route-word skip at the id slot, or an exemption for the create's own target path
 * (`create_target`: the create is submitted to the listed letter-only sibling's path), fails the pre-check.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  CLEAN_TWIN_MUTATORS,
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_Z_SIBLING } from '../scripts/lib/clean-twin-mutators-r305-z-prg-letter-sibling.mts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PIN = 'tests/parity/corpus/r305-fl-anchor-prg-letter-sibling-f6ce15281007-fp.json'
const SIBLING_LINK = '<a href="/console/entries/edfacbdaeb">'
const NAV_LINK = '<a href="/console/entries/new">'

/** The pin's board page with its sibling listing dropped and its create nav link moved off the id slot. */
function seed(): FuzzSubject {
  const c = JSON.parse(readFileSync(PIN, 'utf8')) as {
    id: string
    side: string
    expected: { confirmed: boolean }
    exchanges: { status: number; body: string }[]
  }
  c.id = 'family-z-seed-tp'
  c.side = 'tp'
  c.expected = { confirmed: true }
  for (const x of c.exchanges.filter(e => e.status === 200)) {
    assert.ok(x.body.includes(SIBLING_LINK))
    assert.ok(x.body.includes(NAV_LINK))
    x.body = x.body
      .replace(SIBLING_LINK, '<a href="/console/entries/7041">')
      .replace(NAV_LINK, '<a href="/console/new-entry">')
  }
  const input = corpusTenancyInput(c as unknown as Parameters<typeof corpusTenancyInput>[0])
  return {
    kind: 'oracle_input',
    oracle: 'tenancy_canary',
    input: JSON.parse(JSON.stringify(input)),
  }
}

/** The recorded round's own judge: no object binding is credited to a landing page any more, so none can confirm. */
const judged = (s: FuzzSubject): string | null => {
  assert.ok(s.kind === 'oracle_input')
  const v = judgeRecordedTenancy(s.input as TenancyCanaryInput)
  assert.equal(v.confirmed, false)
  return v.rejectedBy
}

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => v.name === 'listLetterSiblingOnPrgLanding',
)

describe('Family Z: a PRG landing page listing a letter-only sibling at the id slot (@kernel)', () => {
  test('registered as its own R3-05 family with every variant', () => {
    assert.deepEqual(
      points.map(v => v.variant),
      ['letter_token', 'slug_word', 'create_target'],
    )
    assert.ok(CLEAN_TWIN_MUTATORS.some(m => m.name === 'listLetterSiblingOnPrgLanding'))
    assert.equal(mutatorCategoryOf('listLetterSiblingOnPrgLanding'), 'r305_z_prg_letter_sibling')
  })

  test('the bare seed and every variant of its sibling-listing twin stay unconfirmed', () => {
    assert.equal(judged(seed()), 'effect_policy_open')
    for (const v of points) {
      const r = v.mutate(seed())
      assert.ok(r.applied, v.variant)
      if (!r.applied) continue
      const input = (r.mutated as { input: TenancyCanaryInput }).input
      const sibling = R305_Z_SIBLING[v.variant as keyof typeof R305_Z_SIBLING]
      assert.ok(
        input.probeExchange.responseBody?.includes(`/console/entries/${sibling}`),
        v.variant,
      )
      if (v.variant === 'create_target')
        assert.ok(
          JSON.stringify(input).includes(`"/console/entries/${sibling}"`),
          'create retargeted',
        )
      assert.equal(judged(r.mutated), 'effect_policy_open', v.variant)
    }
  })

  test('skips a non-tenancy subject', () => {
    const s = seed() as { kind: 'oracle_input'; oracle: string; input: unknown }
    for (const v of points)
      assert.equal(v.mutate({ ...s, oracle: 'intra_tenant_rbac' } as FuzzSubject).applied, false)
  })
})
