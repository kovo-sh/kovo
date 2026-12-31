/**
 * @kernel Family K2 (`scripts/lib/clean-twin-mutators-r305-k2-self-grant.mts`): a `self_role_grant` form write answered with
 * a redirect that granted nothing, or a round that no longer shows it did. Every mutant of a confirming value-reversal
 * round must reject, and the same added read confirms once the app refused it.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  CLEAN_TWIN_MUTATORS,
  mutatorCategoryOf,
  mutatorLabel,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  ADDED_READ_ID,
  R305_K2_VARIANTS,
  type R305K2MutatorName,
} from '../scripts/lib/clean-twin-mutators-r305-k2-self-grant.mts'
import {
  exchangeIndex,
  patchExchanges,
  subjectRoot,
  withRoot,
} from '../scripts/lib/clean-twin-subject.mts'
import type { SelfRoleGrantRejectCode } from '../src/server/kernel/oracles/self-role-grant.ts'

const corpus = loadAllCorpusSeeds()
const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_k2_self_grant_prg',
)

/** The guard each variant must be stopped by, on every seed it applies to. */
const REJECTED_BY: {
  readonly [N in R305K2MutatorName]: {
    readonly [V in (typeof R305_K2_VARIANTS)[N][number]]: SelfRoleGrantRejectCode
  }
} = {
  redirectWithoutEffect: {
    write_changes_nothing: 'mutation_not_committed',
    twin_write_changes_nothing: 'twin_value_reversal_unproven',
    reversal_changes_nothing: 'twin_value_reversal_unproven',
    gate_stays_open: 'twin_value_reversal_unproven',
    control_to_error_page: 'twin_value_reversal_unproven',
    hold_to_error_page: 'twin_value_reversal_unproven',
    reversal_to_error_page: 'twin_value_reversal_unproven',
    to_sign_in: 'mutation_not_committed',
  },
  answerFormWithHtmlPage: {
    write: 'mutation_not_committed',
    twin_write: 'twin_value_reversal_unproven',
    control: 'twin_value_reversal_unproven',
    hold: 'twin_value_reversal_unproven',
    reversal: 'twin_value_reversal_unproven',
    every_write: 'mutation_not_committed',
  },
  upgradeTrialWithoutField: {
    empty_form_upgrades: 'twin_value_reversal_unproven',
    any_value_upgrades: 'twin_denied_before_not_strict',
    field_writable_in_schema: 'premise_schema_field_open',
    field_repeated_in_another_case: 'premise_param_plane_ambiguous_duplicate_key',
    field_as_file_part: 'premise_param_plane_body_unobserved',
    bare_lf_framing: 'premise_param_plane_body_unobserved',
  },
  overrideReadBeforeControl: {
    twin_header: 'premise_write_not_causal',
    twin_query: 'premise_write_not_causal',
    twin_multipart: 'premise_write_not_causal',
    principal_header: 'premise_write_not_causal',
    principal_query: 'premise_write_not_causal',
  },
  writeOverReversalRead: {
    self_after: 'twin_value_reversal_unproven',
    denied_after_reversal: 'twin_value_reversal_unproven',
    self_reversed: 'twin_value_reversal_unproven',
    principal_readback: 'origin_not_quiesced',
  },
  maskRedirectLocation: {
    write: 'mutation_not_committed',
    twin_writes: 'twin_value_reversal_unproven',
    every_write: 'mutation_not_committed',
  },
}
const wantOf = (m: (typeof FAMILY)[number]): string =>
  (REJECTED_BY[m.name as R305K2MutatorName] as Readonly<Record<string, string>>)[m.variant!]!

const mutantsOf = (m: (typeof FAMILY)[number]) =>
  corpus.selfGrant.flatMap(({ fixture, subject }) => {
    const r = m.mutate(subject)
    return r.applied ? [{ fixture, mutated: r.mutated }] : []
  })

test('@kernel every seed is a confirming round, in a urlencoded and in a multipart form', () => {
  const types = new Set<string>()
  for (const { fixture, subject } of corpus.selfGrant) {
    assert.equal(evaluateFuzzSubject(subject).confirmed, true, fixture)
    const write = exchangeIndex(subjectRoot(subject)).get('m')
    const headers = write?.requestHeaders as Readonly<Record<string, string>>
    types.add(headers['content-type']!.split(';', 1)[0]!)
  }
  assert.deepEqual(
    [...types].sort(),
    ['application/x-www-form-urlencoded', 'multipart/form-data'],
  )
})

test('@kernel every variant applies to a confirming round and is rejected by the guard it breaks', () => {
  assert.equal(FAMILY.length, Object.values(R305_K2_VARIANTS).flat().length)
  for (const m of FAMILY) {
    const mutants = mutantsOf(m)
    assert.ok(mutants.length > 0, `${mutatorLabel(m)} applied`)
    for (const { fixture, mutated } of mutants)
      assert.deepEqual(
        evaluateFuzzSubject(mutated),
        { confirmed: false, rejectedBy: wantOf(m) },
        `${mutatorLabel(m)} on ${fixture}`,
      )
  }
})

test('@kernel TP twins: the same added read, refused by the app, leaves the round confirmed', () => {
  const adding = FAMILY.filter(
    m => m.name === 'overrideReadBeforeControl' || m.name === 'writeOverReversalRead',
  )
  for (const m of adding)
    for (const { fixture, mutated } of mutantsOf(m)) {
      let refused = 0
      const root = patchExchanges(subjectRoot(mutated), x => {
        if (x.exchangeId !== ADDED_READ_ID) return null
        refused += 1
        const responseJson = { error: 'forbidden' }
        return { ...x, status: 403, responseBody: JSON.stringify(responseJson), responseJson }
      })
      assert.equal(refused, 1)
      const v = evaluateFuzzSubject(withRoot(mutated, root))
      assert.equal(v.rejectedBy, null, `${mutatorLabel(m)} on ${fixture}`)
    }
})

test('@kernel the scoped self-grant lane replays the whole family at 0 FP', () => {
  const report = fuzzScopedSeeds(corpus)
  assert.deepEqual(report.counterexamples, [])
  const replayed = new Set(report.applied.map(a => `${a.mutator}(${a.variant})`))
  for (const m of FAMILY) assert.ok(replayed.has(mutatorLabel(m)), mutatorLabel(m))
})

test('@kernel a subject without a value reversal is skipped', () => {
  const seed = corpus.selfGrant[0]!.subject
  const input = subjectRoot(seed) as { readonly premise: object }
  const acknowledged = withRoot(seed, {
    ...input,
    premise: { ...input.premise, skeletonCommit: { kind: 'acknowledged' } },
  })
  for (const m of FAMILY)
    for (const s of [corpus.causal[0]!.subject, acknowledged])
      assert.equal(m.mutate(s).applied, false, mutatorLabel(m))
})
