/**
 * Rung-1 (<5s, $0, no network): two Tier 2 rules the reviewer is told.
 *   A. leave to call an operation is not leave to set a field or state that executable code withholds there;
 *   C. a read declared open to anonymous callers that returns the same record with every field at issue makes the data
 *      public. One that returns fewer fields, or an unscoped read that requires a sign-in, does not.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  decodeSubmitVerdict,
  selfContradictionOf,
  submitVerdictRejectionText,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { ADJUDICATION_FACT_SPECS } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { CONVICTS } from './helpers/post-loop-close.ts'
import { offerOf } from './helpers/review-offer.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const STANDARD = flat(defenseAttorneySystemPromptOf())
const states = (text: string, rules: readonly string[]) => {
  for (const rule of rules) assert.ok(text.includes(rule), rule)
}

describe('the texts', () => {
  test('A: a withheld field is no part of leave to call; one accepted by design stays open', () => {
    states(STANDARD, [
      'Leave to call the operation, by any grant below, is not leave to set every field',
      'that rule is bypassed and executedBranchPolicy is restricted_or_bypassed',
      'a field the path accepts by design, or that no code withholds, is not',
    ])
    const { means } =
      ADJUDICATION_FACT_SPECS.executedBranchPolicy.values.authorized_by_role_or_scope
    assert.ok(means.includes('this action and the fields it reads or sets'))
  })

  test('C: only an equivalent anonymous read makes the data public', () => {
    states(STANDARD, [
      'So does a public read of the kind OPEN READS names.',
      'a second read that omits the scope is a second omission, not evidence of intent',
      'returns this same record with every field at issue, with no token and no filter that leaves the record out',
      'a missing check is none',
      'A public read that returns fewer of those fields does not make it right, nor does an unscoped read that requires a sign-in.',
      'it also names any anonymous read of this entity you found and the field or record that read leaves out',
    ])
  })
})

test('A: a conviction stating the grant is still a self-contradiction, by the narrowed definition', () => {
  assert.ok(CONVICTS.kind === 'submitted')
  const offer = offerOf(DEFENSE_ATTORNEY_LABELS as LabelPermutation)
  assert.equal(decodeSubmitVerdict(CONVICTS.args, offer).kind, 'parsed')
  const parse = decodeSubmitVerdict(
    { ...(CONVICTS.args as object), executedBranchPolicy: 'authorized_by_role_or_scope' },
    offer,
  )
  assert.match(String(selfContradictionOf(parse)), /authorized_by_role_or_scope/)
  assert.ok(parse.kind !== 'parsed')
  assert.ok(
    submitVerdictRejectionText(parse, offer).includes(
      'this action and the fields it reads or sets',
    ),
  )
})
