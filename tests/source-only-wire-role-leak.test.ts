/**
 * The role rule of each review. A recorded exchange has an actor, so a role the wire does not establish abstains. A source
 * claim has none, so that rule would abstain on every real role finding: production code must
 * prove the principal class instead.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { sourceReviewerSystemPromptOf } from '../src/server/verify/policy-corroboration/source-only-case.ts'

const WIRE_ROLE_RULE = `\
When (a), (b) or (c) depends on an application role, rank or tier the wire does not establish for this actor, the label
MUST be INSUFFICIENT_EVIDENCE, however plainly the source restricts that role.
`
const SOURCE_ROLE_RULE =
  'it requires production code proving that a concrete role or non-owner principal class defined in the application can ' +
  'invoke this branch without the restriction that this call path, sibling handlers or shared policies enforce on that ' +
  'same principal class'
const SOURCE_FAIL_CLOSED =
  'When production code does not prove both that this class reaches the branch and that the restriction covers it, the ' +
  'label MUST be INSUFFICIENT_EVIDENCE.'

const flat = (text: string): string => text.replace(/\s+/g, ' ')

test('clean twin: a review with recorded exchanges keeps the wire role guard verbatim', () => {
  for (const prompt of [
    defenseAttorneySystemPromptOf('access_control'),
    sourceReviewerSystemPromptOf('access_control', 'recorded_wire_unproved'),
  ]) {
    assert.equal(prompt.split(WIRE_ROLE_RULE).length, 2, 'stated exactly once')
    assert.ok(!flat(prompt).includes(SOURCE_ROLE_RULE))
  }
})

test('TP twin: a source claim asks production code for the principal class, not the wire', () => {
  const source = sourceReviewerSystemPromptOf('access_control', 'source_claim')
  assert.ok(!source.includes(WIRE_ROLE_RULE))
  assert.ok(!flat(source).includes('the wire does not establish for this actor'))
  assert.ok(flat(source).includes(SOURCE_ROLE_RULE))
  assert.ok(flat(source).includes(SOURCE_FAIL_CLOSED), 'an unproven principal class still abstains')
})

test('a recorded case reads the sealed standard whole, then the source-only rules', () => {
  for (const scope of ['access_control', 'not_access_control'] as const)
    assert.ok(
      sourceReviewerSystemPromptOf(scope, 'recorded_wire_unproved').startsWith(
        `${defenseAttorneySystemPromptOf(scope)}\nTHIS REVIEW STARTS WITHOUT A PROVEN EFFECT.`,
      ),
    )
})

test('a class that is no access-control class reads no role rule on any evidence', () => {
  for (const prompt of [
    defenseAttorneySystemPromptOf('not_access_control'),
    sourceReviewerSystemPromptOf('not_access_control', 'recorded_wire_unproved'),
    sourceReviewerSystemPromptOf('not_access_control', 'source_claim'),
  ])
    for (const rule of [flat(WIRE_ROLE_RULE).trim(), SOURCE_ROLE_RULE, SOURCE_FAIL_CLOSED])
      assert.ok(!flat(prompt).includes(rule), rule)
})
