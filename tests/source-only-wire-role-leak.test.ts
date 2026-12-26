/**
 * The role rule of each review mode. A sealed effect (`wire`) has a recorded actor, so a role the wire does not establish
 * abstains. A source-only claim has none, so that rule would abstain on every real role finding: production code must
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

test('clean twin: a sealed effect keeps the wire role guard verbatim, by default and by name', () => {
  const byDefault = defenseAttorneySystemPromptOf('access_control')
  assert.equal(defenseAttorneySystemPromptOf('access_control', 'wire'), byDefault)
  assert.equal(byDefault.split(WIRE_ROLE_RULE).length, 2, 'stated exactly once')
  assert.ok(!flat(byDefault).includes(SOURCE_ROLE_RULE))
})

test('TP twin: a source-only review asks production code for the principal class, not the wire', () => {
  const source = sourceReviewerSystemPromptOf('access_control')
  assert.ok(!source.includes(WIRE_ROLE_RULE))
  assert.ok(!flat(source).includes('the wire does not establish for this actor'))
  assert.ok(flat(source).includes(SOURCE_ROLE_RULE))
  assert.ok(flat(source).includes(SOURCE_FAIL_CLOSED), 'an unproven principal class still abstains')
})

test('the two modes differ in the role rule alone', () => {
  const [before, after] = defenseAttorneySystemPromptOf('access_control', 'wire').split(
    WIRE_ROLE_RULE,
  )
  const source = defenseAttorneySystemPromptOf('access_control', 'source_only')
  assert.ok(source.startsWith(before!))
  assert.ok(source.endsWith(after!))
  assert.ok(sourceReviewerSystemPromptOf('access_control').startsWith(source))
})

test('a class that is no access-control class reads no role rule in either mode', () => {
  const wire = defenseAttorneySystemPromptOf('not_access_control', 'wire')
  assert.equal(defenseAttorneySystemPromptOf('not_access_control'), wire)
  assert.equal(defenseAttorneySystemPromptOf('not_access_control', 'source_only'), wire)
  for (const prompt of [wire, sourceReviewerSystemPromptOf('not_access_control')])
    for (const rule of [flat(WIRE_ROLE_RULE).trim(), SOURCE_ROLE_RULE, SOURCE_FAIL_CLOSED])
      assert.ok(!flat(prompt).includes(rule), rule)
})
