/**
 * Rung 1 (`$0`): the one collection-versus-detail rule of the access-control review standard, pinned on both sides.
 *   - clean twin: a guarded detail or admin route alone does not contradict a collection whose own query is scoped;
 *   - TP twin: a missing scope (an omitted guard, a no-group fallback, an unscoped second read) is still no grant.
 * These pin what the reviewer is told; whether the live model applies it is measured by the live Tier 2 evals.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const PROMPT = flat(defenseAttorneySystemPromptOf('access_control'))
const NOT_GRANTS = PROMPT.slice(
  PROMPT.indexOf(' NOT GRANTS. '),
  PROMPT.indexOf(' UNASSIGNED RECORDS. '),
)

const COLLECTION_RULE =
  'a guarded (e.g. role-gated) detail or admin route does NOT by itself contradict a collection route whose own ' +
  "query enforces this actor's tenant or team scope or the shared unassigned-record rule below"
const CONTRADICTION_RULE =
  'A sibling helper, query or owner rule for this resource that explicitly excludes this actor ' +
  'class, or records of an owner class (e.g. a role check that withholds the records of higher-ranked owners), is a ' +
  'contradicting restriction, whether or not the record has a group.'

test('the standard keeps its sections in order: GRANTS, NOT GRANTS, UNASSIGNED RECORDS', () => {
  const at = [' GRANTS. Each makes', ' NOT GRANTS. ', ' UNASSIGNED RECORDS. '].map(heading => {
    assert.equal(PROMPT.split(heading).length, 2, `stated once: ${heading}`)
    return PROMPT.indexOf(heading)
  })
  assert.deepEqual(
    at,
    at.toSorted((a, b) => a - b),
  )
})

test('clean twin: a guarded detail or admin route alone does not contradict a scoped collection', () => {
  assert.equal(PROMPT.split(COLLECTION_RULE).length, 2, 'stated once')
  assert.ok(
    NOT_GRANTS.includes(COLLECTION_RULE),
    'stated beside the missing-scope rule it is weighed with',
  )
})

test('TP twin: a missing scope beside a restricting sibling is still no grant', () => {
  for (const rule of [
    "An omitted guard (e.g. permitAll or null permission), a test allowlist, or a conditional branch that does not match this exchange's record/actor is NOT a grant.",
    'an empty-group / no-team / no-membership fallback branch in one helper is NOT an active runtime grant when a ' +
      'sibling helper or handler for the same resource restricts that exact actor class.',
    'This holds wherever the fallback runs, the executed branch included: having no group to filter by is a missing ' +
      "scope, not a permission to read every group's records.",
  ])
    assert.ok(NOT_GRANTS.includes(rule), rule)
  assert.ok(
    PROMPT.includes(
      'a second read that omits the scope is a second omission, not evidence of intent',
    ),
  )
})

test('shared visibility: a route gate alone contradicts nothing, a higher-ranked-owner rule still does', () => {
  const unassigned = PROMPT.slice(
    PROMPT.indexOf(' UNASSIGNED RECORDS. '),
    PROMPT.indexOf(' CREATES. '),
  )
  assert.ok(
    NOT_GRANTS.includes(COLLECTION_RULE),
    'the collection rule covers the shared unassigned-record scope',
  )
  assert.ok(
    unassigned.includes(CONTRADICTION_RULE),
    'owner-rank and same-resource exclusions still convict',
  )
  assert.ok(
    !PROMPT.includes('A sibling that explicitly excludes this actor class'),
    'no rule counts any gated route',
  )
  assert.ok(
    unassigned.includes(
      'or submit INSUFFICIENT_EVIDENCE on a case that turns on such a rule, read the whole policy',
    ),
    'the sibling helpers are read before an INSUFFICIENT_EVIDENCE too',
  )
})

test('FactScope alone decides who reads the rule: a defect review does not', () => {
  const defect = flat(defenseAttorneySystemPromptOf('not_access_control'))
  for (const text of [COLLECTION_RULE, CONTRADICTION_RULE, 'NOT GRANTS.', 'empty-group'])
    assert.ok(!defect.includes(text), text)
})
