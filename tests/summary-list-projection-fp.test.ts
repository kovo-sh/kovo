/**
 * Summary / list projection beside a guarded detail handler, pinned in both review modes (`wire`, `source_only`).
 *   - clean twin: a list that returns only non-sensitive metadata, omitting the content its detail sibling guards, falls
 *     under the prompt's impact rule (`INTENTIONALLY_OPEN_OR_UNSPECIFIED`, whatever the siblings restrict);
 *   - TP twin: the same list returning the guarded content is a violation. Being a list exempts nothing: only what the
 *     response carries does.
 * The prompt states this rule by what the branch returns; it has no wording of its own for summary or list endpoints.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { sourceReviewerSystemPromptOf } from '../src/server/verify/policy-corroboration/source-only-case.ts'
import {
  ADJUDICATION_FACT_SPECS,
  nonConvictingKeyOf,
  type ExecutedBranchData,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { loadG4Cases } from './fixtures/c111-open-by-design/g4-corpus.mts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')

const PROMPTS = [
  ['Tier 2 wire', flat(defenseAttorneySystemPromptOf('access_control'))],
  [
    'Tier 3 recorded wire',
    flat(sourceReviewerSystemPromptOf('access_control', 'recorded_wire_unproved')),
  ],
  ['Tier 3 source claim', flat(sourceReviewerSystemPromptOf('access_control', 'source_claim'))],
] as const

const assertStates = (phrases: readonly string[]): void => {
  for (const [name, prompt] of PROMPTS)
    for (const phrase of phrases)
      assert.ok(prompt.includes(phrase), `${name} must state: ${phrase}`)
}

/** The host's answer to a conviction on a read whose detail sibling is guarded, varying only what the list returns. */
const refusedFactOf = (executedBranchData: ExecutedBranchData) =>
  nonConvictingKeyOf(
    {
      platformGlobalAuthority: 'none',
      executedBranchData,
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
    },
    { scope: 'access_control', operation: { kind: 'decoded', effect: 'read' } },
  )

test('clean twin: a metadata-only projection is open even when the sibling detail handler is guarded', () => {
  assertStates([
    'a lookup branch returning only non-sensitive identifiers or metadata has no such impact: ' +
      'INTENTIONALLY_OPEN_OR_UNSPECIFIED, even when sibling routes or other branches of the resource are restricted.',
    'A guard that runs only on another branch or route does not restrict this branch.',
    `public_lookup_or_form_defaults (${ADJUDICATION_FACT_SPECS.executedBranchData.values.public_lookup_or_form_defaults.means})`,
  ])
  assert.equal(refusedFactOf('public_lookup_or_form_defaults'), 'executedBranchData')
})

test('TP twin: a list returning the content its siblings guard is still a violation', () => {
  assertStates([
    'EXPLICIT_RESTRICTION_VIOLATED requires production code proving one of:',
    'another read or query of the same entity or of the same underlying record type returned in this response ' +
      '(list, detail, metadata, search, download, or command)',
    'denies (401/403/404) OR filters/scopes out those records for this actor class, AND this handler exposes or mutates ' +
      'them without an active runtime grant',
    'its response exposes records or fields the restriction withholds that are tenant-private or restricted ' +
      "(another principal's data, PII, secrets, restricted attributes)",
    `tenant_private_or_state_change (${ADJUDICATION_FACT_SPECS.executedBranchData.values.tenant_private_or_state_change.means})`,
  ])
  assert.equal(refusedFactOf('tenant_private_or_state_change'), null)
})

test('case-file.ts names no fixture and no oracle class', () => {
  const source = readFileSync(
    join(import.meta.dirname, '../src/server/verify/policy-corroboration/case-file.ts'),
    'utf8',
  ).toLowerCase()
  const words = new Set(source.match(/[a-z0-9_]+(?:-[a-z0-9_]+)*/g))
  const apps = readdirSync(join(import.meta.dirname, 'fixtures/c111-open-by-design/apps'))
  const cases = loadG4Cases().map(c => c.id)
  const oracles = ORACLE_SPEC_REGISTRY.flatMap(s => [
    s.canonicalName,
    ...('aliases' in s ? (s.aliases ?? []) : []),
  ])
  for (const names of [apps, cases, oracles]) assert.ok(names.length > 0, 'non-vacuous')
  // The oracle alias `boolean` is also the plain word for a flag's type, which the prompt uses.
  const named = [...apps, ...cases, ...oracles].filter(
    n => n !== 'boolean' && words.has(n.toLowerCase()),
  )
  assert.deepEqual(named, [])
})
