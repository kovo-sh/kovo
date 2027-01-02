/**
 * Summary / list projection beside a guarded detail handler, pinned in the Tier 2 review prompt.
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
import { loadG4Cases } from './fixtures/c111-open-by-design/g4-corpus.mts'

test('case-file.ts and the modules behind it name no fixture and no oracle class', () => {
  const source = ['case-file.ts', 'review-standard.ts', 'case-doc.ts', 'case-text.ts']
    .map(name =>
      readFileSync(
        join(import.meta.dirname, '../src/server/verify/policy-corroboration', name),
        'utf8',
      ),
    )
    .join('\n')
    .toLowerCase()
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
