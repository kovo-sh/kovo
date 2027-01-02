/**
 * Rung-1 (<5s, $0, no network): one Tier 2 rule of the reviewer standard that lost true data-scope findings. A no-group
 * fallback, or one more unscoped sibling, never excuses an unscoped read that a sibling query of the same entity scopes. Every
 * open-by-design rule beside it stands.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')

describe('an unscoped read is not excused by a fallback or by another unscoped sibling', () => {
  const prompt = flat(defenseAttorneySystemPromptOf())
  const has = (rules: readonly string[]) => {
    for (const rule of rules) assert.ok(prompt.includes(rule), rule)
  }

  test('TP: the no-group fallback and the second omission are both answered', () => {
    has([
      'This holds wherever the fallback runs, the executed branch included: having no group to filter by is a missing ' +
        "scope, not a permission to read every group's records.",
      'Another unscoped sibling does not make it right: when any query, list or parent read returning that same entity ' +
        'limits this actor class to its data scope, a second read that omits the scope is a second omission, not ' +
        'evidence of intent.',
    ])
  })

  test('CLEAN: grants, authority, open branches, no impact and consistently open reads still acquit', () => {
    has([
      'A grant, an authority, a deliberate open branch or a lack of impact described above still decides for ' +
        'INTENTIONALLY_OPEN_OR_UNSPECIFIED.',
      'when NO read/query of that entity restricts or filters out this actor',
      'a filter on an unrelated entity never proves inconsistency',
      'the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED, no per-record grant',
    ])
  })
})
