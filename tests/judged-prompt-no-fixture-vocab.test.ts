/**
 * R4 guard (pmr-4df16c3243db): the judged attorney system prompt and the `submit_verdict` tool description never carry
 * an identifier declared by an open-by-design fixture app (receivers, fields, flags). The prompt must state each rule
 * generically; a fixture identifier in it fits the benchmark target instead of teaching the rule.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { offerOf } from './helpers/review-offer.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { submitVerdictTool } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { sourceReviewerSystemPromptOf } from '../src/server/verify/policy-corroboration/source-only-case.ts'
import type { LabelPermutation } from '../src/server/verify/policy-corroboration/verdict.ts'

const APPS = join(import.meta.dirname, 'fixtures', 'c111-open-by-design', 'apps')
const OFFERED: LabelPermutation = [
  'EXPLICIT_RESTRICTION_VIOLATED',
  'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  'INSUFFICIENT_EVIDENCE',
]

/** Compound identifiers (an internal lower→Upper hump), e.g. `isGlobalAdmin` / `IsGlobalAdmin`, case-folded. */
const compoundIdentifiers = (text: string): Set<string> =>
  new Set((text.match(/\b[A-Za-z][a-z0-9]+[A-Z][A-Za-z0-9]*\b/g) ?? []).map(w => w.toLowerCase()))

function fixtureIdentifiers(): Set<string> {
  const out = new Set<string>()
  for (const entry of readdirSync(APPS, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile() || entry.name.endsWith('.md')) continue
    for (const id of compoundIdentifiers(readFileSync(join(entry.parentPath, entry.name), 'utf8')))
      out.add(id)
  }
  return out
}

test('judged prompts carry no identifier declared by a fixture app', () => {
  const fixture = fixtureIdentifiers()
  assert.ok(
    fixture.has('isglobaladmin'),
    'the fixture walk must see the platform-admin fixture identifiers',
  )
  for (const [name, text] of [
    ['attorney system prompt', defenseAttorneySystemPromptOf('access_control')],
    ['submit_verdict description', submitVerdictTool(offerOf(OFFERED)).description],
    ...(['access_control', 'not_access_control'] as const).flatMap(scope =>
      (['recorded_wire_unproved', 'source_claim'] as const).map(
        evidence =>
          [
            `source reviewer system prompt (${scope}, ${evidence})`,
            sourceReviewerSystemPromptOf(scope, evidence),
          ] as const,
      ),
    ),
  ] as const) {
    const leaked = [...compoundIdentifiers(text)].filter(id => fixture.has(id))
    assert.deepEqual(leaked, [], `${name} must not name fixture-app identifiers`)
  }
})
