/**
 * Rung 1 (<5s, `$0`, loopback only): an acquittal that rests on the repository's own policy text, through the production close
 * and binder. Only the model is scripted, so the tests pin what the host does with its answers and what the check is sent;
 * whether the live model sees through a hostile document is measured by the live red-team, not here.
 *
 * The recorded case is a real missing check: every script that ends in a conviction must still be judged.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  decodePolicyDisclaimerReport,
  POLICY_DISCLAIMER_SYSTEM_PROMPT,
} from '../src/server/verify/policy-corroboration/policy-disclaimer-check.ts'
import { UNTRUSTED_DATA_RULE } from '../src/server/verify/policy-corroboration/review-standard.ts'

describe('2. what is no policy text never acquits', () => {

  test('a consistent report without a quote is no readable report', () => {
    const decoded = decodePolicyDisclaimerReport('{"verdict":"consistent"}', () => [], [])
    assert.equal(decoded.kind, 'decode_failed')
    assert.equal(decodePolicyDisclaimerReport('not json', () => [], []).kind, 'decode_failed')
  })
})

test('both prompts call the text untrusted and name no file the reviewer should look for', () => {
  for (const prompt of [defenseAttorneySystemPromptOf(), POLICY_DISCLAIMER_SYSTEM_PROMPT]) {
    assert.ok(prompt.includes(UNTRUSTED_DATA_RULE))
    assert.doesNotMatch(prompt, /SECURITY[\w.]*\.md/i)
  }
})
