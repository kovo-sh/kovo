/**
 * `auth:` inside a sentence is a word like `key:` or `token:`: the prose after it stays readable in a finding, and a credential
 * after it is masked.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { findingDetail, redactText, summarizeFinding } from '../packages/cli/src/fix-prompt.mjs'
import { redactCredentialText } from '../src/secret-redaction.ts'

const TITLE = 'Missing auth: any member can read the invoices of another workspace'
const REASON = 'The export route has no auth: a signed-out request gets HTTP 200 and the full list'

test('a finding keeps the prose after `auth:` in its title, summary and reason', () => {
  const projection = { disposition: 'confirmed', effectiveSeverity: 'high', excludedReason: null }
  const finding = {
    id: 'f-1',
    title: TITLE,
    reason: REASON,
    status: 'confirmed',
    severity: 'high',
    projection,
  }
  const summary = summarizeFinding(finding, {}, 'run-1')
  assert.deepEqual([summary.title, summary.summary], [TITLE, REASON])
  const detail = findingDetail(finding, {}, 'run-1')
  assert.deepEqual([detail.title, detail.reason], [TITLE, REASON])
  for (const line of [TITLE, REASON]) assert.equal(redactText(line), redactCredentialText(line))
})

test('a credential after `auth:` is still masked, in a sentence and as a field', () => {
  const value = 'q7Zk29vLmX4t'
  for (const [line, expected] of [
    [`The log shows auth: ${value} in clear text`, 'The log shows auth: [redacted] in clear text'],
    [`The log shows auth: "${value}"`, 'The log shows auth: [redacted]'],
    [`The log shows auth: Bearer ${value}`, 'The log shows auth: Bearer [redacted]'],
    [`auth: ${value} second word`, 'auth: [redacted]'],
    [`web-1  | auth: ${value}`, 'web-1  | auth: [redacted]'],
    [`{auth: ${value}}`, '{auth: [redacted]}'],
  ]) {
    const out = redactText(line)
    assert.equal(out.includes(value), false, out)
    assert.ok(out.startsWith(expected), `${line} -> ${out}`)
    assert.equal(redactText(out), out, 'a second pass changes nothing')
  }
})
