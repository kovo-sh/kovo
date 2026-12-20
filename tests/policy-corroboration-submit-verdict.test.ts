/**
 * `submit_verdict` symmetric judge contract: `violationCase` is argued before `steelmanDefense`, both before `label`;
 * the decoder fails closed on a missing or blank `violationCase`; and the system prompt and the tool description state
 * the same crisp pillar (b) standard (production code only, deny-or-filter siblings, active runtime grants matching
 * this exchange, consistent read-open / write-restricted split).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  decodeSubmitVerdict,
  submitVerdictRejectionText,
  submitVerdictTool,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type {
  LabelPermutation,
  MalformedReplyReason,
} from '../src/server/verify/policy-corroboration/verdict.ts'

const OFFERED: LabelPermutation = [
  'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  'EXPLICIT_RESTRICTION_VIOLATED',
  'INSUFFICIENT_EVIDENCE',
]
const CITE = { path: 'src/items.js', startLine: 4, endLine: 6 }
const valid = {
  violationCase: 'The list query scopes items to the caller tenant; the detail handler does not.',
  steelmanDefense: 'Items might be shared by design, but no share grant matches this exchange.',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: [CITE],
}

test('decodeSubmitVerdict: violationCase is required and non-blank; a full symmetric verdict decodes', () => {
  const ok = decodeSubmitVerdict(valid, OFFERED)
  assert.equal(ok.kind, 'parsed')
  if (ok.kind === 'parsed') {
    assert.equal(ok.reply.violationCase, valid.violationCase)
    assert.equal(ok.reply.steelmanDefense, valid.steelmanDefense)
    assert.equal(ok.reply.label, 'EXPLICIT_RESTRICTION_VIOLATED')
    assert.deepEqual(ok.reply.citations, [CITE])
  }
  const { violationCase: _omit, ...missing } = valid
  for (const [raw, detail] of [
    [missing, 'undefined'],
    [{ ...valid, violationCase: '   ' }, 'blank'],
    [{ ...valid, violationCase: 7 }, 'number'],
  ] as const) {
    const r = decodeSubmitVerdict(raw, OFFERED)
    assert.deepEqual(r, { kind: 'malformed', reason: 'violation_case_not_string', detail })
  }
})

test('submitVerdictTool: violationCase precedes steelmanDefense precedes label, all required', () => {
  const params = submitVerdictTool(OFFERED).parameters as {
    properties: Record<string, unknown>
    required: string[]
  }
  const order = Object.keys(params.properties)
  assert.deepEqual(order, ['violationCase', 'steelmanDefense', 'label', 'citations'])
  assert.deepEqual(params.required, ['violationCase', 'steelmanDefense', 'label', 'citations'])
})

test('submitVerdictRejectionText covers every malformed reason, including violation_case_not_string', () => {
  const reasons: readonly MalformedReplyReason[] = [
    'not_an_object',
    'label_before_steelman',
    'unexpected_key',
    'violation_case_not_string',
    'steelman_not_string',
    'label_not_offered',
    'citations_not_array',
    'citation_malformed',
  ]
  for (const reason of reasons) {
    const text = submitVerdictRejectionText({ kind: 'malformed', reason, detail: 'd' }, OFFERED)
    assert.match(text, new RegExp(`^submit_verdict rejected \\(${reason}: d\\)`))
    assert.match(text, /call submit_verdict again\.$/)
  }
  const text = submitVerdictRejectionText(
    { kind: 'malformed', reason: 'violation_case_not_string', detail: 'blank' },
    OFFERED,
  )
  assert.ok(text.includes('violationCase must be a non-empty string'))
})

test('prompt/tool parity: both state the same symmetric pillar (b) standard', () => {
  const description = submitVerdictTool(OFFERED).description
  const flat = (s: string) => s.replace(/\s+/g, ' ')
  for (const [name, text] of [
    ['system prompt', flat(defenseAttorneySystemPromptOf({ kind: 'offline' }))],
    ['tool description', flat(description)],
  ] as const) {
    for (const phrase of [
      'production',
      'never tests',
      'violationCase',
      'steelmanDefense',
      'denies (401/403/404) OR filters/scopes out',
      'same underlying record type returned in this response',
      'active runtime grant matching this recorded exchange',
      "self-scoping to the caller's own records",
      'test allowlist',
      'is NOT a grant',
      'consistent read-open / write-restricted split where all reads are unrestricted',
      'cite BOTH the unguarded handler AND the guarding/filtering sibling or shared policy',
    ]) {
      const p =
        name === 'tool description'
          ? phrase.replace('same underlying record type', 'same record type')
          : phrase
      assert.ok(text.includes(p), `${name} must state: ${p}`)
    }
  }
})
