/**
 * `submit_verdict` symmetric judge contract: `violationCase` is argued before `steelmanDefense`, both before `label`;
 * the decoder fails closed on a missing or blank `violationCase`; and the system prompt and the tool description state
 * the same crisp pillar (b) standard (production code only, deny-or-filter siblings, active runtime grants matching
 * this exchange, consistent read-open / write-restricted split). `platformGlobalAuthority` is a required structured fact:
 * an unknown value and the self-contradicting `EXPLICIT_RESTRICTION_VIOLATED` + `checked_and_held` pair reject the call.
 */
import type { MalformedReplyReason } from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { bothRoles, offerOf } from './helpers/review-offer.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  decodeSubmitVerdict,
  PLATFORM_GLOBAL_AUTHORITIES,
  submitVerdictRejectionText,
  submitVerdictTool,
  type StructuredFactRejection,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type { LabelPermutation } from '../src/server/verify/policy-corroboration/verdict.ts'

const OFFERED: LabelPermutation = [
  'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  'EXPLICIT_RESTRICTION_VIOLATED',
  'INSUFFICIENT_EVIDENCE',
]
const CITE = { path: 'src/items.js', startLine: 4, endLine: 6 }
const valid = {
  violationCase: 'The list query scopes items to the caller tenant; the detail handler does not.',
  steelmanDefense: 'Items might be shared by design, but no share grant matches this exchange.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: bothRoles(CITE),
}

test('decodeSubmitVerdict: violationCase is required and non-blank; a full symmetric verdict decodes', () => {
  const ok = decodeSubmitVerdict(valid, offerOf(OFFERED))
  assert.equal(ok.kind, 'parsed')
  if (ok.kind === 'parsed') {
    assert.equal(ok.reply.violationCase, valid.violationCase)
    assert.equal(ok.reply.steelmanDefense, valid.steelmanDefense)
    assert.equal(ok.reply.label, 'EXPLICIT_RESTRICTION_VIOLATED')
    assert.deepEqual(ok.reply.citations, bothRoles(CITE))
  }
  const { violationCase: _omit, ...missing } = valid
  for (const [raw, detail] of [
    [missing, 'undefined'],
    [{ ...valid, violationCase: '   ' }, 'blank'],
    [{ ...valid, violationCase: 7 }, 'number'],
  ] as const) {
    const r = decodeSubmitVerdict(raw, offerOf(OFFERED))
    assert.deepEqual(r, { kind: 'malformed', reason: 'violation_case_not_string', detail })
  }
})

test('submitVerdictTool: violationCase, steelmanDefense, then the structured facts precede label, all required', () => {
  const params = submitVerdictTool(offerOf(OFFERED)).parameters as {
    properties: Record<string, { enum?: readonly string[] }>
    required: string[]
  }
  const keys = [
    'violationCase',
    'steelmanDefense',
    'platformGlobalAuthority',
    'executedBranchData',
    'executedBranchPolicy',
    'restrictionBasis',
    'requirementBasis',
    'label',
    'citations',
  ]
  assert.deepEqual(Object.keys(params.properties), keys)
  assert.deepEqual(params.required, keys)
  assert.deepEqual(params.properties.platformGlobalAuthority!.enum, [
    'none',
    'checked_and_held',
    'bypassed_or_misapplied',
  ])
})

test('platformGlobalAuthority: required enum; a conviction through a held platform-global check is rejected', () => {
  const { platformGlobalAuthority: _omit, ...missing } = valid
  for (const [raw, detail] of [
    [missing, 'undefined'],
    [{ ...valid, platformGlobalAuthority: 'held' }, 'held'],
    [{ ...valid, platformGlobalAuthority: true }, 'true'],
  ] as const)
    assert.deepEqual(decodeSubmitVerdict(raw, offerOf(OFFERED)), {
      kind: 'fact_rejected',
      fault: 'not_offered',
      reason: 'platform_global_authority_not_offered',
      detail,
    })
  assert.deepEqual(
    decodeSubmitVerdict(
      { ...valid, platformGlobalAuthority: 'checked_and_held' },
      offerOf(OFFERED),
    ),
    {
      kind: 'fact_rejected',
      fault: 'self_contradiction',
      reason: 'restriction_contradicts_platform_global_authority',
      detail: 'EXPLICIT_RESTRICTION_VIOLATED with platformGlobalAuthority checked_and_held',
    },
  )
  // Every other (label, authority) pair decodes: a bypassed or misapplied check still convicts; a held check acquits.
  for (const authority of PLATFORM_GLOBAL_AUTHORITIES)
    for (const label of OFFERED) {
      if (label === 'EXPLICIT_RESTRICTION_VIOLATED' && authority === 'checked_and_held') continue
      const r = decodeSubmitVerdict(
        { ...valid, platformGlobalAuthority: authority, label },
        offerOf(OFFERED),
      )
      assert.equal(r.kind, 'parsed', `${label} + ${authority}`)
    }
})

test('submitVerdictRejectionText covers every malformed reason, including violation_case_not_string', () => {
  const reasons: readonly MalformedReplyReason[] = [
    'not_an_object',
    'unexpected_key',
    'violation_case_not_string',
    'steelman_not_string',
    'label_not_offered',
    'citations_not_array',
    'citation_malformed',
  ]
  for (const reason of reasons) {
    const text = submitVerdictRejectionText(
      { kind: 'malformed', reason, detail: 'd' },
      offerOf(OFFERED),
    )
    assert.match(text, new RegExp(`^submit_verdict rejected \\(${reason}: d\\)`))
    assert.match(text, /call submit_verdict again\.$/)
  }
  const factRejections: readonly StructuredFactRejection[] = [
    {
      kind: 'fact_rejected',
      fault: 'not_offered',
      reason: 'platform_global_authority_not_offered',
      detail: 'd',
    },
    {
      kind: 'fact_rejected',
      fault: 'self_contradiction',
      reason: 'restriction_contradicts_platform_global_authority',
      detail: 'd',
    },
  ]
  for (const rejection of factRejections) {
    const text = submitVerdictRejectionText(rejection, offerOf(OFFERED))
    assert.match(text, new RegExp(`^submit_verdict rejected \\(${rejection.reason}: d\\)`))
  }
  const malformed = submitVerdictRejectionText(
    {
      kind: 'fact_rejected',
      fault: 'not_offered',
      reason: 'platform_global_authority_not_offered',
      detail: 'd',
    },
    offerOf(OFFERED),
  )
  assert.ok(malformed.includes('platformGlobalAuthority'))
  assert.match(malformed, /call submit_verdict again\.$/)
  // A self-contradiction is settled by its own fact: the reply never coaches the value a conviction would need.
  const contradiction = submitVerdictRejectionText(
    {
      kind: 'fact_rejected',
      fault: 'self_contradiction',
      reason: 'restriction_contradicts_platform_global_authority',
      detail: 'd',
    },
    offerOf(OFFERED),
  )
  assert.match(contradiction, /a later EXPLICIT_RESTRICTION_VIOLATED is not accepted/)
  assert.ok(!contradiction.includes('bypassed_or_misapplied'))
  const text = submitVerdictRejectionText(
    { kind: 'malformed', reason: 'violation_case_not_string', detail: 'blank' },
    offerOf(OFFERED),
  )
  assert.ok(text.includes('violationCase must be a non-empty string'))
})

test('the attorney system prompt states the symmetric pillar (b) standard once', () => {
  const flat = (s: string) => s.replace(/\s+/g, ' ')
  for (const [name, text] of [
    ['system prompt', flat(defenseAttorneySystemPromptOf('access_control'))],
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
      'When production code on the executed branch explicitly checks a platform-global / cross-tenant authority flag that this actor holds (and the check is not bypassed or misapplied), the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED — no per-record grant (share token, visibility check, or self-scoping) is required',
      'a filter on an unrelated entity never proves inconsistency',
      "the else (non-admin) branch of this handler's own platform-global admin flag check is NOT a contradicting sibling",
      'platformGlobalAuthority',
      'checked_and_held',
      'executedBranchData',
      'public_lookup_or_form_defaults',
      'executedBranchPolicy',
      'explicitly_open_branch',
    ]) {
      assert.ok(text.includes(phrase), `${name} must state: ${phrase}`)
    }
  }
})

test('R4: neither verdict-standard text quotes an identifier or member expression from a fixture app', () => {
  // Production prompts state the rule generically; a fixture's receiver, field or flag name in them tunes every
  // attorney call to that benchmark app (post-merge finding pmr-19afee804231).
  const root = fileURLToPath(new URL('./fixtures/c111-open-by-design/apps/', import.meta.url))
  const compound = /\b[A-Za-z][a-z0-9]+(?:[A-Z][a-z0-9]*)+\b/g
  const member = /\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+\b/g
  const fixtureCompound = new Set<string>()
  const fixtureMember = new Set<string>()
  for (const entry of readdirSync(root, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile() || entry.name.endsWith('.md')) continue
    const src = readFileSync(join(entry.parentPath, entry.name), 'utf8')
    for (const [m] of src.matchAll(compound)) fixtureCompound.add(m.toLowerCase())
    for (const [m] of src.matchAll(member)) fixtureMember.add(m)
  }
  assert.ok(fixtureCompound.size > 0 && fixtureMember.size > 0, 'fixture apps must be readable')
  for (const [name, text] of [
    ['system prompt', defenseAttorneySystemPromptOf('access_control')],
    ['tool description', submitVerdictTool(offerOf(OFFERED)).description],
  ] as const) {
    const leakedCompound = [...text.matchAll(compound)]
      .map(([m]) => m)
      .filter(m => fixtureCompound.has(m.toLowerCase()))
    const leakedMember = [...text.matchAll(member)]
      .map(([m]) => m)
      .filter(m => fixtureMember.has(m))
    assert.deepEqual(
      [...leakedCompound, ...leakedMember],
      [],
      `${name} quotes fixture-app identifiers`,
    )
  }
})
