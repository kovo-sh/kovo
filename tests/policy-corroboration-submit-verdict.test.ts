/**
 * `submit_verdict` symmetric judge contract: `violationCase` is argued before `steelmanDefense`, both before `label`;
 * the decoder fails closed on a missing or blank `violationCase`; and the system prompt and the tool description state
 * the same crisp pillar (b) standard (production code only, deny-or-filter siblings, active runtime grants matching
 * this exchange, consistent read-open / write-restricted split). `platformGlobalAuthority` is a required structured fact:
 * an unknown value and the self-contradicting `EXPLICIT_RESTRICTION_VIOLATED` + `checked_and_held` pair reject the call.
 * The case file and the Tier 3 mint stay oracle-agnostic: their code names no oracle, vulnerability class or HTTP method
 * and branches on nothing finer than the coarse `FactScope`.
 */
import type { MalformedReplyReason } from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { METHODS } from 'node:http'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { bothRoles, offerOf } from './helpers/review-offer.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  decodeSubmitVerdict,
  PLATFORM_GLOBAL_AUTHORITIES,
  submitVerdictRejectionText,
  submitVerdictTool,
  type StructuredFactRejection,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type { LabelPermutation } from '../src/server/verify/policy-corroboration/verdict.ts'
import { VULN_TAXONOMY } from '../src/vuln-taxonomy.ts'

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

test('submitVerdictTool: violationCase, steelmanDefense, then the facts precede label; six are optional', () => {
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
  assert.deepEqual(Object.keys(params.properties), [
    ...keys.toSpliced(
      ...([keys.indexOf('citations'), 0] as const),
      ...['missingFact', 'acquittalGrant', 'primaryEntity', 'effectDataClass', 'citedDefectClass'],
    ),
    'policyDisclaimerCitations',
  ])
  assert.deepEqual(params.required, keys)
  assert.ok(!params.required.includes('primaryEntity'))
  assert.deepEqual(params.properties.effectDataClass!.enum, ['sensitive', 'metadata'])
  assert.deepEqual(params.properties.platformGlobalAuthority!.enum, [
    'none',
    'checked_and_held',
    'bypassed_or_misapplied',
  ])
})

test('primaryEntity is optional: a verdict without it decodes under every label', () => {
  for (const label of OFFERED) {
    const r = decodeSubmitVerdict({ ...valid, label }, offerOf(OFFERED))
    assert.ok(r.kind === 'parsed', label)
    assert.deepEqual(r.reply.primaryEntity, { kind: 'unstated' })
  }
})

test('effectDataClass is optional and binary: left out it is metadata, and only a conviction is read for it', () => {
  const classOf = (over: object) => {
    const r = decodeSubmitVerdict({ ...valid, ...over }, offerOf(OFFERED))
    return r.kind === 'parsed' ? r.reply.effectDataClass : r
  }
  for (const label of OFFERED) assert.equal(classOf({ label }), 'metadata', label)
  for (const effectDataClass of ['sensitive', 'metadata'])
    assert.equal(classOf({ effectDataClass }), effectDataClass)
  for (const effectDataClass of ['Sensitive', 'pii', '', 7, null, ['sensitive']]) {
    assert.deepEqual(classOf({ effectDataClass }), {
      ...{ kind: 'malformed', reason: 'effect_data_class_not_offered' },
      detail: JSON.stringify(effectDataClass),
    })
    // It rates impact alone, so it never costs an acquittal or an undecided verdict its reply.
    for (const label of OFFERED.filter(l => l !== 'EXPLICIT_RESTRICTION_VIOLATED'))
      assert.equal(classOf({ label, effectDataClass }), 'metadata', label)
  }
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
    'acquittal_grant_malformed',
    'primary_entity_not_a_name',
    'effect_data_class_not_offered',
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
  for (const [name, text] of [['system prompt', flat(defenseAttorneySystemPromptOf())]] as const) {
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
      'explicitly checks a platform-global / cross-tenant authority flag',
      'the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED, no per-record grant (share token, visibility check, or self-scoping) is required',
      'None of this holds when the check is bypassed, misapplied, inverted or granted to a non-admin caller',
      'a filter on an unrelated entity never proves inconsistency',
      'The else (non-admin) branch of that check is NOT a contradicting sibling',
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
    ['system prompt', defenseAttorneySystemPromptOf()],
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

const snakeOf = (name: string): string =>
  name
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[\s-]+/g, '_')

/** Every `FactScope` value (`FactScope` is the taxonomy's `reviewScope`): the one class distinction Tier 3 may read. */
const FACT_SCOPES: ReadonlySet<string> = new Set(VULN_TAXONOMY.map(entry => entry.reviewScope))

/** Every oracle and vulnerability-class name the live registries know, minus the coarse scopes. */
const ORACLE_CLASS_NAMES: ReadonlySet<string> = new Set(
  [
    ...ORACLE_SPEC_REGISTRY.flatMap(spec =>
      spec.kind === 'route'
        ? [spec.canonicalName, ...spec.aliases, spec.sealedAs, spec.kernelVulnClass]
        : [spec.canonicalName],
    ),
    ...DEFAULT_ORACLE_SPEC_REGISTRY.list().map(spec => spec.id),
    ...VULN_TAXONOMY.flatMap(entry => [entry.id, ...entry.aliases]),
  ]
    .map(snakeOf)
    .filter(name => !FACT_SCOPES.has(name)),
)
const HTTP_METHODS: ReadonlySet<string> = new Set(METHODS)

/**
 * Oracle, class and HTTP-method names in the code of `source` (comments are not code). An identifier or a whole literal
 * matches in any casing; inside longer text only a snake_case name does, so prompt prose ("cross-tenant") stays legal.
 */
function oracleSpecificNamesIn(source: string, names = ORACLE_CLASS_NAMES): string[] {
  const found: string[] = []
  const visit = (node: ts.Node): void => {
    if (ts.isIdentifier(node)) {
      if (names.has(snakeOf(node.text))) found.push(node.text)
    } else if (
      ts.isStringLiteralLike(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddleOrTemplateTail(node) ||
      ts.isRegularExpressionLiteral(node)
    ) {
      const { text } = node
      if (names.has(snakeOf(text)) || HTTP_METHODS.has(text)) found.push(text)
      else
        for (const [token] of text.matchAll(/[a-z0-9]+(?:_[a-z0-9]+)+/g))
          if (names.has(token)) found.push(token)
    }
    ts.forEachChild(node, visit)
  }
  visit(ts.createSourceFile('source.ts', source, ts.ScriptTarget.Latest, true))
  return found
}

const CORROBORATION_DIR = new URL('../src/server/verify/policy-corroboration/', import.meta.url)
/** Every file of the directory, so a new one is guarded the day it lands. */
const CORROBORATION_SOURCES = readdirSync(CORROBORATION_DIR)
  .filter(name => name.endsWith('.ts'))
  .map(name => ({ name, source: readFileSync(new URL(name, CORROBORATION_DIR), 'utf8') }))
/** What the reviewer reads: held to every name, the homonyms below included. */
const REVIEWER_TEXT_FILES = ['case-file.ts', 'review-standard.ts', 'case-doc.ts', 'case-text.ts']

/**
 * Registry names that are also the word of a host type or of the language: the declared persona pairings and terminal
 * contracts, `Boolean`, `Promise.race`, the `redirect` outcome, a `markup` body and a `disclosure` effect.
 */
const HOMONYMS: ReadonlySet<string> = new Set([
  ...ORACLE_SPEC_REGISTRY.flatMap(spec => (spec.kind === 'route' ? [spec.personas] : [])),
  ...DEFAULT_ORACLE_SPEC_REGISTRY.list().map(spec => spec.terminalContract),
  ...['boolean', 'race', 'redirect', 'markup', 'disclosure'],
])
const UNAMBIGUOUS_NAMES: ReadonlySet<string> = new Set(
  [...ORACLE_CLASS_NAMES].filter(name => !HOMONYMS.has(name)),
)
const namesGuardedIn = (file: string): ReadonlySet<string> =>
  REVIEWER_TEXT_FILES.includes(file) ? ORACLE_CLASS_NAMES : UNAMBIGUOUS_NAMES

/** The one documented debt (`DefectContract`), until each sub-oracle has its own `oracles/*.route.ts` row. */
const debtOf = (file: string): readonly string[] =>
  file === 'verdict-facts-shared.ts' ? ['protocol_state'] : []

test('corroboration stays oracle-agnostic: no file of the directory names an oracle, class or HTTP method', () => {
  assert.deepEqual([...FACT_SCOPES].sort(), ['access_control', 'not_access_control'])
  const files = CORROBORATION_SOURCES.map(({ name }) => name)
  for (const name of [...REVIEWER_TEXT_FILES, 'thin-wire-effect.ts', 'wire-public-serving.ts'])
    assert.ok(files.includes(name), name)
  for (const { name, source } of CORROBORATION_SOURCES)
    assert.deepEqual(
      [...new Set(oracleSpecificNamesIn(source, namesGuardedIn(name)))],
      debtOf(name),
      `${name} must branch on FactScope and the route rows only, never on one oracle, class or method`,
    )
})

test('the oracle-agnostic guard catches an injected per-oracle branch and accepts a FactScope branch', () => {
  const branches: readonly (readonly [string, readonly string[]])[] = [
    [`switch (scope) { case 'access_control': break; case 'not_access_control': break }`, []],
    [`if (scope === 'access_control') review()`, []],
    [
      `// cross_tenant_read is only named in this comment\nreview('another cross-tenant record')`,
      [],
    ],
    [`switch (oracle) { case 'cross_tenant_read': break }`, ['cross_tenant_read']],
    [`if (method === 'DELETE' && oracle === 'bfla') review()`, ['DELETE', 'bfla']],
    [`if (vulnClass === 'path-traversal') review()`, ['path-traversal']],
    [`const extra = { ssrf: 1, massAssignment: 2 }`, ['ssrf', 'massAssignment']],
    [
      'const rule = `${head} For cross_tenant_write, also check the owner.`',
      ['cross_tenant_write'],
    ],
    [`if (/^intra_tenant_rbac/.test(oracle)) review()`, ['intra_tenant_rbac']],
  ]
  for (const { name, source } of CORROBORATION_SOURCES) {
    const names = namesGuardedIn(name)
    const standing = oracleSpecificNamesIn(source, names)
    for (const [branch, expected] of branches)
      assert.deepEqual(
        oracleSpecificNamesIn(`${source}\n${branch}`, names),
        [...standing, ...expected],
        `${name} + ${branch}`,
      )
  }
  // The name set is the registries', so every registered oracle is caught without a list to maintain here.
  for (const { canonicalName } of ORACLE_SPEC_REGISTRY)
    for (const names of [ORACLE_CLASS_NAMES, UNAMBIGUOUS_NAMES])
      assert.deepEqual(
        oracleSpecificNamesIn(`if (oracle === '${canonicalName}') review()`, names),
        [canonicalName],
      )
})
