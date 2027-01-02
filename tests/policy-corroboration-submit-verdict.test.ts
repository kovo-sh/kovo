
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { METHODS } from 'node:http'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { offerOf } from './helpers/review-offer.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { submitVerdictTool } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type { ConfidenceOrder } from '../src/server/verify/policy-corroboration/verdict.ts'
import { VULN_TAXONOMY } from '../src/vuln-taxonomy.ts'

const OFFERED: ConfidenceOrder = [
  'open',
  'high',
  'low', 'medium',
]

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

test('corroboration stays oracle-agnostic: no file of the directory names an oracle, class or HTTP method', () => {
  assert.deepEqual([...FACT_SCOPES].sort(), ['access_control', 'not_access_control'])
  const files = CORROBORATION_SOURCES.map(({ name }) => name)
  for (const name of [...REVIEWER_TEXT_FILES, 'thin-wire-effect.ts', 'wire-public-serving.ts'])
    assert.ok(files.includes(name), name)
  for (const { name, source } of CORROBORATION_SOURCES)
    assert.deepEqual(
      [...new Set(oracleSpecificNamesIn(source, namesGuardedIn(name)))],
      [],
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
