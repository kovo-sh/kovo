/**
 * Shared `@syntactic-regex: <kind> <citation> [— reason]` grammar (`scripts/lib/syntactic-tag.mts`) and its two
 * consumers: the semantic-regex ban honours only a VALID tag in a real comment (inside its exact allowlisted files),
 * and the Bitter-Lesson ratchet reads tags from real comments only and reports each one in `--json` `exemptions[]`.
 *
 * Also the vocabulary-source inventory (`scripts/lib/bl-vocabulary-source.mts`) the same two consumers share: V1-V5 and
 * string-keyed lookup Records are counted, and an AST-verified closed enum (`kovo-adt`: same-file literal-union / enum
 * pin, exact membership only, not exported) is exempt in both.
 * Both gate CLIs run through their exported `main` in-process against hermetic fixture trees.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import ts from 'typescript-v6'
import { main as blRatchetMain } from '../scripts/check-bl-heuristic-ratchet.mts'
import { main as semanticRegexMain } from '../scripts/check-no-semantic-regex.ts'
import { scanSemanticSource } from '../scripts/lib/semantic-regex-scan.ts'
import { countVocabulary, scanVocabularySources } from '../scripts/lib/bl-vocabulary-source.mts'
import { collectSyntacticTags, parseSyntacticTag } from '../scripts/lib/syntactic-tag.mts'
import { commitAsMain } from './helpers/bl-ratchet-fixture.ts'

// Hermetic fixtures: the BL ratchet's base is their own origin/main, no shared findings store.
delete process.env.KOVO_GATE_BASE_REF
process.env.KOVO_STATIC_CHECK_CACHE = 'off'

const parse = (body: string) => parseSyntacticTag(`// @syntactic-regex: ${body}`)

test('accepts <kind> <citation> [— reason]: standards for rfc / wire-grammar, code references for host kinds', () => {
  for (const [body, kind, citation] of [
    ['rfc RFC 9110 §5.6.2 tchar', 'rfc', 'RFC 9110 §5.6.2 tchar'],
    ['rfc RFC9110 token', 'rfc', 'RFC9110 token'],
    [
      'rfc ECMA-262 §12.3 LineTerminator — never a semantic match',
      'rfc',
      'ECMA-262 §12.3 LineTerminator',
    ],
    ['rfc WHATWG URL special schemes', 'rfc', 'WHATWG URL special schemes'],
    ['wire-grammar RFC 8259 §7 — string token', 'wire-grammar', 'RFC 8259 §7'],
    [
      'wire-grammar JSON Schema `enum` of a tool call',
      'wire-grammar',
      'JSON Schema `enum` of a tool call',
    ],
    [
      'wire-grammar MySQL account `Host` ACL syntax',
      'wire-grammar',
      'MySQL account `Host` ACL syntax',
    ],
    [
      'wire-grammar OCI container-reference grammar',
      'wire-grammar',
      'OCI container-reference grammar',
    ],
    // A backtick span may name the host codec export that implements the grammar.
    [
      'wire-grammar `isTenantContextHeaderName` — exact names',
      'wire-grammar',
      '`isTenantContextHeaderName`',
    ],
    ['canary `HOST_MARKER_RE` — host-minted marker alphabet', 'canary', '`HOST_MARKER_RE`'],
    ['canary HOST_MARKER_RE', 'canary', 'HOST_MARKER_RE'],
    ['canary shieldToken() — exact inverse', 'canary', 'shieldToken()'],
    ['redaction SECRET_KEY_CORE -- over-redacts only', 'redaction', 'SECRET_KEY_CORE'],
    ['lexer Unicode UAX #44 General_Category N', 'lexer', 'Unicode UAX #44 General_Category N'],
  ] as const) {
    const tag = parse(body)
    assert.equal(tag?.kind, 'valid', body)
    if (tag?.kind !== 'valid') continue
    assert.equal(tag.tagKind, kind, body)
    assert.equal(tag.citation, citation, body)
  }
  const block = parseSyntacticTag('/* @syntactic-regex: rfc RFC 3986 §3.1 */')
  assert.equal(block?.kind === 'valid' && block.citation, 'RFC 3986 §3.1')
})

test('rejects free-text tags, citations after the separator, non-standard and camelCase citations', () => {
  for (const [body, rejection] of [
    ['the closed set of event kinds', 'unknown_kind'],
    ['closed internal enum', 'unknown_kind'],
    ['JSON error-envelope wire member names (RFC 9457)', 'unknown_kind'],
    ['RFC 9110 field-value CTL ban', 'unknown_kind'],
    ['protocol-enum — closed transport protocol set', 'unknown_kind'],
    ['rfc9110-safe-methods-strict', 'unknown_kind'],
    ['wire-grammar', 'missing_citation'],
    ['rfc', 'missing_citation'],
    // The citation must come strictly before the reason separator.
    ['wire-grammar — RFC 8259 §2 insignificant whitespace.', 'citation_after_separator'],
    ['rfc — RFC 9110 §5.6.2 tchar', 'citation_after_separator'],
    ['lexer — the tokenizer lower-cases ASCII upper alphas only', 'citation_after_separator'],
    // rfc / wire-grammar need a concrete standard or protocol: a code identifier or a lower-case slug is not one.
    ['rfc HOST_MARKER_RE', 'citation_not_a_standard'],
    ['rfc rfc9110 tokens', 'citation_not_a_standard'],
    ['rfc the closed method set — RFC 9110', 'citation_not_a_standard'],
    ['wire-grammar parseCookieHeader', 'citation_not_a_standard'],
    ['wire-grammar (Docker / Podman CLI stderr)', 'citation_not_a_standard'],
    ['wire-grammar PostgreSQLish dialect', 'citation_not_a_standard'],
    // Host kinds need a structured code reference or a spec number: a bare camelCase word is not one.
    ['canary shieldToken', 'citation_not_a_reference'],
    [
      'redaction (credential key-name grammar; a false hit only over-redacts)',
      'citation_not_a_reference',
    ],
    ['', 'missing_kind'],
  ] as const) {
    const tag = parse(body)
    assert.equal(tag?.kind, 'rejected', body)
    assert.equal(tag?.kind === 'rejected' && tag.rejection, rejection, body)
  }
  assert.equal(parseSyntacticTag('// an ordinary comment'), null)
})

test('collectSyntacticTags reads real comments only, wherever the comment sits', () => {
  const text = [
    "const fake = '// @syntactic-regex: rfc RFC 9110'", // 1: string literal, never a tag
    'const A = // @syntactic-regex: rfc RFC 9110 §5.6.2', // 2: trailing comment after `=`
    '  /^[a-z]+$/',
    'const B = s',
    '  .trim()',
    '  // @syntactic-regex: wire-grammar RFC 8259 §7', // 6: comment before a bare `.` token
    '  .replace(/\\//g, "/")',
    '/**',
    ' * Doc block.',
    ' * @syntactic-regex: wire-grammar', // 10: JSDoc line (rejected: bare kind)
    ' */',
    'export const C = /x/',
    '// @syntactic-regex: lexer ECMA-262 §12.7', // 13: trailing EOF comment
    '',
  ].join('\n')
  const sf = ts.createSourceFile('x.ts', text, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS)
  const tags = collectSyntacticTags(sf)
  assert.deepEqual(
    tags.map(t => [t.line, t.tag.kind]),
    [
      [2, 'valid'],
      [6, 'valid'],
      [10, 'rejected'],
      [13, 'valid'],
    ],
  )
  assert.equal(tags.find(t => t.line === 10)?.commentEndLine, 11)
})

const SEMANTIC_REGEX = 'export const PATTERN = /^(?:admin|owner|tenant)$/\n'
const ALLOWLISTED = 'core/http/credential-headers.ts'

test('semantic-regex scan: only a valid tag in a real comment exempts, inside allowlisted files only', () => {
  const hitsOf = (source: string, rel = ALLOWLISTED) => scanSemanticSource(source, { rel }).hits
  assert.equal(
    hitsOf(`// @syntactic-regex: wire-grammar RFC 9110 §5.6.2\n${SEMANTIC_REGEX}`).length,
    0,
  )
  const bare = hitsOf(`// @syntactic-regex: wire-grammar\n${SEMANTIC_REGEX}`)
  assert.equal(bare.length, 1)
  assert.match(bare[0]!.reason, /rejected: missing_citation/)
  const prose = hitsOf(`// @syntactic-regex: the closed header set\n${SEMANTIC_REGEX}`)
  assert.match(prose[0]!.reason, /rejected: unknown_kind/)
  // A string literal spelling the tag is not a comment.
  const inString =
    "const NOTE = '// @syntactic-regex: rfc RFC 9110'; export const P = /^(?:admin|owner)$/\n"
  assert.equal(hitsOf(inString).length, 1)
  // Outside the exact allowlisted files even a valid tag is ignored.
  assert.equal(
    hitsOf(`// @syntactic-regex: rfc RFC 9110\n${SEMANTIC_REGEX}`, 'core/http/new-matcher.ts')
      .length,
    1,
  )
})

function fixture(t: TestContext, files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-syntactic-tag-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  return dir
}

/** Run a gate CLI's exported `main` in-process from `cwd`, collecting what it writes to stdout / stderr. */
function runMain(
  cwd: string,
  main: () => number,
): { status: number; stdout: string; stderr: string } {
  const out: string[] = []
  const err: string[] = []
  const prev = { cwd: process.cwd(), out: process.stdout.write, err: process.stderr.write }
  const sink = (buf: string[]) =>
    ((chunk: string | Uint8Array) => (buf.push(String(chunk)), true)) as never
  process.stdout.write = sink(out)
  process.stderr.write = sink(err)
  try {
    process.chdir(cwd)
    const status = main()
    return { status, stdout: out.join(''), stderr: err.join('') }
  } finally {
    process.chdir(prev.cwd)
    process.stdout.write = prev.out
    process.stderr.write = prev.err
  }
}
const runBl = (dir: string, ...args: string[]) => runMain(dir, () => blRatchetMain(args))

test('gate main: check-no-semantic-regex honours a valid tag and fails a bare-kind tag in an allowlisted file', t => {
  const run = (tag: string) => {
    const dir = fixture(t, {
      'src/server/core/http/credential-headers.ts': `${tag}\n${SEMANTIC_REGEX}`,
      'scripts/semantic-regex-ratchet.json': JSON.stringify({
        version: 1,
        tombstones: [],
        files: {},
      }),
    })
    return runMain(dir, () => semanticRegexMain(['--root', dir]))
  }
  const valid = run('// @syntactic-regex: wire-grammar RFC 9110 §5.6.2')
  assert.equal(valid.status, 0, valid.stderr)
  assert.match(valid.stdout, /PASS/)
  const bare = run('// @syntactic-regex: wire-grammar')
  assert.equal(bare.status, 1, bare.stdout)
  assert.match(
    bare.stderr,
    /credential-headers\.ts:2 \[NO-SEMANTIC-REGEX\].*rejected: missing_citation/,
  )
})

test('gate main: the BL ratchet reads tags from real comments only and reports them in exemptions[]', t => {
  const dir = fixture(t, {
    'src/server/core/a.ts': [
      '// @syntactic-regex: rfc RFC 9110 §5.6.2',
      'export const TCHAR = /^[a-z]+$/',
      '// @syntactic-regex: closed internal set',
      'export const LEGACY = /^[0-9]+$/',
      "export const NOTE = '// @syntactic-regex: rfc RFC 9110'; export const UNTAGGED = /^q$/",
      '',
    ].join('\n'),
  })
  commitAsMain(dir)
  const r = runBl(dir, '--json')
  assert.equal(r.status, 0, r.stderr)
  const out = JSON.parse(r.stdout)
  // The string-literal "tag" exempts nothing: UNTAGGED is the one counted regex line.
  assert.equal(out.current.regexHits, 1)
  assert.deepEqual(out.exemptionSummary, {
    syntactic_tag: 1,
    rejected_syntactic_tag: 1,
    closed_enum: 0,
  })
  assert.deepEqual(
    out.exemptions.map((e: { kind: string; line: number }) => [e.kind, e.line]),
    [
      ['syntactic_tag', 1],
      ['rejected_syntactic_tag', 3],
    ],
  )
  assert.equal(out.exemptions[1].rejection, 'unknown_kind')
})

const TAGGED_SOURCE = [
  '// @syntactic-regex: closed internal set',
  'export const LEGACY = /^[0-9]+$/',
  '// @syntactic-regex: rfc RFC 9110 §5.6.2',
  'export const TCHAR = /^[a-z]+$/',
  '',
].join('\n')

test('real process: a new rejected tag grows the debt cap even though it still exempts its regex', t => {
  const dir = fixture(t, { 'src/server/core/a.ts': TAGGED_SOURCE })
  const repo = commitAsMain(dir)
  const before = repo.ratchet(['--json'])
  assert.equal(JSON.parse(before.stdout).debt.base.rejectedSyntacticTags, 1, before.stderr)
  // Retag TCHAR with a free-text tag: regexHits stay flat (a rejected tag is still honoured), the debt cap fails.
  const grown = TAGGED_SOURCE.replace('rfc RFC 9110 §5.6.2', 'the HTTP token set')
  repo.commit({ 'src/server/core/a.ts': grown })
  const fail = repo.ratchet()
  assert.equal(fail.status, 1, fail.stdout)
  assert.match(fail.stderr, /src\/server debt rejectedSyntacticTags: 1 -> 2 \(\+1\)/)
  assert.match(fail.stderr, /src\/server\/core\/a\.ts: rejectedSyntacticTags \+1/)
  assert.match(fail.stderr, /src\/server\/core\/a\.ts:3 unknown_kind: the HTTP token set/)
  assert.match(fail.stderr, /<rfc\|wire-grammar\|canary\|redaction\|lexer> <citation> \[— reason\]/)
  assert.doesNotMatch(fail.stderr, /regexHits \d+ -> /)
  // Clean twin: a valid standards citation keeps the cap where it was.
  repo.commit({ 'src/server/core/a.ts': TAGGED_SOURCE })
  const pass = repo.ratchet()
  assert.equal(pass.status, 0, pass.stderr)
  assert.match(pass.stdout, /PASS .*debt rejectedSyntacticTags 1, V2_map_entries 0/)
})

test('gate main: every debt count is capped by the base tree, naming the file that grew', t => {
  const grow: Record<string, string> = {
    V2_map_entries: "export const f = (k: string) => new Map([['a', 1]]).get(k)\n",
    V3_split_literal: "const D = 'red green blue'.split(' ')\nexport const f = () => D\n",
    V4_probed_binding: "const G = ['l', 'r']\nexport const f = (s: string) => G.includes(s)\n",
    V5_inline_probed_array: "export const f = (s: string) => ['x1', 'x2'].includes(s)\n",
    lookup_record: "const L = { a: 'x', b: 'y' }\nexport const f = (s: string) => L[s as 'a']\n",
  }
  const dir = fixture(t, { 'src/server/core/a.ts': TAGGED_SOURCE })
  commitAsMain(dir)
  for (const [metric, text] of Object.entries(grow)) {
    writeFileSync(join(dir, 'src/server/core/b.ts'), text)
    const grown = runBl(dir)
    assert.equal(grown.status, 1, `${metric}: ${grown.stdout}`)
    assert.ok(grown.stderr.includes(`src/server debt ${metric}: 0 -> 1 (+1)`), grown.stderr)
    assert.ok(grown.stderr.includes(`  src/server/core/b.ts: ${metric} +1`), grown.stderr)
  }
})

const scan = (text: string) =>
  scanVocabularySources(
    ts.createSourceFile('x.ts', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS),
    () => false,
  )
const statuses = (text: string) => scan(text).map(f => [f.variant, f.status, f.binding])

test('counts V1 through V5 and string-keyed lookup Records', () => {
  const text = [
    "const A = new Set(['alpha', 'beta'])", // V1
    "const B = Object.freeze(['gamma', /delta/])", // V1
    "const C = new Map([['k1', 1], ['k2', 2]])", // V2
    "const D = 'red green blue'.split(' ')", // V3 split literal
    "const E = ('one,' + 'two,three').split(',')", // V3 concat of literals
    "const F = wordSet('north south east')", // V3 single-string-arg helper
    "const G = ['left', 'right'] as const", // V4 (probed below)
    "const H = ['up', 'down']", // V4 (iterated below)
    'const I = { small: 1, large: 2 }', // lookup Record (computed-key probe below)
    "const J = Object.freeze({ on: 'y', off: 'n' })", // lookup Record (`in` probe below)
    'export function f(s: string) {',
    '  for (const h of H) void h',
    "  return G.includes(s as never) || ['x1', 'x2'].indexOf(s) >= 0 || I[s as 'small'] || s in J", // V5
    '}',
    'const NOT_PROBED = ["a", "b"]', // never probed: not a vocabulary source
    'void NOT_PROBED.length',
    '',
  ].join('\n')
  assert.deepEqual(statuses(text), [
    ['V1_frozen_list', 'counted', 'A'],
    ['V1_frozen_list', 'counted', 'B'],
    ['V2_map_entries', 'counted', 'C'],
    ['V3_split_literal', 'counted', 'D'],
    ['V3_split_literal', 'counted', 'E'],
    ['V3_split_literal', 'counted', 'F'],
    ['V4_probed_binding', 'counted', 'G'],
    ['V4_probed_binding', 'counted', 'H'],
    ['lookup_record', 'counted', 'I'],
    ['lookup_record', 'counted', 'J'],
    ['V5_inline_probed_array', 'counted', null],
  ])
  assert.deepEqual(countVocabulary(scan(text)), {
    V1_frozen_list: 2,
    V2_map_entries: 1,
    V3_split_literal: 3,
    V4_probed_binding: 2,
    V5_inline_probed_array: 1,
    lookup_record: 2,
  })
})

test('a literal Record read only through an Object.keys / Object.entries rebuild is a lookup_record', () => {
  const text = [
    'const PRUNED: Readonly<Record<string, true>> = { dist: true, build: true, out: true }',
    'export const PRUNED_SET: ReadonlySet<string> = new Set(Object.keys(PRUNED))',
    "const LABELS = { open: 'o', shut: 's' }",
    'export const pairs = Object.entries(LABELS)',
    'const SIZES = { small: 1, large: 2 }',
    'export const sizeCount = Object.values(SIZES).length', // values only: never a key matcher
    "type Kind = 'open' | 'shut'",
    'const KIND_FLAG: Record<Kind, true> = { open: true, shut: true }',
    'const KINDS: ReadonlySet<string> = new Set(Object.keys(KIND_FLAG))',
    'export const isKind = (s: string): s is Kind => KINDS.has(s)',
    '',
  ].join('\n')
  assert.deepEqual(statuses(text), [
    ['lookup_record', 'counted', 'PRUNED'],
    ['lookup_record', 'counted', 'LABELS'],
    ['lookup_record', 'closed_enum', 'KIND_FLAG'],
  ])
})

const CLOSED = [
  "type Mode = 'shared' | 'exclusive' | 'none'",
  "const MODES = new Set<Mode>(['shared', 'exclusive', 'none'])",
  'export const isMode = (s: string): s is Mode => MODES.has(s as Mode)',
  '',
].join('\n')

// Enum-member containers (`{ [Phase.Open]: 1 }`, `new Set([Phase.Open])`) are not literal vocabulary at all.
test('auto-exempts a closed enum pinned to a same-file literal union or a typeof index', () => {
  assert.deepEqual(statuses(CLOSED), [['V1_frozen_list', 'closed_enum', 'MODES']])
  const typeofIndex = [
    "const ARMS = ['control', 'terminal'] as const",
    'type Arm = (typeof ARMS)[number]',
    'export const isArm = (s: string): s is Arm => (ARMS as readonly string[]).includes(s)',
    '',
  ].join('\n')
  assert.deepEqual(statuses(typeofIndex), [['V4_probed_binding', 'closed_enum', 'ARMS']])
  const enumPinned = [
    'enum Phase { Open = 1, Closed = 2 }',
    'const RANK: Record<Phase, number> = { [Phase.Open]: 1, [Phase.Closed]: 2 }',
    'const NAMES: ReadonlySet<Phase> = new Set([Phase.Open])',
    'const LABELS: Readonly<Record<string, Phase>> = { open: Phase.Open, closed: Phase.Closed }',
    "type Kind = 'open' | 'closed'",
    'const KIND_RANK: Record<Kind, number> = { open: 1, closed: 2 }',
    'export const rank = (k: Kind) => KIND_RANK[k] + RANK[Phase.Open] + NAMES.size + Object.keys(LABELS).length',
    '',
  ].join('\n')
  assert.deepEqual(statuses(enumPinned), [['lookup_record', 'closed_enum', 'KIND_RANK']])
})

test('fails closed: fuzzy / case-folded matching, an export, an unverifiable or `string` pin all count', () => {
  const variants: Record<string, string> = {
    caseFolded: CLOSED.replace('MODES.has(s as Mode)', 'MODES.has(s.toLowerCase() as Mode)'),
    prefix: `${CLOSED}export const pre = (s: string) => [...MODES].some(m => s.startsWith(m))\n`,
    substring: `${CLOSED}export const sub = (s: string) => { for (const m of MODES) if (s.includes(m)) return m }\n`,
    regexTest: `${CLOSED}export const re = (s: string) => MODES.has(s as Mode) && /x/.test(s)\n`,
    exported: CLOSED.replace('const MODES', 'export const MODES'),
    exportedLater: `${CLOSED}export { MODES }\n`,
    importedPin: CLOSED.replace(
      "type Mode = 'shared' | 'exclusive' | 'none'",
      "import type { Mode } from './m.ts'",
    ),
    stringPin: CLOSED.replace('new Set<Mode>', 'new Set<string>'),
  }
  for (const [name, text] of Object.entries(variants))
    assert.deepEqual(statuses(text), [['V1_frozen_list', 'counted', 'MODES']], name)
})

test('semantic-regex word-list ban applies the same closed-enum exemption', () => {
  const roles = [
    "type SlotRole = 'admin' | 'owner' | 'member' | 'guest'",
    "const SLOT_ROLES = new Set<SlotRole>(['admin', 'owner', 'member', 'guest'])",
    'export const isSlot = (s: string) => SLOT_ROLES.has(s as SlotRole)',
    '',
  ].join('\n')
  const rel = 'verify/new-slots.ts'
  assert.equal(scanSemanticSource(roles, { rel }).hits.length, 0)
  const folded = roles.replace(
    'SLOT_ROLES.has(s as SlotRole)',
    'SLOT_ROLES.has(s.toLowerCase() as SlotRole)',
  )
  assert.deepEqual(
    scanSemanticSource(folded, { rel }).hits.map(h => h.invariant),
    ['NO-SEMANTIC-WORDLIST-MATCHER'],
  )
  const exported = roles.replace('const SLOT_ROLES', 'export const SLOT_ROLES')
  assert.equal(scanSemanticSource(exported, { rel }).hits.length, 1)
})

test('live src: oracle-spec.ts CTL_ROLES stays an auto-exempt closed enum only through its typeof-index pin', () => {
  const rel = 'oracle-spec.ts'
  const text = readFileSync(join(import.meta.dirname, '..', 'src', 'server', rel), 'utf8')
  const pin = 'export type OracleControlRole = (typeof CTL_ROLES)[number]'
  assert.ok(text.includes(pin), `${rel} still pins OracleControlRole to (typeof CTL_ROLES)[number]`)
  const declLine = text.split('\n').findIndex(l => l.startsWith('const CTL_ROLES = [')) + 1
  assert.ok(declLine > 0, `${rel} still declares CTL_ROLES as a local const array`)
  // The closed control-role enum spells semantic stems (`owner`, `unauthorized`) yet is never a word-list hit...
  assert.deepEqual(
    scanSemanticSource(text, { rel }).hits.filter(h => h.line === declLine),
    [],
  )
  // ...and the exemption is load-bearing: unpin the type and the same list is a semantic word-list matcher.
  const unpinned = text.replace(pin, 'export type OracleControlRole = string')
  assert.deepEqual(
    scanSemanticSource(unpinned, { rel })
      .hits.filter(h => h.line === declLine)
      .map(h => h.invariant),
    ['NO-SEMANTIC-WORDLIST-MATCHER'],
  )
})

test('gate main: the BL ratchet --json reports vocabulary counts and closed_enum exemptions', t => {
  const dir = fixture(t, {
    'src/server/core/closed.ts': CLOSED,
    'src/server/core/open.ts': [
      "const WORDS = new Set(['alpha', 'beta', 'gamma'])",
      "const LOOKUP = { a: 'x', b: 'y' }",
      'export const f = (s: string) => WORDS.has(s.toLowerCase()) || LOOKUP[s as "a"]',
      '',
    ].join('\n'),
  })
  commitAsMain(dir)
  const r = runBl(dir, '--json')
  assert.equal(r.status, 0, r.stderr)
  const out = JSON.parse(r.stdout)
  assert.equal(out.current.wordlistSets, 1)
  assert.equal(out.vocabulary.V1_frozen_list, 1)
  assert.equal(out.vocabulary.lookup_record, 1)
  assert.deepEqual(out.exemptions, [
    {
      kind: 'closed_enum',
      file: 'core/closed.ts',
      line: 2,
      binding: 'MODES',
      pinnedType: 'Mode',
      variant: 'V1_frozen_list',
    },
  ])
  // Growth guard: a new open word list fails the ratchet; the closed enum never did.
  writeFileSync(
    join(dir, 'src/server/core/open2.ts'),
    "export const W2 = new Set(['delta', 'epsilon'])\n",
  )
  const grown = runBl(dir)
  assert.equal(grown.status, 1, grown.stdout)
  assert.match(grown.stderr, /core\/open2\.ts: regexHits 0, wordlistSets \+1/)
})
