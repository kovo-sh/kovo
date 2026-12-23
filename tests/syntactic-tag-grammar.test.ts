/**
 * Shared `@syntactic-regex: <kind> <citation> [— reason]` grammar (`scripts/lib/syntactic-tag.mts`) and its two
 * consumers: the semantic-regex ban honours only a VALID tag in a real comment (inside its exact allowlisted files),
 * and the Bitter-Lesson ratchet reads tags from real comments only and reports each one in `--json` `exemptions[]`.
 * Both gate CLIs run through their exported `main` in-process against hermetic fixture trees.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import ts from 'typescript-v6'
import { main as blRatchetMain } from '../scripts/check-bl-heuristic-ratchet.mts'
import { main as semanticRegexMain } from '../scripts/check-no-semantic-regex.ts'
import { scanSemanticSource } from '../scripts/lib/semantic-regex-scan.ts'
import { blDebtRaised, UNTRACKED_BL_DEBT } from '../scripts/lib/bl-debt-totals.mts'
import type { BlDebtAllowance } from '../scripts/lib/bl-debt-totals.mts'
import { decodeBlHeuristicBaseline } from '../scripts/lib/bl-baseline-format.mts'
import { collectSyntacticTags, parseSyntacticTag } from '../scripts/lib/syntactic-tag.mts'

// Hermetic fixtures: no base-ref comparison, no shared findings store.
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
  const init = runBl(dir, '--write-baseline')
  assert.equal(init.status, 0, init.stderr)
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

const RATCHET = join(import.meta.dirname, '..', 'scripts', 'check-bl-heuristic-ratchet.mts')
const TAGGED_SOURCE = [
  '// @syntactic-regex: closed internal set',
  'export const LEGACY = /^[0-9]+$/',
  '// @syntactic-regex: rfc RFC 9110 §5.6.2',
  'export const TCHAR = /^[a-z]+$/',
  '',
].join('\n')

test('real process: a new rejected tag grows the debt cap even though it still exempts its regex', t => {
  const dir = fixture(t, { 'src/server/core/a.ts': TAGGED_SOURCE })
  const env = { ...process.env }
  delete env.KOVO_GATE_BASE_REF
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [RATCHET, ...args], { cwd: dir, encoding: 'utf8', env })
  const init = run('--write-baseline')
  assert.equal(init.status, 0, init.stderr)
  const written = JSON.parse(readFileSync(join(dir, 'scripts/bl-heuristic-baseline.json'), 'utf8'))
  assert.equal(written.debt.rejectedSyntacticTags, 1)
  // Retag TCHAR with a free-text tag: regexHits stay flat (a rejected tag is still honoured), the debt cap fails.
  const grown = TAGGED_SOURCE.replace('rfc RFC 9110 §5.6.2', 'the HTTP token set')
  writeFileSync(join(dir, 'src/server/core/a.ts'), grown)
  const fail = run()
  assert.equal(fail.status, 1, fail.stdout)
  assert.match(fail.stderr, /src\/server debt rejectedSyntacticTags: 1 -> 2 \(\+1\)/)
  assert.match(fail.stderr, /src\/server\/core\/a\.ts:3 unknown_kind: the HTTP token set/)
  assert.match(fail.stderr, /<rfc\|wire-grammar\|canary\|redaction\|lexer> <citation> \[— reason\]/)
  assert.doesNotMatch(fail.stderr, /regexHits \d+ -> /)
  const raise = run('--write-baseline')
  assert.equal(raise.status, 1, 'write-baseline never raises a debt cap')
  // Clean twin: a valid standards citation keeps the cap where it was.
  writeFileSync(join(dir, 'src/server/core/a.ts'), TAGGED_SOURCE)
  const pass = run()
  assert.equal(pass.status, 0, pass.stderr)
  assert.match(pass.stdout, /PASS .*debt rejectedSyntacticTags 1, V2_map_entries 0/)
})

test('gate main: a baseline without the debt section bootstraps once; V2..V5 / lookup_record growth then fails', t => {
  const dir = fixture(t, { 'src/server/core/a.ts': TAGGED_SOURCE })
  const baselinePath = join(dir, 'scripts/bl-heuristic-baseline.json')
  assert.equal(runBl(dir, '--write-baseline').status, 0)
  const { debt: _debt, ...legacy } = JSON.parse(readFileSync(baselinePath, 'utf8'))
  writeFileSync(baselinePath, JSON.stringify(legacy))
  const untracked = runBl(dir)
  assert.equal(untracked.status, 0, untracked.stderr)
  assert.match(untracked.stdout, /has no debt section yet: run --write-baseline/)
  const boot = runBl(dir, '--write-baseline')
  assert.equal(boot.status, 0, boot.stderr)
  assert.match(boot.stdout, /\(debt caps bootstrapped\)/)
  writeFileSync(
    join(dir, 'src/server/core/b.ts'),
    "export const lookup = (k: string) => new Map([['a', 1]]).get(k)\n",
  )
  const grown = runBl(dir)
  assert.equal(grown.status, 1, grown.stdout)
  assert.match(grown.stderr, /debt V2_map_entries: 0 -> 1 \(\+1\)/)
  // A malformed debt section is corrupt input, never read as untracked.
  writeFileSync(baselinePath, JSON.stringify({ ...legacy, debt: { rejectedSyntacticTags: -1 } }))
  assert.equal(runBl(dir).status, 2)
})

test('the committed repo baseline tracks the debt totals, so the shrink-only debt caps actually fire', () => {
  const path = join(
    dirname(new URL(import.meta.url).pathname),
    '../scripts/bl-heuristic-baseline.json',
  )
  const decoded = decodeBlHeuristicBaseline(readFileSync(path, 'utf8'), path)
  assert.equal(decoded.kind, 'ok', JSON.stringify(decoded))
  assert.equal(decoded.kind === 'ok' && decoded.baseline.debt.kind, 'tracked')
})

test('base-ref debt compare: an untracked base bootstraps, a dropped or raised tracked total is a raise', () => {
  const tracked = (rejectedSyntacticTags: number): BlDebtAllowance => ({
    kind: 'tracked',
    totals: {
      rejectedSyntacticTags,
      V2_map_entries: 1,
      V3_split_literal: 1,
      V4_probed_binding: 1,
      V5_inline_probed_array: 1,
      lookup_record: 1,
    },
  })
  assert.deepEqual(blDebtRaised(UNTRACKED_BL_DEBT, tracked(9)), [])
  assert.deepEqual(blDebtRaised(tracked(2), tracked(1)), [])
  assert.deepEqual(blDebtRaised(tracked(2), tracked(3)), ['debt rejectedSyntacticTags 2 -> 3'])
  assert.match(blDebtRaised(tracked(2), UNTRACKED_BL_DEBT).join(), /debt section dropped/)
})
