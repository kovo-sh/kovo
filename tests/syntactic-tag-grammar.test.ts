/**
 * Shared `@syntactic-regex: <kind> <citation> [— reason]` grammar (`scripts/lib/syntactic-tag.mts`) and its two
 * consumers: the semantic-regex ban honours only a VALID tag in a real comment (inside its exact allowlisted files),
 * and the Bitter-Lesson ratchet reads tags from real comments only and reports each one in `--json` `exemptions[]`.
 * Both gate CLIs run through their exported `main` in-process against hermetic fixture trees.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import ts from 'typescript-v6'
import { main as blRatchetMain } from '../scripts/check-bl-heuristic-ratchet.mts'
import { main as semanticRegexMain } from '../scripts/check-no-semantic-regex.ts'
import { scanSemanticSource } from '../scripts/lib/semantic-regex-scan.ts'
import { collectSyntacticTags, parseSyntacticTag } from '../scripts/lib/syntactic-tag.mts'

// Hermetic fixtures: no base-ref comparison, no shared findings store.
delete process.env.KOVO_GATE_BASE_REF
process.env.KOVO_STATIC_CHECK_CACHE = 'off'

const parse = (body: string) => parseSyntacticTag(`// @syntactic-regex: ${body}`)

test('accepts <kind> <citation> [— reason] with a spec number, code span or code identifier citation', () => {
  for (const [body, kind, citation] of [
    ['rfc RFC 9110 §5.6.2 tchar', 'rfc', 'RFC 9110 §5.6.2 tchar'],
    ['wire-grammar RFC 8259 §7 — string token', 'wire-grammar', 'RFC 8259 §7'],
    [
      'wire-grammar — RFC 8259 §2 insignificant whitespace.',
      'wire-grammar',
      'RFC 8259 §2 insignificant whitespace.',
    ],
    ['canary `HOST_MARKER_RE` — host-minted marker alphabet', 'canary', '`HOST_MARKER_RE`'],
    ['canary HOST_MARKER_RE', 'canary', 'HOST_MARKER_RE'],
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

test('rejects free-text tags: unknown kinds, bare kinds and prose citations', () => {
  for (const [body, rejection] of [
    ['the closed set of event kinds', 'unknown_kind'],
    ['closed internal enum', 'unknown_kind'],
    ['JSON error-envelope wire member names (RFC 9457)', 'unknown_kind'],
    ['RFC 9110 field-value CTL ban', 'unknown_kind'],
    ['protocol-enum — closed transport protocol set', 'unknown_kind'],
    ['rfc9110-safe-methods-strict', 'unknown_kind'],
    ['wire-grammar', 'missing_citation'],
    ['rfc', 'missing_citation'],
    [
      'redaction (credential key-name grammar; a false hit only over-redacts)',
      'citation_not_a_reference',
    ],
    ['lexer — the tokenizer lower-cases ASCII upper alphas only', 'citation_not_a_reference'],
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
