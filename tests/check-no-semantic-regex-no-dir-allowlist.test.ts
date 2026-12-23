/**
 * `check-no-semantic-regex.ts` grants `@syntactic-regex` waivers to exact files only — never a directory prefix.
 * A new tagged semantic regex / word list anywhere under `src/server/core/**` or `src/server/protocol/codecs/**`
 * must fail the gate, while the explicitly migrated wire-token files keep their tag-honoured exemption.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import * as gate from '../scripts/check-no-semantic-regex.ts'
import {
  isSyntacticAllowlisted,
  scanSemanticSource,
  SYNTACTIC_ALLOWLIST_FILES,
} from '../scripts/check-no-semantic-regex.ts'

const SCRIPT = resolve(import.meta.dirname, '..', 'scripts', 'check-no-semantic-regex.ts')

const TAGGED_SEMANTIC_REGEX = [
  '// @syntactic-regex: wire-grammar RFC 9110 §5.6.2',
  'export const PATTERN = /^(?:admin|owner|tenant)$/',
  '',
].join('\n')
const TAGGED_SEMANTIC_WORDLIST = [
  '// @syntactic-regex: rfc RFC 9110 §5.6.2',
  "export const NAMES: ReadonlySet<string> = new Set(['x-tenant-id', 'x-role', 'x-workspace', 'x-organization'])",
  '',
].join('\n')

function withFixtureRepo(
  files: Readonly<Record<string, string>>,
  body: (root: string) => void,
): void {
  const root = mkdtempSync(join(tmpdir(), 'cnsr-no-dir-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    mkdirSync(dirname(join(root, gate.DEFAULT_BASELINE_REL)), { recursive: true })
    writeFileSync(
      join(root, gate.DEFAULT_BASELINE_REL),
      JSON.stringify({ version: 1, tombstones: [], files: {} }),
    )
    body(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

function runGate(root: string): { status: number | null; output: string } {
  const res = spawnSync(process.execPath, [SCRIPT, '--root', root], {
    encoding: 'utf8',
    env: { ...process.env, KOVO_GATE_BASE_REF: '' },
  })
  return { status: res.status, output: `${res.stdout}${res.stderr}` }
}

test('no directory-prefix waiver is exported and the allowlist holds exact .ts files only', () => {
  assert.equal('SYNTACTIC_ALLOWLIST_DIRS' in gate, false)
  for (const rel of SYNTACTIC_ALLOWLIST_FILES)
    assert.match(rel, /\.ts$/, `${rel} must be an exact file, not a directory prefix`)
  assert.equal(isSyntacticAllowlisted('core/'), false)
  assert.equal(isSyntacticAllowlisted('core/new-module.ts'), false)
  assert.equal(isSyntacticAllowlisted('protocol/codecs/'), false)
  assert.equal(isSyntacticAllowlisted('protocol/codecs/new-codec.ts'), false)
  assert.equal(isSyntacticAllowlisted('core/http/auth-custody-facts.ts'), true)
  assert.equal(isSyntacticAllowlisted('core/http/credential-headers.ts'), true)
  assert.equal(isSyntacticAllowlisted('core/http/auth-denial-codes.ts'), true)
})

test('a tagged semantic regex under core/ or protocol/codecs/ is still a hit (tag ignored outside exact files)', () => {
  for (const rel of ['core/http/new-header-matcher.ts', 'protocol/codecs/new-codec.ts']) {
    const { hits } = scanSemanticSource(TAGGED_SEMANTIC_REGEX, { rel })
    assert.equal(hits.length, 1, rel)
    assert.equal(hits[0]!.invariant, 'NO-SEMANTIC-REGEX')
  }
  // Clean twin: the same tagged pattern inside an exact allowlisted file stays exempt.
  assert.equal(
    scanSemanticSource(TAGGED_SEMANTIC_REGEX, { rel: 'core/http/credential-headers.ts' }).hits
      .length,
    0,
  )
})

test('inside an exact allowlisted file a tag still needs its standards citation before the separator', () => {
  const rel = 'core/http/credential-headers.ts'
  for (const [tag, rejection] of [
    ['wire-grammar — RFC 9110 §5.6.2', 'citation_after_separator'],
    ['wire-grammar isTenantHeaderName', 'citation_not_a_standard'],
    ['rfc HOST_HEADER_NAMES', 'citation_not_a_standard'],
  ] as const) {
    const source = TAGGED_SEMANTIC_REGEX.replace('wire-grammar RFC 9110 §5.6.2', tag)
    const { hits } = scanSemanticSource(source, { rel })
    assert.equal(hits.length, 1, tag)
    assert.ok(hits[0]!.reason.includes(`rejected: ${rejection}`), hits[0]!.reason)
  }
})

test('real process: new tagged semantic regex / word list under core/** and protocol/codecs/** fails the gate', () => {
  withFixtureRepo(
    {
      'src/server/core/http/new-header-matcher.ts': TAGGED_SEMANTIC_REGEX,
      'src/server/protocol/codecs/new-codec.ts': TAGGED_SEMANTIC_WORDLIST,
    },
    root => {
      const { status, output } = runGate(root)
      assert.equal(status, 1, output)
      assert.match(
        output,
        /src\/server\/core\/http\/new-header-matcher\.ts:\d+ \[NO-SEMANTIC-REGEX\]/,
      )
      assert.match(
        output,
        /src\/server\/protocol\/codecs\/new-codec\.ts:\d+ \[NO-SEMANTIC-WORDLIST-MATCHER\]/,
      )
      assert.match(output, /FAIL/)
    },
  )
})

test('real process clean twin: the same tagged sources in the exact allowlisted files pass the gate', () => {
  withFixtureRepo(
    {
      'src/server/core/http/credential-headers.ts': TAGGED_SEMANTIC_WORDLIST,
      'src/server/core/http/auth-custody-facts.ts': TAGGED_SEMANTIC_REGEX,
    },
    root => {
      const { status, output } = runGate(root)
      assert.equal(status, 0, output)
      assert.match(output, /PASS/)
    },
  )
})

// DJ-BL5-S1: laundering shapes that hid prose matchers from the AST scan.
const LETTER_CLASS_REGEX = 'export const R = /unauthori[z]ed|forbidd[e]n/\n'
const CODE_TABLE = [
  '// @syntactic-regex: wire-grammar RFC 9110 §5.6.2',
  'export const T = Object.freeze({ UNAUTHORIZED: 1, FORBIDDEN: 2, PERMISSION_DENIED: 3, SESSION_EXPIRED: 4 })',
  '',
].join('\n')
const WIRE_GRAMMAR = 'export const NEXT_ACTION_ID_RE = /^[0-9a-f]{40}(?:[0-9a-f]{2})?$/i\n'

const invariantsOf = (source: string, rel = 'core/http/new-matcher.ts') =>
  scanSemanticSource(source, { rel }).hits.map(h => h.invariant)

test('letter classes, escapes, and UPPER_SNAKE code tables are hits; wire grammar is not', () => {
  assert.deepEqual(invariantsOf(LETTER_CLASS_REGEX), ['NO-SEMANTIC-REGEX'])
  assert.deepEqual(invariantsOf('const R = /[Aa]dmin|[Oo]wner/\n'), ['NO-SEMANTIC-REGEX'])
  assert.deepEqual(invariantsOf('const R = new RegExp("forbidd\\x65n|ses\\u0073ion")\n'), [
    'NO-SEMANTIC-REGEX',
  ])
  assert.deepEqual(invariantsOf(CODE_TABLE), ['NO-SEMANTIC-WORDLIST-MATCHER'])
  assert.deepEqual(invariantsOf(WIRE_GRAMMAR), [])
  // Clean twin: the tagged code table inside its exact allowlisted file is exempt.
  assert.deepEqual(invariantsOf(CODE_TABLE, 'core/http/auth-denial-codes.ts'), [])
  // Clean twin: an UPPER_SNAKE table with no semantic vocabulary is no word list.
  assert.deepEqual(
    invariantsOf('const T = { NOT_FOUND: 1, BAD_REQUEST: 2, PARSE_ERROR: 3, TIMEOUT: 4 }\n'),
    [],
  )
})

test('RegExp aliases / parens, any split delimiter, and exported regex-source strings are hits', () => {
  assert.deepEqual(invariantsOf('const R = RegExp\nexport const X = new R("admin|owner")\n'), [
    'NO-SEMANTIC-REGEX',
  ])
  assert.deepEqual(invariantsOf('export const X = new (globalThis.RegExp)("tenant|workspace")\n'), [
    'NO-SEMANTIC-REGEX',
  ])
  assert.deepEqual(invariantsOf("export const W = 'admin/owner/tenant/role'.split('/')\n"), [
    'NO-SEMANTIC-WORDLIST-MATCHER',
  ])
  assert.deepEqual(invariantsOf("export const SRC = 'admin|owner'\n"), ['NO-SEMANTIC-REGEX'])
  // Clean twins: prose (whitespace) and a non-exported or vocabulary-free alternation are not regex sources.
  assert.deepEqual(invariantsOf("export const MSG = 'Ask an admin | owner to grant access'\n"), [])
  assert.deepEqual(invariantsOf("export const SRC = 'json|xml|yaml'\n"), [])
})

test('real process: letter-class regex and code table outside the allowlist fail; wire grammar passes', () => {
  withFixtureRepo(
    {
      'src/server/core/http/new-matcher.ts': LETTER_CLASS_REGEX,
      'src/server/protocol/codecs/new-codes.ts': CODE_TABLE,
    },
    root => {
      const { status, output } = runGate(root)
      assert.equal(status, 1, output)
      assert.match(output, /src\/server\/core\/http\/new-matcher\.ts:\d+ \[NO-SEMANTIC-REGEX\]/)
      assert.match(
        output,
        /src\/server\/protocol\/codecs\/new-codes\.ts:\d+ \[NO-SEMANTIC-WORDLIST-MATCHER\]/,
      )
    },
  )
  withFixtureRepo(
    {
      'src/server/core/http/next-flight.ts': WIRE_GRAMMAR,
      'src/server/core/http/auth-denial-codes.ts': CODE_TABLE,
    },
    root => {
      const { status, output } = runGate(root)
      assert.equal(status, 0, output)
      assert.match(output, /PASS/)
    },
  )
})
