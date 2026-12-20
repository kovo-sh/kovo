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
  '// @syntactic-regex: wire-grammar',
  'export const PATTERN = /^(?:admin|owner|tenant)$/',
  '',
].join('\n')
const TAGGED_SEMANTIC_WORDLIST = [
  '// @syntactic-regex: rfc',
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
