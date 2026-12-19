/**
 * SYSTEMATIC-HATCHET codemod (`scripts/test-hatchet.mts delete`): cuts named cases plus the top-level helpers only
 * they used, byte-exact elsewhere; deletes whole files; refuses a non-tooling test and a test of a gate static check.
 * Loopback boundary: a fixture repo root (policy docs, kernel manifest, a one-check `static_check` registry).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { deleteTestCases, isDeletionOnlyEdit } from '../scripts/test-hatchet.mts'

const CLI = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'test-hatchet.mts')

const REGISTRY = `static_check() {
  local label="$1"; shift
  local IFS=$'\\t'
  STATIC_SPECS+=("\${label}"$'\\t'"$*")
}
static_check "x check" node scripts/check-x.ts
`

const TOOL_TEST = `/** Header doc. */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { tool } from '../scripts/lib/tool.mts'

const KEPT = 1

function onlyForSlow(): number {
  return tool()
}

// The slow case.
test('slow case', () => {
  assert.equal(onlyForSlow(), 1)
})

test('kept case', () => {
  assert.equal(KEPT, 1)
})
`

const TOOL_TEST_CUT = `/** Header doc. */
import { test } from 'node:test'
import assert from 'node:assert/strict'

const KEPT = 1

test('kept case', () => {
  assert.equal(KEPT, 1)
})
`

function hatchetFixture(t: TestContext): { root: string; write: (f: string, b: string) => void } {
  const root = mkdtempSync(join(tmpdir(), 'kovo-hatchet-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const write = (f: string, body: string) => {
    mkdirSync(dirname(join(root, f)), { recursive: true })
    writeFileSync(join(root, f), body)
  }
  write('AGENTS.md', '# agents\n')
  write('.agents/rules/r3-05-kernel-review.md', '# r3-05\n')
  write('scripts/kernel-manifest.json', '{"files":[]}\n')
  write('scripts/worker-gate.sh', REGISTRY)
  write('scripts/check-x.ts', 'export const x = 1\n')
  write('scripts/lib/tool.mts', 'export const tool = (): number => 1\n')
  write('src/a.ts', 'export const a = 1\n')
  write('tests/tool.test.ts', TOOL_TEST)
  write('tests/gate.test.ts', "import '../scripts/check-x.ts'\n")
  write('tests/product.test.ts', "import '../scripts/lib/tool.mts'\nimport '../src/a.ts'\n")
  return { root, write }
}

const hatchet = (root: string, ...args: string[]) =>
  spawnSync(process.execPath, [CLI, 'delete', '--root', root, ...args], { encoding: 'utf8' })

test('cuts one named case and its now-unused helper; every other byte stays', t => {
  const { root } = hatchetFixture(t)
  const r = hatchet(root, '--file', 'tests/tool.test.ts', '--case', 'slow case')
  assert.equal(r.status, 0, r.stderr)
  const after = readFileSync(join(root, 'tests/tool.test.ts'), 'utf8')
  assert.equal(after, TOOL_TEST_CUT)
  assert.deepEqual(JSON.parse(r.stdout).deleted, ['slow case', 'onlyForSlow', 'tool'])
  assert.equal(isDeletionOnlyEdit('tests/tool.test.ts', TOOL_TEST, after), true)
})

test('no --case deletes the whole file', t => {
  const { root } = hatchetFixture(t)
  const r = hatchet(root, '--file', 'tests/tool.test.ts')
  assert.equal(r.status, 0, r.stderr)
  assert.equal(existsSync(join(root, 'tests/tool.test.ts')), false)
})

test('refuses a non-tooling test, a test of a gate static check, and an unknown case', t => {
  const { root } = hatchetFixture(t)
  const product = hatchet(root, '--file', 'tests/product.test.ts')
  assert.equal(product.status, 1)
  assert.match(product.stderr, /REFUSED tests\/product\.test\.ts is not a pure tooling test/)
  const gate = hatchet(root, '--file', 'tests/gate.test.ts')
  assert.equal(gate.status, 1)
  assert.match(
    gate.stderr,
    /REFUSED tests\/gate\.test\.ts reaches gate static check scripts\/check-x\.ts/,
  )
  assert.equal(existsSync(join(root, 'tests/gate.test.ts')), true)
  const unknown = hatchet(root, '--file', 'tests/tool.test.ts', '--case', 'no such case')
  assert.equal(unknown.status, 1)
  assert.match(unknown.stderr, /case "no such case" matches 0 test calls/)
  assert.equal(readFileSync(join(root, 'tests/tool.test.ts'), 'utf8'), TOOL_TEST)
})

test('nested cases cut by full name; a kept case edit or an added line is not deletion-only', () => {
  const base = `import { describe, it } from 'node:test'\n\ndescribe('g', () => {\n  it('a', () => {})\n\n  it('b', () => {})\n})\n`
  const cut = deleteTestCases('tests/n.test.ts', base, ['g > a'])
  assert.equal(cut.kind, 'ok')
  const text = cut.kind === 'ok' ? cut.text : ''
  assert.equal(
    text,
    `import { describe, it } from 'node:test'\n\ndescribe('g', () => {\n  it('b', () => {})\n})\n`,
  )
  assert.equal(isDeletionOnlyEdit('tests/n.test.ts', base, text), true)
  assert.equal(isDeletionOnlyEdit('tests/n.test.ts', base, text.replace("it('b'", "it('c'")), false)
  assert.equal(isDeletionOnlyEdit('tests/n.test.ts', base, `${text}const extra = 1\n`), false)
  assert.equal(
    isDeletionOnlyEdit('tests/n.test.ts', base, text.replace('() => {})', '() => { void 0 })')),
    false,
  )
})

test('a head that does not parse is never deletion-only', () => {
  const base = "import { test } from 'node:test'\n\ntest('a', () => {})\n\ntest('b', () => {})\n"
  assert.equal(
    isDeletionOnlyEdit(
      'tests/p.test.ts',
      base,
      "import { test } from 'node:test'\n\ntest('a', () => {})\n/*",
    ),
    false,
  )
})
