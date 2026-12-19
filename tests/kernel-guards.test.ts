/**
 * Unit + real-process tests for the confirmation-kernel structural guard (`scripts/check-kernel-guards.ts`):
 * every manifest file must exist on disk (fail closed). The >160-char line ratchet and its baseline are retired
 * (KERNEL-OXFMT-MIGRATION PR-3: kernel files are oxfmt-canonical and gated by check-oxfmt-changed.mjs).
 * Synthetic cases run against temp repos; the real kernel is never touched.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { readManifestFiles, runKernelGuards } from '../scripts/check-kernel-guards.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const SMALL_SRC =
  'export function statusIsOk(s: number): boolean {\n  return s >= 200 && s < 300\n}\n'
const LONG_LINE_SRC = `export const legacyTable = '${'x'.repeat(200)}'\n`

function makeFixture(t: TestContext, files: Record<string, string>, manifest = Object.keys(files)) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-kernel-guards-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const write = (rel: string, text: string): void => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  for (const [rel, text] of Object.entries(files)) write(rel, text)
  write('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: manifest }))
  return root
}

test('runKernelGuards: PASSES when every manifest file exists; long lines are no longer gated', t => {
  const root = makeFixture(t, {
    'src/server/verify/a.ts': SMALL_SRC,
    'src/server/verify/b.ts': LONG_LINE_SRC,
  })
  const res = runKernelGuards({ repoRoot: root })
  assert.equal(res.ok, true, res.violations.join('\n'))
  assert.deepEqual(res.violations, [])
  assert.equal(res.manifestFiles, 2)
  assert.equal(res.summary, 'check-kernel-guards: PASS (manifestFiles=2)')
})

test('runKernelGuards: a manifest file missing on disk fails closed', t => {
  const manifest = ['src/server/verify/a.ts', 'src/server/verify/gone.ts']
  const root = makeFixture(t, { 'src/server/verify/a.ts': SMALL_SRC }, manifest)
  const res = runKernelGuards({ repoRoot: root })
  assert.equal(res.ok, false)
  assert.deepEqual(res.violations, [
    'src/server/verify/gone.ts: listed in kernel manifest but missing on disk',
  ])
  assert.match(res.summary, /^check-kernel-guards: FAIL \(manifestFiles=2\)$/)
})

test('readManifestFiles: dedupes + sorts, and a manifest without a string[] files list throws', t => {
  const root = makeFixture(t, {}, ['b.ts', 'a.ts', 'b.ts'])
  assert.deepEqual(readManifestFiles(join(root, 'scripts/kernel-manifest.json')), ['a.ts', 'b.ts'])
  for (const bad of ['{}', '{"files":"nope"}', '{"files":[1]}']) {
    writeFileSync(join(root, 'scripts/kernel-manifest.json'), bad)
    assert.throws(() => runKernelGuards({ repoRoot: root }), /has no string\[\] "files" list/)
  }
})

test('the >160-char kernel-guards baseline is retired from the tree and worker-gate', () => {
  assert.equal(existsSync(join(REPO_ROOT, 'scripts/kernel-guards-baseline.json')), false)
  const specs = spawnSync('bash', ['scripts/worker-gate.sh', '--print-static-checks'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  })
  assert.equal(specs.status, 0, specs.stderr)
  assert.match(
    specs.stdout,
    /^kernel manifest files present\tnode\tscripts\/check-kernel-guards\.ts/m,
  )
})

test('real process: both kernel gate CLIs PASS exactly as worker-gate.sh invokes them', () => {
  const guards = spawnSync(process.execPath, ['scripts/check-kernel-guards.ts', '--json'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  })
  assert.equal(guards.status, 0, guards.stderr)
  const parsed = JSON.parse(guards.stdout) as {
    ok: boolean
    manifestFiles: number
    violations: string[]
  }
  assert.equal(parsed.ok, true)
  assert.ok(parsed.manifestFiles > 0)
  assert.deepEqual(parsed.violations, [])
  const status = spawnSync(
    process.execPath,
    [
      'scripts/check-status-literals.ts',
      '--baseline',
      'scripts/status-literals-baseline.json',
      '--json',
    ],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  )
  assert.equal(status.status, 0, status.stderr)
  const report = JSON.parse(status.stdout) as { ok: boolean; mode: string; growth: unknown[] }
  assert.equal(report.mode, 'ratchet')
  assert.deepEqual(report.growth, [])
})
