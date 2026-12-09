/**
 * Fix-provenance guard: the confirmation-kernel set comes ONLY from the authoritative kernel manifest
 * (`loadKernelManifestStrict`). A corrupt, empty, or missing manifest fails the guard closed (exit 1) instead of
 * silently checking a stale hardcoded file list. Spawns the real script against hermetic git fixture repos.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'

const REPO_ROOT = join(import.meta.dirname, '..')
const SCRIPT = join(REPO_ROOT, 'scripts/check-fix-provenance.ts')

function git(cwd: string, args: string[]): void {
  execFileSync('git', ['-c', 'user.email=t@example.test', '-c', 'user.name=t', ...args], {
    cwd,
    stdio: 'ignore',
  })
}

function write(repo: string, rel: string, text: string): void {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), text)
}

/** A Kovo-shaped checkout (has `package.json`, so it never inherits the tooling manifest) with two commits. */
function fixtureRepo(t: { after: (fn: () => void) => void }, manifest: string | null): string {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-fix-prov-manifest-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  git(repo, ['init', '-q', '-b', 'main'])
  write(repo, 'package.json', '{}\n')
  write(repo, 'plans/p.md', '# plan\n')
  if (manifest !== null) write(repo, 'scripts/kernel-manifest.json', manifest)
  git(repo, ['add', '-A'])
  git(repo, ['commit', '-q', '-m', 'chore: seed'])
  write(repo, 'src/server/helper.ts', 'export const n = 1\n')
  git(repo, ['add', '-A'])
  git(repo, ['commit', '-q', '-m', 'chore: tidy helper'])
  return repo
}

function run(repo: string, extra: string[] = []) {
  const res = spawnSync(
    process.execPath,
    [SCRIPT, '--root', repo, '--base', 'HEAD~1', '--json', ...extra],
    {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 20_000,
    },
  )
  const report = JSON.parse(res.stdout) as {
    ok: boolean
    kernelSource: string | null
    kernelFileCount: number
    commitsChecked: number
    error?: string
  }
  return { status: res.status, report }
}

for (const [label, manifest] of [
  ['malformed JSON', '{ not json'],
  ['an empty files array', `${JSON.stringify({ version: 1, files: [] })}\n`],
  ['a missing manifest', null],
] as const) {
  test(`check-fix-provenance fails closed on ${label}`, t => {
    const { status, report } = run(fixtureRepo(t, manifest))
    assert.equal(status, 1)
    assert.equal(report.ok, false)
    assert.equal(report.kernelSource, null)
    assert.equal(report.kernelFileCount, 0)
    assert.equal(report.commitsChecked, 0)
    assert.match(report.error ?? '', /kernel-manifest: FAIL-CLOSED/)
  })
}

test('check-fix-provenance fails closed on an unreadable --manifest path', t => {
  const manifest = `${JSON.stringify({ version: 1, files: ['src/server/k.ts'] })}\n`
  const { status, report } = run(fixtureRepo(t, manifest), [
    '--manifest',
    'scripts/absent-manifest.json',
  ])
  assert.equal(status, 1)
  assert.match(report.error ?? '', /kernel-manifest: FAIL-CLOSED/)
})

test('check-fix-provenance reads a valid repo manifest and checks the range', t => {
  const manifest = `${JSON.stringify({ version: 1, files: ['src/server/k.ts'] })}\n`
  const { status, report } = run(fixtureRepo(t, manifest))
  assert.equal(status, 0, JSON.stringify(report))
  assert.equal(report.kernelSource, 'root')
  assert.equal(report.kernelFileCount, 1)
  assert.equal(report.commitsChecked, 1)
})
