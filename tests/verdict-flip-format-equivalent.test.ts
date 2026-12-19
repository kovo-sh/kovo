/**
 * check-verdict-flip exempts kernel-suite fixture hits only when the commit's diff for that file is proven
 * purely oxfmt-formatted (shared fail-closed `lib/kernel-format-equivalence.ts` primitive). A format change
 * that also edits one fixture value must still fail without a Verdict-flip trailer.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { formatWithPinnedOxfmt } from '../scripts/lib/kernel-format-equivalence.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CLI = join(REPO_ROOT, 'scripts/check-verdict-flip.ts')
const SUITE = 'tests/alpha-kernel.test.ts'

// Non-canonical base: double quotes, extra spaces, an over-wide one-line arrow signature.
const BASE = [
  '// @kernel',
  "import assert from 'node:assert/strict'",
  'const fixture = { status: 200, body: "{\\"id\\":1}", role: "owner", arm: "attacker", side: "tp" }',
  'const run = (input: { status: number; body: string; role: string }, extra: Record<string, unknown>) => input',
  'assert.equal(run(fixture, {}).status , 200)',
  '',
].join('\n')

function makeRepo(t: TestContext): {
  repo: string
  commit: (msg: string, content: string) => void
} {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-vf-fmt-eq-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args],
      {
        cwd: repo,
        encoding: 'utf8',
      },
    )
  git('init', '-q', '-b', 'main')
  copyFileSync(join(REPO_ROOT, 'package.json'), join(repo, 'package.json'))
  copyFileSync(join(REPO_ROOT, '.oxfmtrc.json'), join(repo, '.oxfmtrc.json'))
  mkdirSync(join(repo, 'tests'))
  writeFileSync(join(repo, SUITE), BASE)
  git('add', '.')
  git('commit', '-q', '-m', 'init')
  git('checkout', '-q', '-b', 'feature')
  return {
    repo,
    commit: (msg, content) => {
      writeFileSync(join(repo, SUITE), content)
      git('commit', '-q', '-am', msg)
    },
  }
}

function formatted(): string {
  const r = formatWithPinnedOxfmt(REPO_ROOT, [{ path: SUITE, content: BASE }])
  assert.ok(r.ok, r.ok ? '' : r.reason)
  assert.notEqual(r.value[0], BASE, 'fixture must actually be reformatted')
  assert.match(r.value[0]!, /status: 200, body: '\{"id":1\}'/)
  return r.value[0]!
}

function runCli(repo: string) {
  return spawnSync(process.execPath, [CLI, '--root', repo, '--base', 'main', '--json'], {
    encoding: 'utf8',
  })
}

test('format-only oxfmt commit of a kernel suite fixture passes check-verdict-flip', t => {
  const { repo, commit } = makeRepo(t)
  commit('style(autofix): oxfmt 1 file(s)', formatted())
  const r = runCli(repo)
  assert.equal(r.status, 0, r.stdout + r.stderr)
  const json = JSON.parse(r.stdout)
  assert.equal(json.ok, true)
  assert.equal(json.totalHits, 0)
})

test('format change plus one fixture value change still fails without a Verdict-flip trailer', t => {
  const { repo, commit } = makeRepo(t)
  const head = formatted().replace('status: 200, body', 'status: 404, body')
  commit('style(autofix): oxfmt 1 file(s)', head)
  const r = runCli(repo)
  assert.equal(r.status, 1, r.stdout + r.stderr)
  const json = JSON.parse(r.stdout)
  assert.equal(json.ok, false)
  assert.ok(json.commits[0].hits.some((h: { kind: string }) => h.kind === 'kernel_fixture_edit'))
})

test('a non-format fixture edit (no reformat) still fails: exemption needs head === oxfmt(parent)', t => {
  const { repo, commit } = makeRepo(t)
  commit('chore: tweak', BASE.replace('role: "owner"', 'role: "member"'))
  const r = runCli(repo)
  assert.equal(r.status, 1, r.stdout + r.stderr)
})
