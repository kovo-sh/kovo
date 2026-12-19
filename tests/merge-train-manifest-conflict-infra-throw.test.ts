/**
 * QA 53303ca53 P1: a resolution step of the real merge-train-manifest-conflict.mts CLI that THROWS for an
 * environment reason (a failed `git diff --diff-filter=U`, mkdtemp EACCES / ENOSPC) named no verdict on the branch,
 * so it is an infra fault (exit INFRA_FAULT_EXIT 75, `infra_fault=crash`), never the conflict violation (exit 1).
 * Clean twins: a throw that IS the conflict (an add/add seed without a merge base stage, a side that is no timing
 * seed) stays a violation. Hermetic temp git repos; the CLI runs for real.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { TIMINGS_SEED_REL } from '../scripts/lib/fast-test-timings-refresh.mts'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HELPER = join(ROOT, 'scripts', 'lib', 'merge-train-manifest-conflict.mts')
const LEDGER = 'plans/C1-LEDGER.md'

type Files = Record<string, string>
const seed = (files: Record<string, number>) =>
  `${JSON.stringify({ version: 1, files }, null, 1)}\n`

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtit-'))
  t.after(() => {
    chmodSync(join(dir, 'kovo-tmp'), 0o700)
    rmSync(dir, { recursive: true, force: true })
  })
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  mkdirSync(join(dir, 'kovo-tmp'))
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CEILING_DIRECTORIES: dir,
    KOVO_TMPDIR: join(dir, 'kovo-tmp'),
    KOVO_MANIFEST_TIMINGS_CHECK_CMD: JSON.stringify([process.execPath, '-e', '']),
    KOVO_MANIFEST_REVIEW_CMD: JSON.stringify([process.execPath, '-e', '', '--']),
  }
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Files, msg: string) => {
    for (const [f, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), body)
    }
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', msg)
  }
  /** base -> branch `agents/x` and main each commit their files; returns the real CLI on the conflicted merge. */
  const conflict = (base: Files, branch: Files, main: Files) => {
    git(repo, 'init', '-q', '-b', 'main')
    commit({ 'a.ts': 'export const a = 0\n', ...base }, 'base')
    git(repo, 'checkout', '-q', '-b', 'agents/x')
    commit(branch, 'x')
    git(repo, 'checkout', '-q', 'main')
    commit(main, 'main side')
    const wt = join(dir, 'wt')
    git(repo, 'worktree', 'add', '-q', '--detach', wt, 'main')
    const m = spawnSync('git', ['merge', '--no-edit', '-q', git(repo, 'rev-parse', 'agents/x')], {
      cwd: wt,
      env,
    })
    assert.notEqual(m.status, 0, 'fixture merge must conflict')
    return { wt, base: git(repo, 'rev-parse', 'main') }
  }
  const cli = (wt: string, base: string) =>
    spawnSync(
      process.execPath,
      [HELPER, '--worktree', wt, '--base', base, '--branch', 'agents/x', '--deps-source', repo],
      { encoding: 'utf8', env },
    )
  return { dir, repo, env, git, conflict, cli }
}

test('a failed `git diff --diff-filter=U` (no repository at --worktree) is an infra fault: exit 75, never 1', t => {
  const f = setup(t)
  const notRepo = join(f.dir, 'not-a-repo')
  mkdirSync(notRepo)
  const r = f.cli(notRepo, '0'.repeat(40))
  assert.equal(r.status, INFRA_FAULT_EXIT, r.stderr)
  assert.match(
    r.stderr,
    /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(git diff --diff-filter=U failed: .*\) infra_fault=crash\n/,
  )
})

test('a mkdtemp EACCES while resolving a plans ledger conflict is an infra fault: exit 75, worktree reset', t => {
  if (process.getuid?.() === 0) return t.skip('root ignores directory permissions')
  const f = setup(t)
  const ledger = '# C1 ledger\n\n## Fix 0\n\nbase entry\n'
  const { wt, base } = f.conflict(
    { [LEDGER]: ledger },
    { [LEDGER]: `${ledger}\n## Fix A\n\nbranch entry\n` },
    { [LEDGER]: `${ledger}\n## Fix B\n\nmain entry\n` },
  )
  chmodSync(join(f.dir, 'kovo-tmp'), 0o500) // the resolver's scratch dir refuses mkdtemp (EACCES)
  const r = f.cli(wt, base)
  assert.equal(r.status, INFRA_FAULT_EXIT, r.stderr)
  assert.match(
    r.stderr,
    /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(.*EACCES.*\) infra_fault=crash\n/,
  )
  assert.equal(f.git(wt, 'rev-parse', 'HEAD'), base)
  assert.equal(f.git(wt, 'status', '--porcelain', '--untracked-files=no'), '')
})

test('clean twin: an add/add timing seed (no merge base stage) stays the conflict violation: exit 1', t => {
  const f = setup(t)
  const { wt, base } = f.conflict(
    {},
    { [TIMINGS_SEED_REL]: seed({ 'tests/x.test.ts': 1 }) },
    { [TIMINGS_SEED_REL]: seed({ 'tests/m.test.ts': 2 }) },
  )
  const r = f.cli(wt, base)
  assert.equal(r.status, 1, r.stderr)
  assert.match(
    r.stderr,
    /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(.*merge stage 1 unavailable\)\n/,
    'a violation carries no infra_fault tag',
  )
  assert.equal(f.git(wt, 'rev-parse', 'HEAD'), base)
})

test('clean twin: a branch side that is no timing seed stays the conflict violation: exit 1', t => {
  const f = setup(t)
  const { wt, base } = f.conflict(
    { [TIMINGS_SEED_REL]: seed({ 'tests/a.test.ts': 1 }) },
    { [TIMINGS_SEED_REL]: 'not a seed\n' },
    { [TIMINGS_SEED_REL]: seed({ 'tests/a.test.ts': 3 }) },
  )
  const r = f.cli(wt, base)
  assert.equal(r.status, 1, r.stderr)
  assert.match(r.stderr, /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(.*stage 3.*\)\n/)
  assert.doesNotMatch(r.stderr, /infra_fault=/)
})
