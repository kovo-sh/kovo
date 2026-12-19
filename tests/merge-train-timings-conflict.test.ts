/**
 * Fast-test timing seed conflicts (scripts/lib/merge-train-manifest-conflict.mts registry row): a merge whose only
 * conflict is scripts/fast-test-timings.json resolves to the per-key union (divergent weights take the max, one-sided
 * deletions stay deleted, deleted test files pruned) in the refresh module's canonical bytes; a mixed conflict still
 * fails closed. Hermetic temp git repos; the check and kernel review commands are stubs.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { TIMINGS_SEED_REL } from '../scripts/lib/fast-test-timings-refresh.mts'
import {
  isGeneratedJsonOnlyConflict,
  mergeTreeConflictPaths,
} from '../scripts/lib/merge-train-manifest-conflict.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HELPER = join(ROOT, 'scripts', 'lib', 'merge-train-manifest-conflict.mts')

type Files = Record<string, string | null>
const seed = (files: Record<string, number>) =>
  `${JSON.stringify({ version: 1, files }, null, 1)}\n`
const T = (name: string) => `tests/${name}.test.ts`

const BASE: Files = {
  [TIMINGS_SEED_REL]: seed({ [T('a')]: 100, [T('b')]: 200, [T('c')]: 300, [T('d')]: 400 }),
  [T('a')]: 'a\n',
  [T('b')]: 'b\n',
  [T('c')]: 'c\n',
  [T('d')]: 'd\n',
  'a.ts': 'export const a = 0\n',
}
// Branch: re-weights a and d, adds x, drops c's key (its file stays).
const BRANCH: Files = {
  [TIMINGS_SEED_REL]: seed({ [T('a')]: 500, [T('b')]: 200, [T('d')]: 1000, [T('x')]: 700 }),
  [T('x')]: 'x\n',
}
// Main: re-weights a and b, adds m, deletes test d with its key.
const MAIN: Files = {
  [TIMINGS_SEED_REL]: seed({ [T('a')]: 300, [T('b')]: 900, [T('c')]: 300, [T('m')]: 800 }),
  [T('m')]: 'm\n',
  [T('d')]: null,
}

function setup(t: TestContext, extra: { branch?: Files; main?: Files } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mttc-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const checkLog = join(dir, 'check.log')
  const reviewLog = join(dir, 'review.log')
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(dir, 'kovo-tmp'),
    KOVO_MANIFEST_TIMINGS_CHECK_CMD: JSON.stringify([
      process.execPath,
      '-e',
      `require('fs').appendFileSync(${JSON.stringify(checkLog)}, 'timings\\n')`,
    ]),
    KOVO_MANIFEST_REVIEW_CMD: JSON.stringify([
      process.execPath,
      '-e',
      `require('fs').writeFileSync(${JSON.stringify(reviewLog)}, process.argv.slice(1).join(' '))`,
      '--',
    ]),
  }
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Files, msg: string) => {
    for (const [f, body] of Object.entries(files)) {
      const at = join(repo, f)
      if (body === null) rmSync(at)
      else {
        mkdirSync(dirname(at), { recursive: true })
        writeFileSync(at, body)
      }
    }
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', msg)
  }
  git(repo, 'init', '-q', '-b', 'main')
  commit(BASE, 'base')
  git(repo, 'checkout', '-q', '-b', 'agents/x')
  commit({ ...BRANCH, ...extra.branch }, 'x')
  git(repo, 'checkout', '-q', 'main')
  commit({ ...MAIN, ...extra.main }, 'main side')
  const base = git(repo, 'rev-parse', 'main')
  const branchSha = git(repo, 'rev-parse', 'agents/x')
  return { dir, repo, env, git, checkLog, reviewLog, base, branchSha }
}

/** The real resolver CLI on an in-progress conflicted merge (merge-stream.sh's invocation). */
function runCli(f: ReturnType<typeof setup>) {
  const wt = join(f.dir, 'wt')
  f.git(f.repo, 'worktree', 'add', '-q', '--detach', wt, f.base)
  const m = spawnSync('git', ['merge', '--no-edit', '-q', f.branchSha], {
    cwd: wt,
    encoding: 'utf8',
    env: f.env,
  })
  assert.notEqual(m.status, 0, 'fixture merge must conflict')
  const r = spawnSync(
    process.execPath,
    [HELPER, '--worktree', wt, '--base', f.base, '--branch', 'agents/x', '--deps-source', f.repo],
    { cwd: wt, encoding: 'utf8', env: f.env },
  )
  return { ...r, wt }
}

test('timings-only conflict: union of keys, max on divergence, one-sided delete kept, deleted test pruned', t => {
  const f = setup(t)
  assert.deepEqual(mergeTreeConflictPaths(f.repo, f.base, f.branchSha), [TIMINGS_SEED_REL])
  assert.equal(isGeneratedJsonOnlyConflict([TIMINGS_SEED_REL]), true)
  const r = runCli(f)
  assert.equal(r.status, 0, r.stderr)
  const sha = r.stdout.trim()
  assert.ok(
    r.stderr.includes(`MANIFEST_AUTO_REGEN agents/x ${sha} resolved=${TIMINGS_SEED_REL}\n`),
    r.stderr,
  )
  assert.match(
    r.stderr,
    /POST_JOB_OFFLOAD host=\S+ cmd=.*appendFileSync/,
    'check routed via offload',
  )
  assert.equal(
    readFileSync(join(r.wt, TIMINGS_SEED_REL), 'utf8'),
    seed({ [T('a')]: 500, [T('b')]: 900, [T('m')]: 800, [T('x')]: 700 }),
    'canonical bytes: a=max(500,300), b main-only, c deleted by branch, d pruned (test deleted), m+x union',
  )
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD^1'), f.base)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD^2'), f.branchSha)
  assert.equal(f.git(r.wt, 'status', '--porcelain', '--untracked-files=no'), '')
  assert.equal(readFileSync(f.checkLog, 'utf8'), 'timings\n')
  assert.equal(readFileSync(f.reviewLog, 'utf8'), `--root ${r.wt} --base ${f.base}`)
})

test('timings + non-registry .ts conflict fails closed; worktree reset to base', t => {
  const f = setup(t, {
    branch: { 'a.ts': 'export const a = 1\n' },
    main: { 'a.ts': 'export const a = 2\n' },
  })
  const conflicted = mergeTreeConflictPaths(f.repo, f.base, f.branchSha)
  assert.deepEqual([...(conflicted ?? [])].sort(), ['a.ts', TIMINGS_SEED_REL])
  assert.equal(isGeneratedJsonOnlyConflict(conflicted ?? []), false)
  const r = runCli(f)
  assert.equal(r.status, 1)
  assert.match(
    r.stderr,
    /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(conflicts beyond the generated-JSON registry/,
  )
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD'), f.base)
  assert.equal(f.git(r.wt, 'status', '--porcelain', '--untracked-files=no'), '')
  assert.equal(existsSync(f.checkLog), false, 'no check ran')
})
