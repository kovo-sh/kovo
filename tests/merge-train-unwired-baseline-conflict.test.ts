/**
 * Unwired-baseline conflicts (scripts/lib/merge-train-manifest-conflict.mts registry row): two branches each
 * appending a different keepUnwired entry conflict only in scripts/unwired-baseline.json; the train resolves it with
 * the structural append-only three-way merge (both entries kept) and the row's removal-only generator, alone or
 * alongside a timings-seed conflict, while a divergent scalar or any non-registry conflicted path still fails closed. Hermetic temp git repos; the check and
 * kernel review commands are stubs.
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
const UNWIRED = 'scripts/unwired-baseline.json'

type Files = Record<string, string | null>
type Entry = { key: string; disposition: string; ticket: string; reason: string }
const entry = (name: string): Entry => ({
  key: `src/server/${name}.ts::${name}`,
  disposition: 'keep-unwired',
  ticket: `T-${name.toUpperCase()}`,
  reason: `${name} awaits its caller`,
})
const baseline = (keep: readonly Entry[], version = 1) =>
  `${JSON.stringify({ version, allowedCycles: [], keepUnwired: keep }, null, 2)}\n`
const seed = (files: Record<string, number>) =>
  `${JSON.stringify({ version: 1, files }, null, 1)}\n`
const T = (name: string) => `tests/${name}.test.ts`

const BASE: Files = {
  [UNWIRED]: baseline([entry('a'), entry('b')]),
  [TIMINGS_SEED_REL]: seed({ [T('a')]: 100 }),
  [T('a')]: 'a\n',
  'a.ts': 'export const a = 0\n',
}
const BRANCH: Files = { [UNWIRED]: baseline([entry('a'), entry('b'), entry('x')]) }
const MAIN: Files = { [UNWIRED]: baseline([entry('a'), entry('b'), entry('m')]) }

function setup(t: TestContext, extra: { branch?: Files; main?: Files } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtub-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const checkLog = join(dir, 'check.log')
  const reviewLog = join(dir, 'review.log')
  const check = (label: string) =>
    JSON.stringify([
      process.execPath,
      '-e',
      `require('fs').appendFileSync(${JSON.stringify(checkLog)}, ${JSON.stringify(`${label}\n`)})`,
    ])
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(dir, 'kovo-tmp'),
    KOVO_MANIFEST_UNWIRED_CHECK_CMD: check('unwired'),
    // The union-regen row's removal-only generator: the union is already minimal here (nothing to prune).
    KOVO_MANIFEST_UNWIRED_REGEN_CMD: check('unwired-regen'),
    KOVO_MANIFEST_TIMINGS_CHECK_CMD: check('timings'),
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

const keptKeys = (wt: string): string[] =>
  (JSON.parse(readFileSync(join(wt, UNWIRED), 'utf8')) as { keepUnwired: Entry[] }).keepUnwired
    .map(e => e.key)
    .sort()

test('unwired-baseline-only conflict: both appended entries kept, merge commit lands, check offloaded', t => {
  const f = setup(t)
  assert.deepEqual(mergeTreeConflictPaths(f.repo, f.base, f.branchSha), [UNWIRED])
  assert.equal(isGeneratedJsonOnlyConflict([UNWIRED]), true)
  const r = runCli(f)
  assert.equal(r.status, 0, r.stderr)
  const sha = r.stdout.trim()
  assert.ok(
    r.stderr.includes(`MANIFEST_AUTO_REGEN agents/x ${sha} resolved=${UNWIRED}\n`),
    r.stderr,
  )
  assert.match(r.stderr, /POST_JOB_OFFLOAD host=\S+ cmd=.*appendFileSync/, 'check via offload')
  assert.deepEqual(
    keptKeys(r.wt),
    ['a', 'b', 'm', 'x'].map(n => entry(n).key),
  )
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD^1'), f.base)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD^2'), f.branchSha)
  assert.equal(f.git(r.wt, 'status', '--porcelain', '--untracked-files=no'), '')
  assert.equal(readFileSync(f.checkLog, 'utf8'), 'unwired-regen\nunwired\n')
  assert.equal(readFileSync(f.reviewLog, 'utf8'), `--root ${r.wt} --base ${f.base}`)
})

test('unwired-baseline + timings conflicts resolve together; each row check runs', t => {
  const f = setup(t, {
    branch: { [TIMINGS_SEED_REL]: seed({ [T('a')]: 500 }) },
    main: { [TIMINGS_SEED_REL]: seed({ [T('a')]: 300 }) },
  })
  const conflicted = mergeTreeConflictPaths(f.repo, f.base, f.branchSha)
  assert.deepEqual([...(conflicted ?? [])].sort(), [UNWIRED, TIMINGS_SEED_REL].sort())
  assert.equal(isGeneratedJsonOnlyConflict(conflicted ?? []), true)
  const r = runCli(f)
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(
    keptKeys(r.wt),
    ['a', 'b', 'm', 'x'].map(n => entry(n).key),
  )
  assert.equal(readFileSync(join(r.wt, TIMINGS_SEED_REL), 'utf8'), seed({ [T('a')]: 500 }))
  assert.deepEqual(readFileSync(f.checkLog, 'utf8').trim().split('\n').sort(), [
    'timings',
    'unwired',
    'unwired-regen',
  ])
  assert.equal(f.git(r.wt, 'status', '--porcelain', '--untracked-files=no'), '')
})

test('divergent scalar in the unwired baseline stays a conflict; worktree reset to base', t => {
  const f = setup(t, {
    branch: { [UNWIRED]: baseline([entry('a'), entry('b'), entry('x')], 2) },
    main: { [UNWIRED]: baseline([entry('a'), entry('b'), entry('m')], 3) },
  })
  assert.deepEqual(mergeTreeConflictPaths(f.repo, f.base, f.branchSha), [UNWIRED])
  const r = runCli(f)
  assert.equal(r.status, 1)
  assert.match(
    r.stderr,
    /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(resolve scripts\/unwired-baseline/,
  )
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD'), f.base)
  assert.equal(f.git(r.wt, 'status', '--porcelain', '--untracked-files=no'), '')
  assert.equal(existsSync(f.checkLog), false, 'no check ran')
})

test('unwired baseline + non-registry .ts conflict fails closed; worktree reset to base', t => {
  const f = setup(t, {
    branch: { 'a.ts': 'export const a = 1\n' },
    main: { 'a.ts': 'export const a = 2\n' },
  })
  const conflicted = mergeTreeConflictPaths(f.repo, f.base, f.branchSha)
  assert.deepEqual([...(conflicted ?? [])].sort(), ['a.ts', UNWIRED])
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
