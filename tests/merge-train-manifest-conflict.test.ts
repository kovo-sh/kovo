/**
 * Manifest-only merge conflicts (scripts/lib/merge-train-manifest-conflict.mts): a conflict set of exactly
 * scripts/kernel-manifest.json regenerates + re-checks + re-reviews; anything else keeps failing closed.
 * Hermetic temp git repos; the generator / check / review commands are injected stubs.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HELPER = join(ROOT, 'scripts', 'lib', 'merge-train-manifest-conflict.mts')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
const MANIFEST = 'scripts/kernel-manifest.json'
const REGENERATED = '{"regenerated":true}\n'

function setup(t: TestContext, { checkExit = 0, tsConflict = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtmc-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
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
    KOVO_MANIFEST_REGEN_CMD: JSON.stringify([
      process.execPath,
      '-e',
      `require('fs').writeFileSync(${JSON.stringify(MANIFEST)}, ${JSON.stringify(REGENERATED)})`,
    ]),
    KOVO_MANIFEST_CHECK_CMD: JSON.stringify([process.execPath, '-e', `process.exit(${checkExit})`]),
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
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, body] of Object.entries(files)) writeFileSync(join(repo, f), body)
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', msg)
  }
  git(repo, 'init', '-q', '-b', 'main')
  commit({ [MANIFEST]: '{"v":0}\n', 'a.ts': 'export const a = 0\n' }, 'base')
  git(repo, 'checkout', '-q', '-b', 'agents/x')
  commit(
    {
      [MANIFEST]: '{"v":"x"}\n',
      'x.ts': 'x\n',
      ...(tsConflict ? { 'a.ts': 'export const a = 1\n' } : {}),
    },
    'x',
  )
  git(repo, 'checkout', '-q', 'main')
  commit(
    { [MANIFEST]: '{"v":"main"}\n', ...(tsConflict ? { 'a.ts': 'export const a = 2\n' } : {}) },
    'main side',
  )
  return {
    dir,
    repo,
    env,
    git,
    reviewLog,
    base: git(repo, 'rev-parse', 'main'),
    branchSha: git(repo, 'rev-parse', 'agents/x'),
  }
}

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

test('manifest-only conflict: regenerated, committed as a two-parent merge, check + review ran', t => {
  const f = setup(t)
  const r = runCli(f)
  assert.equal(r.status, 0, r.stderr)
  const sha = r.stdout.trim()
  assert.match(r.stderr, new RegExp(`MANIFEST_AUTO_REGEN agents/x ${sha}`))
  assert.equal(readFileSync(join(r.wt, MANIFEST), 'utf8'), REGENERATED)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD^1'), f.base)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD^2'), f.branchSha)
  assert.equal(f.git(r.wt, 'status', '--porcelain', '--untracked-files=no'), '')
  assert.equal(
    readFileSync(f.reviewLog, 'utf8'),
    `--root ${r.wt} --base ${f.base} --fail-on-pending`,
  )
})

test('manifest + .ts conflict stays a conflict; worktree reset to base', t => {
  const f = setup(t, { tsConflict: true })
  const r = runCli(f)
  assert.equal(r.status, 1)
  assert.match(r.stderr, /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(conflicts beyond/)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD'), f.base)
  assert.equal(f.git(r.wt, 'status', '--porcelain', '--untracked-files=no'), '')
})

test('manifest-only conflict whose --check fails stays a conflict; merge commit discarded', t => {
  const f = setup(t, { checkExit: 1 })
  const r = runCli(f)
  assert.equal(r.status, 1)
  assert.match(r.stderr, /MANIFEST_AUTO_REGEN_REJECTED agents\/x \(check:/)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD'), f.base)
})

test('merge-batch buildTip regenerates a manifest-only conflict and still ejects a .ts conflict', t => {
  for (const [tsConflict, expectIncluded] of [
    [false, true],
    [true, false],
  ] as const) {
    const f = setup(t, { tsConflict })
    const saved = { ...process.env }
    Object.assign(process.env, f.env)
    try {
      const built = mb.buildTip(f.repo, f.base, [{ name: 'agents/x', sha: f.branchSha }], {})
      assert.equal(built.included.length === 1, expectIncluded)
      assert.equal(built.conflicts.length === 1, !expectIncluded)
      if (expectIncluded) {
        assert.equal(f.git(f.repo, 'show', `${built.tip}:${MANIFEST}`) + '\n', REGENERATED)
        assert.equal(f.git(f.repo, 'rev-parse', `${built.tip}^2`), f.branchSha)
      } else assert.equal(built.tip, f.base)
      assert.equal(f.git(f.repo, 'worktree', 'list').split('\n').length, 1, 'temp worktree removed')
    } finally {
      for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k]
      Object.assign(process.env, saved)
    }
  }
})
