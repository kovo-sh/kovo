/**
 * Merge-train determinism: train git writes run with git rerere disabled (`trainGitEnv`, overlaid by
 * `identityEnv` and by the generated-JSON resolver's own git calls), so a resolution rerere recorded for an
 * unrelated merge is never replayed + auto-staged. A merge that failed with nothing unmerged is rejected with an
 * explicit reason. Hermetic temp git repo with rerere.enabled + rerere.autoupdate; resolver tools are stubs.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { identityEnv, trainGitEnv } from '../scripts/lib/merge-batch-landing.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HELPER = join(ROOT, 'scripts', 'lib', 'merge-train-manifest-conflict.mts')
const PENDING = 'scripts/evidence-view-pending.json'
const PRUNED = '{"pruned":true}\n'
const RECORDED = '{"recorded-for-another-merge":true}\n'
const noop = JSON.stringify([process.execPath, '-e', '', '--'])

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-rerere-off-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(dir, 'kovo-tmp'),
    KOVO_MANIFEST_PENDING_REGEN_CMD: JSON.stringify([
      process.execPath,
      '-e',
      `require('fs').writeFileSync(${JSON.stringify(PENDING)}, ${JSON.stringify(PRUNED)})`,
    ]),
    KOVO_MANIFEST_PENDING_CHECK_CMD: noop,
    KOVO_MANIFEST_REVIEW_CMD: noop,
  }
  for (const k of Object.keys(env))
    if (/^GIT_CONFIG_(COUNT|KEY_\d+|VALUE_\d+)$/.test(k)) delete env[k]
  const run = (cwd: string, args: readonly string[], e: NodeJS.ProcessEnv = env) =>
    spawnSync('git', args, { cwd, encoding: 'utf8', env: e })
  const git = (cwd: string, ...args: string[]) => {
    const r = run(cwd, args)
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (body: string, msg: string) => {
    writeFileSync(join(repo, PENDING), body)
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', msg)
  }
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'config', 'rerere.enabled', 'true')
  git(repo, 'config', 'rerere.autoupdate', 'true')
  commit('{"p":0}\n', 'base')
  git(repo, 'checkout', '-q', '-b', 'agents/x')
  commit('{"p":"x"}\n', 'x')
  git(repo, 'checkout', '-q', 'main')
  commit('{"p":"main"}\n', 'main side')
  const base = git(repo, 'rev-parse', 'main')
  const branchSha = git(repo, 'rev-parse', 'agents/x')
  // Record a rerere resolution for this exact conflict, then drop the merge (rr-cache keeps it).
  assert.notEqual(run(repo, ['merge', '--no-edit', '-q', branchSha]).status, 0)
  writeFileSync(join(repo, PENDING), RECORDED)
  git(repo, 'add', PENDING)
  git(repo, 'commit', '-q', '--no-edit')
  git(repo, 'reset', '--hard', '-q', base)
  assert.ok(readdirSync(join(repo, '.git', 'rr-cache')).length > 0, 'rerere recorded a resolution')

  /** Conflicting merge of agents/x in a fresh worktree at base, then the resolver CLI (real process). */
  const mergeThenResolve = (name: string, mergeEnv: NodeJS.ProcessEnv) => {
    const wt = join(dir, name)
    git(repo, 'worktree', 'add', '-q', '--detach', wt, base)
    const m = run(wt, ['merge', '--no-edit', '-q', branchSha], mergeEnv)
    const unmerged = git(wt, 'diff', '--name-only', '--diff-filter=U')
    const cli = spawnSync(
      process.execPath,
      [HELPER, '--worktree', wt, '--base', base, '--branch', 'agents/x', '--deps-source', repo],
      { cwd: wt, encoding: 'utf8', env },
    )
    return { wt, merge: m, unmerged, cli }
  }
  return { git, base, branchSha, env, mergeThenResolve }
}

test('fixture control: a rerere-enabled merge auto-stages the recorded resolution; resolver rejects explicitly', t => {
  const f = setup(t)
  const r = f.mergeThenResolve('wt-plain', f.env)
  assert.notEqual(r.merge.status, 0)
  assert.ok(`${r.merge.stdout}${r.merge.stderr}`.includes('using previous resolution'))
  assert.equal(r.unmerged, '', 'rerere auto-staged the path')
  assert.equal(r.cli.status, 1)
  assert.ok(
    r.cli.stderr.includes(
      'MANIFEST_AUTO_REGEN_REJECTED agents/x (merge failed without unmerged paths)',
    ),
    r.cli.stderr,
  )
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD'), f.base)
})

test('train env merge leaves the path unmerged; the resolver regenerates it', t => {
  const f = setup(t)
  const r = f.mergeThenResolve('wt-train', { ...f.env, ...identityEnv(ROOT, f.env) })
  assert.notEqual(r.merge.status, 0)
  assert.ok(!`${r.merge.stdout}${r.merge.stderr}`.includes('previous resolution'))
  assert.equal(r.unmerged, PENDING)
  assert.equal(r.cli.status, 0, r.cli.stderr)
  assert.equal(readFileSync(join(r.wt, PENDING), 'utf8'), PRUNED)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD^1'), f.base)
  assert.equal(f.git(r.wt, 'rev-parse', 'HEAD^2'), f.branchSha)
})

test('trainGitEnv appends after existing GIT_CONFIG entries and is idempotent', () => {
  const prior = {
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: 'core.autocrlf',
    GIT_CONFIG_VALUE_0: 'false',
  }
  const add = trainGitEnv(prior)
  assert.deepEqual(add, {
    GIT_CONFIG_COUNT: '2',
    GIT_CONFIG_KEY_1: 'rerere.enabled',
    GIT_CONFIG_VALUE_1: 'false',
  })
  assert.deepEqual(trainGitEnv({ ...prior, ...add }), {})
  assert.equal(trainGitEnv({}).GIT_CONFIG_KEY_0, 'rerere.enabled')
  assert.throws(() => trainGitEnv({ GIT_CONFIG_COUNT: 'x' }), /malformed GIT_CONFIG_COUNT/)
})

test('identityEnv indexes its overlay against the env it is spread onto (pmr-e2add5a572a6)', () => {
  const base = {
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: 'rerere.enabled',
    GIT_CONFIG_VALUE_0: 'true',
  }
  const overlay = identityEnv(ROOT, base)
  assert.equal(overlay.GIT_CONFIG_COUNT, '2')
  assert.equal(overlay.GIT_CONFIG_KEY_1, 'rerere.enabled')
  assert.equal(overlay.GIT_CONFIG_VALUE_1, 'false')
  const env = { ...process.env, ...base, ...overlay }
  const r = spawnSync('git', ['config', '--get', 'rerere.enabled'], {
    cwd: ROOT,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.stdout.trim(), 'false')
})
