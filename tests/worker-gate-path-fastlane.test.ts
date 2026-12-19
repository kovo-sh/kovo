import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  appendFileSync,
  copyFileSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { after, before, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'

const root = fileURLToPath(new URL('..', import.meta.url))
const skill = '.agents/skills/foo/SKILL.md'

const scratch = join(root, '.kovo')
const gitIn = (repo: string, ...args: string[]) =>
  execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()

function snapshotIn(repo: string, ref: string, parent?: string, message = ref) {
  gitIn(repo, 'add', '-A')
  const parents = parent ? ['-p', parent] : []
  const sha = gitIn(repo, 'commit-tree', gitIn(repo, 'write-tree'), ...parents, '-m', message)
  gitIn(repo, 'update-ref', 'refs/heads/' + ref, sha)
  return sha
}

/**
 * The base repo every case starts from is built ONCE (git init + base snapshot on `main`, HEAD on `feature`)
 * and copied per test, so each fixture costs one directory copy instead of ~10 git spawns.
 */
let template = ''
let base = ''
before(() => {
  mkdirSync(scratch, { recursive: true })
  template = mkdtempSync(join(scratch, 'gate-path-template-'))
  const git = (...args: string[]) => gitIn(template, ...args)
  const write = (path: string, content: string) => {
    mkdirSync(dirname(join(template, path)), { recursive: true })
    writeFileSync(join(template, path), content)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Gate Test')
  git('config', 'user.email', 'gate-test@example.invalid')
  write('.gitignore', '/node_modules/\n/.kovo/\n')
  write('AGENTS.md', '# Notes\n')
  write('scripts/kernel-manifest.json', '{"version":1,"files":["scripts/protected.mts"]}\n')
  write('scripts/protected.mts', 'export const value = 1\n')
  write('tests/from-base.test.ts', '// @kernel\n')
  write('tests/foo.test.ts', 'export {}\n')
  mkdirSync(join(template, 'node_modules/.bin'), { recursive: true })
  symlinkSync(join(root, 'node_modules/.bin/oxfmt'), join(template, 'node_modules/.bin/oxfmt'))
  for (const name of [
    'check-agent-docs-author.mts',
    'gen-kernel-manifest.ts',
    'test-tiers.ts',
    'check-kernel-review.ts',
    'check-worker-brief.mjs',
    'lib/preflight-test-select.ts',
    'lib/source-walk.ts',
    'lib/fast-test-repo-snapshot.mts',
    'lib/test-impact.ts',
    'lib/worker-gate-roles.sh',
  ]) {
    mkdirSync(dirname(join(template, 'scripts', name)), { recursive: true })
    symlinkSync(join(root, 'scripts', name), join(template, 'scripts', name))
  }
  for (const name of ['worker-gate.sh', 'check-agents-md-size.ts', 'check-skill-read-limits.ts']) {
    copyFileSync(join(root, 'scripts', name), join(template, 'scripts', name))
  }
  base = snapshotIn(template, 'main')
  git('update-ref', 'refs/heads/feature', base)
  git('symbolic-ref', 'HEAD', 'refs/heads/feature')
})
after(() => rmSync(template, { recursive: true, force: true }))

function fixture(t: TestContext) {
  const repo = mkdtempSync(join(scratch, 'gate-path-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  // verbatimSymlinks: the linked scripts/oxfmt keep pointing at the real repo, exactly as when built in place.
  cpSync(template, repo, { recursive: true, verbatimSymlinks: true })

  function write(path: string, content: string) {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), content)
  }

  const git = (...args: string[]) => gitIn(repo, ...args)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_FIXTURE_REPO: '1',
    KOVO_GATE_FULL: '0',
    KOVO_GATE_SLICED: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_TMPDIR: join(repo, '.kovo'),
  }
  delete env.KOVO_GATE_BASE_REF
  delete env.KOVO_CONTRACT_BASE

  /**
   * Runs the real gate (bash + its node static checks): a CPU-bound process chain whose wall time grows with host
   * load, so the owning test's `t.signal` (the harness case budget) is its only clock, never a fixed kill timeout.
   */
  async function run(args: string[], overrides: NodeJS.ProcessEnv = {}) {
    const result = await spawnAsync(t, 'bash', ['scripts/worker-gate.sh', ...args], {
      cwd: repo,
      env: { ...env, ...overrides },
      signal: t.signal,
    })
    assert.equal(result.status, 0, result.stdout + result.stderr)
    return result.stdout
  }

  async function plan(overrides?: NodeJS.ProcessEnv, args: string[] = []) {
    return JSON.parse(await run(['--print-plan', ...args], overrides))
  }

  return {
    repo,
    write,
    git,
    commit: (message?: string) => snapshotIn(repo, 'feature', base, message),
    plan,
    run,
  }
}

test('scripts and tests are selected from staged and unstaged changes without duplicates', async t => {
  const { write, git, plan, repo } = fixture(t)
  write('scripts/foo.mts', 'export {}\n')
  git('add', 'scripts/foo.mts')
  write('tests/foo.test.ts', 'export const changed = true\n')
  write('tests/nested/extra.test.ts', 'export {}\n')
  const scope = await plan()
  assert.equal(scope.mode, 'scripts-only')
  assert.equal(scope.runTsc, true)
  assert.equal(scope.fastTestMode, 'scoped')
  assert.deepEqual(scope.scopedTestFiles, ['tests/foo.test.ts', 'tests/nested/extra.test.ts'])
  assert.equal((await plan({ KOVO_GATE_FULL: '1' })).mode, 'full')

  rmSync(join(repo, 'tests/nested'), { recursive: true })
  git('restore', 'tests/foo.test.ts')
  assert.deepEqual((await plan()).scopedTestFiles, ['tests/foo.test.ts'])
})

test('unknown bases, empty diffs, ambiguous paths, and protected changes select full', async t => {
  const { plan, write, repo } = fixture(t)
  assert.equal((await plan()).mode, 'full')
  write(skill, '# Skill\n')
  assert.equal((await plan({ KOVO_GATE_BASE_REF: '' })).mode, 'full')
  assert.equal((await plan({ KOVO_GATE_BASE_REF: 'unknown-base' })).mode, 'full')
  assert.equal((await plan({}, ['--shard', '1/2'])).mode, 'full')
  rmSync(join(repo, skill))

  const blocked = [
    'scripts/worker-gate.sh',
    'src/server/foo.ts',
    'worker/foo.ts',
    'packages/cli/README.md',
    'scripts/kernel-manifest.json',
    'docs/kernel-manifest.json',
    'scripts/protected.mts',
    // Selector machinery found by import closure (not named in any list); scripts/serve.ts is ordinary code now.
    'scripts/lib/test-impact-url-fold.mts',
    'docs/reverify-v5.sh',
    'tests/from-base.test.ts',
    'tests/fresh-kernel.test.ts',
    'tests/confirmation-oracle.test.ts',
    'tests/kernel-prop/example.test.ts',
    'tests/QUARANTINE.json',
    'scripts/some.config.ts',
    '.github/README.md',
    'Dockerfile.md',
    'docker-compose.md',
    'unknown.txt',
    'docs/ambiguous\nname.md',
  ]
  for (const path of blocked) {
    await t.test(path, async sub => {
      const candidate = fixture(sub)
      if (path === 'scripts/worker-gate.sh') {
        appendFileSync(join(candidate.repo, path), '\n# Self-edit sentinel\n')
      } else {
        candidate.write(path, 'export {}\n')
      }
      assert.equal((await candidate.plan({}, ['--scope=graph'])).mode, 'full')
    })
  }
})

test('renames out of protected paths and mixed docs/scripts changes require full', async t => {
  const { repo, write, git, plan } = fixture(t)
  mkdirSync(join(repo, 'docs'))
  renameSync(join(repo, 'scripts/protected.mts'), join(repo, 'docs/moved.md'))
  git('add', '-A')
  assert.equal((await plan()).mode, 'full')

  git('restore', '--staged', '--worktree', 'scripts/protected.mts')
  write('scripts/foo.mts', 'export {}\n')
  assert.equal((await plan()).mode, 'full')
})
