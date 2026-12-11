import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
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
    'lib/test-impact.ts',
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

  function run(args: string[], overrides: NodeJS.ProcessEnv = {}) {
    const result = spawnSync('bash', ['scripts/worker-gate.sh', ...args], {
      cwd: repo,
      encoding: 'utf8',
      env: { ...env, ...overrides },
      timeout: 3_000,
    })
    assert.ifError(result.error)
    assert.equal(result.status, 0, result.stdout + result.stderr)
    return result.stdout
  }

  function plan(overrides?: NodeJS.ProcessEnv, args: string[] = []) {
    return JSON.parse(run(['--print-plan', ...args], overrides))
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

test('committed skill-only diffs run the docs gate and honor the full override', t => {
  const { write, commit, plan, run } = fixture(t)
  write(skill, '# Skill\n')
  commit('Update skill docs\n\nAgent-docs-author: gemini-4-neon')
  const docs = plan()
  assert.equal(docs.mode, 'docs-only')
  assert.deepEqual(docs.changedFiles, [skill])
  assert.equal(docs.runTsc, false)
  assert.equal(docs.fastTestMode, 'skip')
  assert.equal(plan({ KOVO_GATE_FULL: '1' }).mode, 'full')

  write("docs/worker-briefs/worker's notes.md", '# Assignment\n')
  const output = run([])
  assert.match(output, /worker-gate: FAST_LANE=docs-only \(files=2\)/)
  assert.match(output, /check-kernel-review .*PASS/)
  assert.match(output, /AGENTS.md 22 KB size cap/)
  assert.match(output, /skill docs read_file single-read limit/)
  assert.match(output, /check-worker-brief\] OK/)
  assert.match(output, /All matched files use the correct format/)
  assert.match(output, /typecheck: SKIPPED/)
  assert.match(output, /fast-tests: SKIPPED/)
})

test('scripts and tests are selected from staged and unstaged changes without duplicates', t => {
  const { write, git, plan, repo } = fixture(t)
  write('scripts/foo.mts', 'export {}\n')
  git('add', 'scripts/foo.mts')
  write('tests/foo.test.ts', 'export const changed = true\n')
  write('tests/nested/extra.test.ts', 'export {}\n')
  const scope = plan()
  assert.equal(scope.mode, 'scripts-only')
  assert.equal(scope.runTsc, true)
  assert.equal(scope.fastTestMode, 'scoped')
  assert.deepEqual(scope.scopedTestFiles, ['tests/foo.test.ts', 'tests/nested/extra.test.ts'])
  assert.equal(plan({ KOVO_GATE_FULL: '1' }).mode, 'full')

  rmSync(join(repo, 'tests/nested'), { recursive: true })
  git('restore', 'tests/foo.test.ts')
  assert.deepEqual(plan().scopedTestFiles, ['tests/foo.test.ts'])
})

test('a script without a matching suite falls back to the complete fast test run', t => {
  const { write, plan } = fixture(t)
  write('scripts/unpaired.mts', 'export {}\n')
  const scope = plan()
  assert.equal(scope.mode, 'scripts-only')
  assert.equal(scope.fastTestMode, 'full')
  assert.deepEqual(scope.scopedTestFiles, [])
})

test('any changed script or helper without a paired suite forces the complete fast test run', t => {
  const { write, git, plan } = fixture(t)
  write('scripts/foo.mts', 'export {}\n')
  assert.deepEqual(plan().scopedTestFiles, ['tests/foo.test.ts'])

  for (const unpaired of ['scripts/lib/unpaired-helper.mts', 'tests/helpers/shared-fixture.ts']) {
    write(unpaired, 'export {}\n')
    const scope = plan()
    assert.equal(scope.mode, 'scripts-only')
    assert.equal(scope.fastTestMode, 'full', unpaired)
    assert.deepEqual(scope.scopedTestFiles, [])
    assert.match(scope.reason, /no paired suite for /)
    git('clean', '-fdq', '--', unpaired.split('/').slice(0, 2).join('/'))
  }
  assert.equal(plan().fastTestMode, 'scoped')
})

test('unknown bases, empty diffs, ambiguous paths, and protected changes select full', async t => {
  const { plan, write, repo } = fixture(t)
  assert.equal(plan().mode, 'full')
  write(skill, '# Skill\n')
  assert.equal(plan({ KOVO_GATE_BASE_REF: '' }).mode, 'full')
  assert.equal(plan({ KOVO_GATE_BASE_REF: 'unknown-base' }).mode, 'full')
  assert.equal(plan({}, ['--shard', '1/2']).mode, 'full')
  rmSync(join(repo, skill))

  const blocked = [
    'scripts/worker-gate.sh',
    'src/server/foo.ts',
    'worker/foo.ts',
    'packages/cli/README.md',
    'scripts/kernel-manifest.json',
    'docs/kernel-manifest.json',
    'scripts/protected.mts',
    'scripts/serve.ts',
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
    await t.test(path, sub => {
      const candidate = fixture(sub)
      if (path === 'scripts/worker-gate.sh') {
        appendFileSync(join(candidate.repo, path), '\n# Self-edit sentinel\n')
      } else {
        candidate.write(path, 'export {}\n')
      }
      assert.equal(candidate.plan({}, ['--scope=graph']).mode, 'full')
    })
  }
})

test('renames out of protected paths and mixed docs/scripts changes require full', t => {
  const { repo, write, git, plan } = fixture(t)
  mkdirSync(join(repo, 'docs'))
  renameSync(join(repo, 'scripts/protected.mts'), join(repo, 'docs/moved.md'))
  git('add', '-A')
  assert.equal(plan().mode, 'full')

  git('restore', '--staged', '--worktree', 'scripts/protected.mts')
  write('scripts/foo.mts', 'export {}\n')
  assert.equal(plan().mode, 'full')
})
