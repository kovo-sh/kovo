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
import { shipGateSelector } from './helpers/gate-tsc-fixture.ts'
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
  // An always-on spine suite: the graph lane selects it for every scoped diff.
  write('tests/sys-contract-canary.test.ts', 'export {}\n')
  mkdirSync(join(template, 'node_modules/.bin'), { recursive: true })
  symlinkSync(join(root, 'node_modules/.bin/oxfmt'), join(template, 'node_modules/.bin/oxfmt'))
  for (const name of [
    'check-agent-docs-author.mts',
    'check-kernel-review.ts',
    'check-worker-brief.mjs',
    'lib/source-walk.ts',
    'lib/fast-test-repo-snapshot.mts',
    'lib/worker-gate-roles.sh',
  ]) {
    mkdirSync(dirname(join(template, 'scripts', name)), { recursive: true })
    symlinkSync(join(root, 'scripts', name), join(template, 'scripts', name))
  }
  shipGateSelector(template)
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

test('committed skill-only diffs run the docs gate and honor the full override', async t => {
  const { write, commit, plan, run } = fixture(t)
  write(skill, '# Skill\n')
  commit('Update skill docs\n\nAgent-docs-author: gemini-4-neon')
  const docs = await plan()
  assert.equal(docs.mode, 'docs-only')
  assert.deepEqual(docs.changedFiles, [skill])
  assert.equal(docs.runTsc, false)
  assert.equal(docs.fastTestMode, 'skip')
  assert.equal((await plan({ KOVO_GATE_FULL: '1' })).mode, 'full')

  write("docs/worker-briefs/worker's notes.md", '# Assignment\n')
  const output = await run([])
  assert.match(output, /worker-gate: FAST_LANE=docs-only \(files=2\)/)
  assert.match(output, /check-kernel-review .*PASS/)
  assert.match(output, /AGENTS.md 22 KB size cap/)
  assert.match(output, /skill docs read_file single-read limit/)
  assert.match(output, /check-worker-brief\] OK/)
  assert.match(output, /All matched files use the correct format/)
  assert.match(output, /typecheck: SKIPPED/)
  assert.match(output, /fast-tests: SKIPPED/)
})

// Worker `--preflight` keeps the scripts-only lane (basename pairing); every other gate plans a scripts/tests diff
// through the graph lane (gate-lane-plan.mts): the changed suites, their importers, and the always-on spine.
const PREFLIGHT = ['--preflight']
const SPINE = 'tests/sys-contract-canary.test.ts'

test('scripts and tests are selected from staged and unstaged changes without duplicates', async t => {
  const { write, git, plan, repo } = fixture(t)
  write('scripts/foo.mts', 'export {}\n')
  git('add', 'scripts/foo.mts')
  write('tests/foo.test.ts', 'export const changed = true\n')
  write('tests/nested/extra.test.ts', 'export {}\n')
  const scope = await plan({}, PREFLIGHT)
  assert.equal(scope.mode, 'scripts-only')
  assert.equal(scope.runTsc, true)
  assert.equal(scope.fastTestMode, 'scoped')
  assert.deepEqual(scope.scopedTestFiles, ['tests/foo.test.ts', 'tests/nested/extra.test.ts'])
  assert.equal((await plan({ KOVO_GATE_FULL: '1' }, PREFLIGHT)).mode, 'full')

  // Graph lane: the same changed suites (tests/nested/** runs by name, outside the fast universe) plus the spine.
  const graph = await plan()
  assert.equal(graph.mode, 'graph', graph.reason)
  assert.equal(graph.runTsc, true)
  assert.equal(graph.fastTestMode, 'scoped')
  assert.deepEqual(graph.scopedTestFiles, [
    'tests/foo.test.ts',
    'tests/nested/extra.test.ts',
    SPINE,
  ])
  assert.deepEqual(graph.changedFiles, [
    'scripts/foo.mts',
    'tests/foo.test.ts',
    'tests/nested/extra.test.ts',
  ])
  assert.equal((await plan({ KOVO_GATE_FULL: '1' })).mode, 'full')

  rmSync(join(repo, 'tests/nested'), { recursive: true })
  git('restore', 'tests/foo.test.ts')
  assert.deepEqual((await plan({}, PREFLIGHT)).scopedTestFiles, ['tests/foo.test.ts'])
  assert.deepEqual((await plan()).scopedTestFiles, [SPINE])
})

test('a script without a matching suite falls back to the complete fast test run', async t => {
  const { write, plan } = fixture(t)
  write('scripts/unpaired.mts', 'export {}\n')
  const scope = await plan({}, PREFLIGHT)
  assert.equal(scope.mode, 'scripts-only')
  assert.equal(scope.fastTestMode, 'full')
  assert.deepEqual(scope.scopedTestFiles, [])

  // Graph lane: no suite imports, spawns, or names it, so only the always-on spine observes it.
  const graph = await plan()
  assert.equal(graph.mode, 'graph', graph.reason)
  assert.equal(graph.fastTestMode, 'scoped')
  assert.deepEqual(graph.scopedTestFiles, [SPINE])
})

test('any changed script or helper without a paired suite forces the complete fast test run', async t => {
  const { write, git, plan } = fixture(t)
  write('scripts/foo.mts', 'export {}\n')
  assert.deepEqual((await plan({}, PREFLIGHT)).scopedTestFiles, ['tests/foo.test.ts'])

  for (const unpaired of ['scripts/lib/unpaired-helper.mts', 'tests/helpers/shared-fixture.ts']) {
    write(unpaired, 'export {}\n')
    const scope = await plan({}, PREFLIGHT)
    assert.equal(scope.mode, 'scripts-only')
    assert.equal(scope.fastTestMode, 'full', unpaired)
    assert.deepEqual(scope.scopedTestFiles, [])
    assert.match(scope.reason, /no paired suite for /)
    // Graph lane: the reverse import graph, not basename pairing, decides (no importer here: the spine only).
    const graph = await plan()
    assert.equal(graph.mode, 'graph', graph.reason)
    assert.equal(graph.fastTestMode, 'scoped', unpaired)
    assert.deepEqual(graph.scopedTestFiles, [SPINE])
    git('clean', '-fdq', '--', unpaired.split('/').slice(0, 2).join('/'))
  }
  assert.equal((await plan({}, PREFLIGHT)).fastTestMode, 'scoped')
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
    'packages/cli/README.md',
    'scripts/kernel-manifest.json',
    'docs/kernel-manifest.json',
    'scripts/protected.mts',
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
      assert.equal((await candidate.plan({}, PREFLIGHT)).mode, 'full')
    })
  }

  // Graph-traceable code and the selector's own code (found by import closure, not named in any list): preflight runs
  // every fast suite; other gates take the graph lane (a selector diff unions the base tree's selector).
  const graphLane: Readonly<Record<string, RegExp>> = {
    'src/server/foo.ts': /^gate graph-scoped: /,
    'worker/foo.ts': /^gate graph-scoped: /,
    'scripts/lib/test-impact-url-fold.mts':
      /selector diff \(scripts\/lib\/test-impact-url-fold\.mts\): tip ∪ base selector at /,
  }
  for (const [path, reason] of Object.entries(graphLane)) {
    await t.test(path, async sub => {
      const candidate = fixture(sub)
      candidate.write(path, 'export {}\n')
      assert.equal((await candidate.plan({}, PREFLIGHT)).fastTestMode, 'full')
      const graph = await candidate.plan({}, ['--scope=graph'])
      assert.equal(graph.mode, 'graph', graph.reason)
      assert.match(graph.reason, reason)
      assert.deepEqual(graph.scopedTestFiles, [SPINE])
    })
  }

  await t.test('a tree without the graph selector fails closed to full', async sub => {
    const candidate = fixture(sub)
    rmSync(join(candidate.repo, 'scripts/lib/gate-lane-plan.mts'))
    candidate.git(
      'update-ref',
      'refs/heads/feature',
      snapshotIn(candidate.repo, 'main', base, 'no selector'),
    )
    candidate.write('src/server/foo.ts', 'export {}\n')
    const graph = await candidate.plan()
    assert.equal(graph.mode, 'full')
    assert.match(
      graph.reason,
      /touches code\/config path: src\/server\/foo\.ts; graph selector not shipped/,
    )
  })
})

test('renames out of protected paths require full; mixed docs/scripts changes require full under preflight', async t => {
  const { repo, write, git, plan } = fixture(t)
  mkdirSync(join(repo, 'docs'))
  renameSync(join(repo, 'scripts/protected.mts'), join(repo, 'docs/moved.md'))
  git('add', '-A')
  assert.equal((await plan()).mode, 'full')

  git('restore', '--staged', '--worktree', 'scripts/protected.mts')
  write('scripts/foo.mts', 'export {}\n')
  assert.equal((await plan({}, PREFLIGHT)).mode, 'full')
  // Every non-preflight diff but a docs-only one takes the graph lane (all static checks still run).
  const graph = await plan()
  assert.equal(graph.mode, 'graph', graph.reason)
  assert.deepEqual(graph.changedFiles, ['docs/moved.md', 'scripts/foo.mts'])
  assert.deepEqual(graph.scopedTestFiles, [SPINE])
})
