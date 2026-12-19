/**
 * Pre-enqueue resolves a generated-JSON-only merge conflict the way the merge batch does
 * (scripts/lib/pre-enqueue-merged-commit.mts -> merge-train-manifest-conflict.mts `resolveManifestConflictDetached`):
 * a timing-seed-only conflict is not `reason=conflict` and the merged tree holds both sides' keys; a source conflict
 * and a failing resolution stay `reason=conflict`. Hermetic temp git repos; the row check and kernel review are stubs,
 * and the scratch worktree add is refused so the check stops right after the merged commit is built.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { TIMINGS_SEED_REL } from '../scripts/lib/fast-test-timings-refresh.mts'
import { runPreEnqueueCheck } from '../scripts/lib/pre-enqueue-check.mts'

type Files = Record<string, string>
const seed = (files: Record<string, number>) =>
  `${JSON.stringify({ version: 1, files }, null, 1)}\n`
const T = (name: string) => `tests/${name}.test.ts`

function setup(t: TestContext, sides: { branch: Files; main: Files }, checkExit = 0) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pegc-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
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
      `process.stderr.write('timings stub check'); process.exit(${checkExit})`,
    ]),
    KOVO_MANIFEST_REVIEW_CMD: JSON.stringify([process.execPath, '-e', '', '--']),
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Files, msg: string) => {
    for (const [f, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), body)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  const base: Files = {
    [TIMINGS_SEED_REL]: seed({ [T('a')]: 100 }),
    [T('a')]: 'a\n',
    [T('b')]: 'b\n',
    [T('m')]: 'm\n',
    'src/s.ts': 'export const s = 0\n',
  }
  git('init', '-q', '-b', 'main')
  commit(base, 'base')
  git('checkout', '-q', '-b', 'agents/x')
  commit(sides.branch, 'x')
  git('checkout', '-q', 'main')
  commit(sides.main, 'main side')
  const mainBefore = git('rev-parse', 'main')
  /** Real git, except the scratch worktree add: refused (recording its sha) so the check defers right there. */
  const scratch: string[] = []
  const deps = {
    env,
    git: (cwd: string, args: string[]) => {
      if (args[0] === 'worktree' && args[1] === 'add') {
        scratch.push(args[args.length - 1]!)
        return { code: 1, stdout: '', stderr: 'scratch refused by test' }
      }
      const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', env })
      return {
        code: r.status ?? 1,
        stdout: (r.stdout ?? '').trim(),
        stderr: (r.stderr ?? '').trim(),
      }
    },
  }
  const run = () => runPreEnqueueCheck({ repoRoot: repo, branch: 'agents/x', skip: false }, deps)
  return { git, run, scratch, mainBefore }
}

test('a timing-seed-only conflict resolves like the merge batch: not reason=conflict, both keys merged', t => {
  const f = setup(t, {
    branch: { [TIMINGS_SEED_REL]: seed({ [T('a')]: 100, [T('b')]: 200 }), 'src/x.ts': 'x\n' },
    main: { [TIMINGS_SEED_REL]: seed({ [T('a')]: 100, [T('m')]: 800 }) },
  })
  const r = f.run()
  assert.ok(
    r.ok || r.reason !== 'conflict',
    `generated-JSON conflict must resolve: ${JSON.stringify(r)}`,
  )
  // withScratchWorktree retries a refused add: every attempt names the same merged commit.
  const [merged, ...more] = new Set(f.scratch)
  assert.ok(merged && more.length === 0, `one merged-tree scratch checkout: ${f.scratch.join(' ')}`)
  assert.equal(f.git('rev-parse', `${merged}^1`), f.mainBefore)
  assert.equal(f.git('rev-parse', `${merged}^2`), f.git('rev-parse', 'agents/x'))
  const files = JSON.parse(f.git('show', `${merged}:${TIMINGS_SEED_REL}`)).files
  assert.deepEqual(Object.keys(files).sort(), [T('a'), T('b'), T('m')])
  assert.equal(f.git('show', `${merged}:src/x.ts`), 'x')
  assert.equal(f.git('rev-parse', 'main'), f.mainBefore, 'main is never moved')
  assert.equal(f.git('status', '--porcelain'), '', "the caller's checkout is untouched")
})

test('a normal source conflict stays reason=conflict', t => {
  const f = setup(t, {
    branch: { 'src/s.ts': 'export const s = 1\n' },
    main: { 'src/s.ts': 'export const s = 2\n' },
  })
  const r = f.run()
  assert.equal(r.ok, false)
  assert.equal(!r.ok && r.reason, 'conflict')
  assert.deepEqual(!r.ok && r.failedFiles, ['src/s.ts'])
  assert.match(!r.ok ? r.firstError : '', /^merge conflict with main [0-9a-f]{12}: src\/s\.ts$/)
  assert.deepEqual(f.scratch, [])
})

test('a generated-JSON conflict whose resolver fails stays reason=conflict naming the resolver error', t => {
  const f = setup(
    t,
    {
      branch: { [TIMINGS_SEED_REL]: seed({ [T('a')]: 100, [T('b')]: 200 }) },
      main: { [TIMINGS_SEED_REL]: seed({ [T('a')]: 100, [T('m')]: 800 }) },
    },
    1,
  )
  const r = f.run()
  assert.equal(r.ok, false)
  assert.equal(!r.ok && r.reason, 'conflict')
  assert.deepEqual(!r.ok && r.failedFiles, [TIMINGS_SEED_REL])
  assert.match(!r.ok ? r.firstError : '', /^generated-JSON resolution failed: .*timings stub check/)
  assert.match(
    !r.ok ? r.detail : '',
    /^merge conflict with main [0-9a-f]{12}: scripts\/fast-test-timings\.json\n/,
  )
  assert.deepEqual(f.scratch, [])
  assert.equal(f.git('rev-parse', 'main'), f.mainBefore)
})
