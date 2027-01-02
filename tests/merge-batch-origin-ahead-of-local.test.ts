/**
 * A pushed landing the local base could not follow (a dirty file in the base worktree, a held ref lock): origin has it,
 * so it is the base of everything after it in the run. The next landing neither takes the stale local commit for an
 * outside push nor pushes behind origin, and the red lock is proven on what landed.
 * Real runMergeBatch, git repo and bare origin; the gate and the base re-run are injected.
 */
import './helpers/private-sources.ts'
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const SCRIPTS = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'scripts')
const { runMergeBatch } = await import(pathToFileURL(join(SCRIPTS, 'merge-batch.mjs')).href)
const { stampRedLock } = await import(
  pathToFileURL(join(SCRIPTS, 'lib', 'main-red-lock-ownership.mts')).href
)
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'lag',
  GIT_AUTHOR_EMAIL: 'lag@test.local',
  GIT_COMMITTER_NAME: 'lag',
  GIT_COMMITTER_EMAIL: 'lag@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const RED_TEST = 'tests/a.test.ts'

/** main checked out with `shared.txt`; branch `feat-a` edits it, `feat-b` adds a file. origin is a bare clone. */
function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-origin-ahead-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [repo, origin, stateDir] = ['repo', 'origin.git', 'state'].map(d => join(dir, d))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  spawnSync('git', ['init', '-q', '-b', 'main', repo!], { env: GIT_ENV })
  const commit = (file: string, text: string) => {
    writeFileSync(join(repo!, file), text)
    git('add', '-A')
    git('commit', '-q', '-m', file)
  }
  commit('shared.txt', 'one\n')
  git('checkout', '-q', '-b', 'feat-a')
  commit('shared.txt', 'two\n')
  git('checkout', '-q', '-b', 'feat-b', 'main')
  commit('b.txt', 'b\n')
  git('checkout', '-q', 'main')
  git('clone', '-q', '--bare', repo!, origin!)
  git('remote', 'add', 'origin', origin!)
  const shared = join(repo!, 'shared.txt')
  /** While dirty, `merge --ff-only` over it refuses. */
  const dirty = (on: boolean) => {
    writeFileSync(shared, on ? 'local edit\n' : 'one\n')
    if (!on) git('update-index', '-q', '--refresh')
  }
  return { repo: repo!, origin: origin!, stateDir: stateDir!, git, dirty }
}
type Env = ReturnType<typeof setup>

/** One run; the base worktree turns dirty once the first landing reached origin. */
async function run(env: Env, branches: string[], over: { opts?: object; deps?: object } = {}) {
  let pushes = 0
  const rejected: string[] = []
  const lines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((s: string) => (lines.push(String(s)), true)) as typeof write
  try {
    const summary = await runMergeBatch(
      {
        ...{ repo: env.repo, branches, base: 'main', remoteGate: 'off', push: true },
        ...{ stateDir: env.stateDir, opusReview: false, ...over.opts },
      },
      {
        gate: async () => ({ ok: true }),
        kernelReview: () => ({ ok: true }),
        landingChecks: async () => ({ ok: true, reason: '' }),
        skipSync: true,
        rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
        rerunChecksOnBase: async ({ phases }: { phases: readonly string[] }) => ({
          kind: 'conclusive',
          value: { failing: new Map(phases.map(p => [p, false])) },
        }),
        runHook: (cmd: string, args: string[], o: { cwd: string }) => {
          const push = args[0] === 'push'
          if (push) pushes += 1
          const r = spawnSync(cmd, args, { cwd: o.cwd, encoding: 'utf8', env: GIT_ENV })
          if (push && r.status !== 0) rejected.push(r.stderr)
          if (push && pushes === 1) env.dirty(true)
          return r
        },
        ...over.deps,
      },
    )
    const status = Object.fromEntries(
      summary.results.map((x: { branch: string; status: string }) => [x.branch, x.status]),
    )
    return { status, rejected, log: lines.join('') }
  } finally {
    process.stderr.write = write
  }
}

test('the next landing builds on what origin has, and catches the local base up', async t => {
  const env = setup(t)
  // The pair is red together and each passes alone, so the run lands twice.
  let gates = 0
  const gate = async ({ branches }: { branches: string[] }) => {
    gates += 1
    if (gates > 1) {
      if (env.git('ls-remote', env.origin, 'refs/heads/main').slice(0, 40) !== start)
        env.dirty(false)
      return { ok: true }
    }
    assert.equal(branches.length, 2)
    const logPath = join(env.repo, '..', 'gate.log')
    writeFileSync(logPath, 'worker-gate: FAILED_PHASES=fast behavioral suites\n')
    return { ok: false, logPath }
  }
  const start = env.git('rev-parse', 'main')
  const got = await run(env, ['feat-a', 'feat-b'], {
    deps: { gate, smartTriageModel: async () => ({ ok: false, reason: 'off' }) },
  })
  assert.deepEqual(got.status, { 'feat-a': 'MERGED', 'feat-b': 'MERGED' }, got.log)
  assert.match(got.log, /is on origin but local main did not follow/, 'the first landing lagged')
  assert.deepEqual(got.rejected, [], 'no landing was pushed behind origin')
  const tip = env.git('ls-remote', env.origin, 'refs/heads/main').slice(0, 40)
  assert.equal(env.git('rev-parse', 'main'), tip)
  for (const b of ['feat-a', 'feat-b']) env.git('merge-base', '--is-ancestor', b, tip)
})

test('the red lock is proven on the landing, not on the local base behind it', async t => {
  const env = setup(t)
  const lockFile = join(env.stateDir, 'main-red.lock')
  stampRedLock(lockFile, `source=operator\nreason=red\nfailed_tests=${RED_TEST}\n`, 'create')
  const start = env.git('rev-parse', 'main')
  const provenOn: string[] = []
  const rerunOnBase = async ({ baseSha }: { baseSha: string }) => {
    provenOn.push(baseSha)
    return { kind: 'conclusive', value: baseSha === start ? { [RED_TEST]: ['still red'] } : {} }
  }
  const got = await run(env, ['feat-a'], { opts: { clearRedLock: true }, deps: { rerunOnBase } })
  assert.equal(got.status['feat-a'], 'MERGED', got.log)
  assert.equal(env.git('rev-parse', 'main'), start, `the local base still lags: ${got.log}`)
  const tip = env.git('ls-remote', env.origin, 'refs/heads/main').slice(0, 40)
  assert.deepEqual([...new Set(provenOn)], [tip])
  assert.ok(!existsSync(lockFile), got.log)
})
