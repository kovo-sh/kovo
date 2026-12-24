/**
 * systemic-cbbb688870 P2-1: the hourly full sweep never stamps `main-red.lock` on a head the base already moved past.
 *
 * Real `post-merge-full-sweep.mts run` process over a throwaway git repo: the swept head S carries a failing test the
 * MAIN_RED classifier confirms on S (its own `scripts/run-fast-tests.sh` re-run reproduces it 3/3). While the sweep
 * runs, the train lands N on top of S (the sweep command moves `refs/heads/main`). The confirmed red is ledgered on S
 * as a `regression` row WITHOUT a lock (the untested N owes its own sweep). Control: an unmoved base still locks S.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const RUNNER = fileURLToPath(new URL('../scripts/lib/post-merge-full-sweep.mts', import.meta.url))
const FAILING = 'tests/sweep-red.test.ts'
// The base's own scoped runner (the classifier's re-run): the file fails on every run.
const RERUN = `#!/usr/bin/env bash\necho "TEST_FAIL ${FAILING}: 1 of 1 test(s) failed: red case"\nexit 1\n`

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'sweep-lock-head-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(join(repo, 'tests'), { recursive: true })
  mkdirSync(stateDir, { recursive: true })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 't')
  git('config', 'user.email', 't@t')
  git('config', 'commit.gpgsign', 'false')
  writeFileSync(join(repo, 'scripts/run-fast-tests.sh'), RERUN, { mode: 0o755 })
  writeFileSync(join(repo, FAILING), 'throw new Error("red")\n')
  git('add', '-A')
  git('commit', '-qm', 'swept head')
  const swept = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, 'next.txt'), 'n\n')
  git('add', '-A')
  git('commit', '-qm', 'landed on top')
  const next = git('rev-parse', 'HEAD')
  git('checkout', '-q', '--detach', swept)
  git('update-ref', 'refs/heads/main', swept)
  const ledgerFile = join(stateDir, 'post-merge-full-sweep.jsonl')
  const row = { at: new Date().toISOString(), sha: swept, event: 'scheduled', base: 'main' }
  writeFileSync(ledgerFile, `${JSON.stringify(row)}\n`)
  const run = (moveTo: string | null) => {
    // The full sweep names the failing file; a moving base lands `next` while it runs.
    const move = moveTo ? `git update-ref refs/heads/main ${moveTo}; ` : ''
    const env: NodeJS.ProcessEnv = {
      ...Object.fromEntries(
        Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
      ),
      KOVO_STATE_DIR: stateDir,
      KOVO_GATE_STATE_DIR: stateDir,
      KOVO_TMPDIR: join(dir, 'tmp'),
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_POST_MERGE_SWEEP_CMD: `${move}echo "FAIL ${FAILING}"; exit 1`,
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_NOSYSTEM: '1',
    }
    const args = [RUNNER, 'run', '--repo', repo, '--base', 'main', '--state-dir', stateDir]
    return spawnSync(process.execPath, args, { cwd: repo, env, encoding: 'utf8' })
  }
  const regression = () =>
    readFileSync(ledgerFile, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as { event: string; sha: string; lock?: { kind: string } })
      .find(r => r.event === 'regression')
  return { swept, next, run, regression, lockFile: join(stateDir, 'main-red.lock') }
}

test('a base that moved past the swept head records the red result without locking the untested head', t => {
  const fx = fixture(t)
  const r = fx.run(fx.next)
  assert.equal(r.status, 1, r.stderr)
  assert.match(
    r.stderr,
    new RegExp(`POST_MERGE_FULL_SWEEP_RED_NOT_LOCKED sha=${fx.swept} reason=base_moved`),
  )
  assert.equal(existsSync(fx.lockFile), false, 'no main-red.lock on a head the sweep never tested')
  const row = fx.regression()
  assert.equal(row?.sha, fx.swept)
  assert.deepEqual(row?.lock, { kind: 'not_locked', reason: 'base_moved', heads: [fx.next] })
})

test('control: an unmoved base still locks the swept red head', t => {
  const fx = fixture(t)
  const r = fx.run(null)
  assert.equal(r.status, 1, r.stderr)
  assert.match(readFileSync(fx.lockFile, 'utf8'), new RegExp(`^sha=${fx.swept}$`, 'm'))
  assert.deepEqual(fx.regression()?.lock, { kind: 'locked', file: fx.lockFile })
})
