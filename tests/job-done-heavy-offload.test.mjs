/**
 * Job-done heavy offload (scripts/lib/job-done-offload.mts, Fleet Offload PR C): with the compute-pool registry parking
 * `local`, the heavy children `kovo-dispatch.mjs job-done` spawns never run on the dispatcher host:
 *  - salvage `tsc` + sim-gate (kovo-dispatch-velocity.mjs `runConcurrentChecks` / `verifySalvagedCommit`);
 *  - the flake-recheck `node --test` retry (kovo-dispatch-auto-merge.mts `rerunIsolatedOnMergedTree`);
 *  - the enqueue-autofix `gen-kernel-manifest.ts --write` regen (merge-train-manifest-conflict.mts
 *    `runGeneratedJsonRegen`, the registry row's post-job host);
 * each runs on the picked remote or, unplaced, fails closed (never a pass, never a local spill). The local pre-gate
 * oxfmt pass holds the host-wide `pre-gate-oxfmt` lock. Real git + real child processes; only the pool-scheduler wire
 * is stubbed in-process (it runs the remote cmd in a worktree of the snapshot), and the real-process cases spawn the
 * production modules outside the test runner against the real pool-scheduler with no placeable remote.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  JOB_DONE_HEAVY,
  jobDoneHeavyPlacer,
  jobDoneHeavyRunner,
  withPreGateOxfmtLock,
} from '../scripts/lib/job-done-offload.mts'
import { JOB_PROFILES } from '../scripts/lib/pool-profiles.mjs'
import { rerunIsolatedOnMergedTree } from '../scripts/lib/kovo-dispatch-auto-merge.mts'
import {
  runConcurrentChecks,
  verifySalvagedCommit,
} from '../scripts/lib/kovo-dispatch-velocity.mjs'

const REPO_ROOT = join(import.meta.dirname, '..')
const libUrl = rel => pathToFileURL(join(REPO_ROOT, 'scripts/lib', rel)).href
const roots = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function scratch() {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-jobdone-offload-')))
  roots.push(d)
  return d
}
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.test',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.test',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const sh = (cwd, ...args) =>
  execFileSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...GIT_ENV },
  }).trim()
/** with-scratch-worktree / auto-merge `Git` port. */
const git = (cwd, args) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...GIT_ENV } })
  return { code: r.status ?? 1, stdout: String(r.stdout ?? '').trim() }
}

const LOCAL_DISABLED = { nodes: [{ name: 'local', disabled: true }, 'kovo-test-nohost-1'] }
function stateEnv() {
  const state = join(scratch(), 'state')
  mkdirSync(state, { recursive: true })
  writeFileSync(join(state, 'compute-pool.json'), JSON.stringify(LOCAL_DISABLED))
  return {
    HOME: process.env.HOME,
    PATH: process.env.PATH,
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: scratch(),
    ...GIT_ENV,
  }
}

/** main: `tests/main.test.mjs` (`body`); agents/feat adds `src/a.mjs`. */
function repoFixture(body) {
  const repo = join(scratch(), 'repo')
  mkdirSync(join(repo, 'tests'), { recursive: true })
  sh(scratch(), 'init', '-q', '-b', 'main', repo)
  writeFileSync(join(repo, 'tests', 'main.test.mjs'), body)
  sh(repo, 'add', '-A')
  sh(repo, 'commit', '-q', '-m', 'base')
  sh(repo, 'checkout', '-q', '-b', 'agents/feat')
  mkdirSync(join(repo, 'src'))
  writeFileSync(join(repo, 'src', 'a.mjs'), 'export const a = 1\n')
  sh(repo, 'add', '-A')
  sh(repo, 'commit', '-q', '-m', 'feat')
  return repo
}
const PASSING = "import { test } from 'node:test'\ntest('ok', () => {})\n"
const FAILING =
  "import { test } from 'node:test'\ntest('bug', () => { throw new Error('real-bug') })\n"

/** pool-scheduler stand-in: `pick` places kovo-worker-1 (or nothing), `remote-exec` runs `--cmd` at the snapshot. */
function remoteScheduler(repo, seen, { place = true } = {}) {
  return args => {
    seen.push([...args])
    const flag = f => args[args.indexOf(f) + 1]
    if (args[0] === 'pick') {
      const d = place
        ? { action: 'place', node: 'kovo-worker-1', host: 'kovo-worker-1', leaseId: 'L1' }
        : { action: 'wait', reason: 'no_capacity' }
      return { status: 0, stdout: `${JSON.stringify(d)}\n`, stderr: '' }
    }
    if (args[0] === 'release') return { status: 0, stdout: '{}\n', stderr: '' }
    assert.equal(args[0], 'remote-exec')
    const wt = join(scratch(), 'remote-wt')
    sh(repo, 'worktree', 'add', '-q', '--detach', wt, flag('--base-ref'))
    try {
      const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
      const r = spawnSync('sh', ['-c', flag('--cmd')], { cwd: wt, encoding: 'utf8', env })
      const res = { ok: r.status === 0, exitCode: r.status, fallbackLocal: false }
      // remote-exec --json: the job's stdout + stderr go to the scheduler's stderr, the result JSON to stdout.
      return {
        status: r.status,
        stdout: `${JSON.stringify(res)}\n`,
        stderr: `${r.stdout}${r.stderr}`,
      }
    } finally {
      sh(repo, 'worktree', 'remove', '--force', wt)
    }
  }
}
/** A local spawn is the leak under test: any call fails the test. */
const noLocalSpawn = (cmd, args) =>
  assert.fail(`heavy child spawned locally: ${cmd} ${args.join(' ')}`)

describe('salvage tsc + sim-gate (velocity runConcurrentChecks)', () => {
  it('local disabled: the fork-join runs on the remote (heap shipped) and its verdict crosses back', () => {
    const repo = repoFixture(PASSING)
    const seen = []
    const lines = []
    const ok = {
      name: 'tsc',
      cmd: 'bash',
      args: ['-c', '[[ "$NODE_OPTIONS" == *--max-old-space-size=8192* ]]'],
      timeout: 20_000,
      nodeOptions: '--max-old-space-size=8192',
    }
    const fail = { name: 'sim-gate', cmd: 'bash', args: ['-c', 'exit 3'], timeout: 20_000 }
    const deps = {
      cwd: repo,
      env: stateEnv(),
      spawnSync: noLocalSpawn,
      runHeavy: jobDoneHeavyRunner(remoteScheduler(repo, seen)),
      say: l => lines.push(l),
    }
    assert.deepEqual(runConcurrentChecks([ok], deps), { ok: true })
    assert.deepEqual(runConcurrentChecks([ok, fail], deps), { ok: false, failed: 'sim-gate' })
    const picks = seen.filter(a => a[0] === 'pick')
    assert.equal(picks.length, 2)
    assert.equal(picks[0][picks[0].indexOf('--job') + 1], JOB_DONE_HEAVY.salvageChecks.jobKind)
    assert.match(lines.join('\n'), /POST_JOB_OFFLOAD host=kovo-worker-1 .*reason=local_disabled/)
  })

  it('a caller without the runHeavy port throws (no silent local fork-join)', () => {
    const ok = { name: 'tsc', cmd: 'true', args: [], timeout: 1000 }
    assert.throws(
      () => runConcurrentChecks([ok], { cwd: scratch(), spawnSync: noLocalSpawn }),
      /runHeavy/,
    )
  })

  it('local disabled + no placeable remote: verifySalvagedCommit fails closed without any local spawn', () => {
    const repo = repoFixture(PASSING)
    const seen = []
    const lines = []
    const r = verifySalvagedCommit({
      repoRoot: repo,
      sha: sh(repo, 'rev-parse', 'HEAD'),
      env: stateEnv(),
      git,
      spawnSync: noLocalSpawn,
      runHeavy: jobDoneHeavyRunner(remoteScheduler(repo, seen, { place: false })),
      say: l => lines.push(l),
    })
    assert.deepEqual(r, { ok: false, failed: 'runner' })
    assert.equal(seen.filter(a => a[0] === 'remote-exec').length, 0)
    assert.match(lines.join('\n'), /JOB_DONE_OFFLOAD_UNPLACED kind=salvage-checks/)
  })
})

describe('flake-recheck node --test (auto-merge rerunIsolatedOnMergedTree)', () => {
  it('local disabled: the isolated retry runs remotely (pass recovers, a real failure stays failing)', () => {
    for (const [body, ok] of [
      [PASSING, true],
      [FAILING, false],
    ]) {
      const repo = repoFixture(body)
      const seen = []
      const input = { repoRoot: repo, branch: 'agents/feat', env: stateEnv(), git }
      const place = jobDoneHeavyPlacer(remoteScheduler(repo, seen))
      const offload = { place, say: () => {} }
      const r = rerunIsolatedOnMergedTree(input, ['tests/main.test.mjs'], noLocalSpawn, offload)
      assert.equal(r.kind, ok ? 'passed' : 'failed', JSON.stringify(r))
      // Billed as a kind that a pool short of CPU alone never holds back.
      const pick = seen.find(a => a[0] === 'pick')
      assert.equal(JOB_PROFILES[pick[pick.indexOf('--job') + 1]].cpuFloor, true)
      const exec = seen.find(a => a[0] === 'remote-exec')
      assert.match(
        exec[exec.indexOf('--cmd') + 1],
        /^node '--test' '--test-force-exit' 'tests\/main\.test\.mjs'/,
      )
      if (!ok) assert.match(r.detail, /real-bug|not ok/)
    }
  })

  it('local disabled + no placeable remote: a passing file still fails closed (never recovered)', () => {
    const repo = repoFixture(PASSING)
    const lines = []
    const input = { repoRoot: repo, branch: 'agents/feat', env: stateEnv(), git }
    const offload = {
      place: jobDoneHeavyPlacer(remoteScheduler(repo, [], { place: false })),
      say: l => lines.push(l),
    }
    const r = rerunIsolatedOnMergedTree(input, ['tests/main.test.mjs'], noLocalSpawn, offload)
    assert.equal(r.kind, 'failed')
    assert.match(r.detail, /flake-recheck not run .*failing closed/)
    assert.match(lines.join('\n'), /JOB_DONE_OFFLOAD_UNPLACED kind=flake-recheck/)
  })
})

/** Run `body` (an ES module) as a real process outside the test runner, against the real pool-scheduler. */
function realProcess(body, env) {
  const dir = scratch()
  const driver = join(dir, 'driver.mjs')
  writeFileSync(driver, body)
  return spawnSync(process.execPath, [driver], {
    env: { ...env, KOVO_SSH_BIN: '/bin/false', NODE_TEST_CONTEXT: undefined },
    encoding: 'utf8',
    timeout: 60_000,
  })
}

describe('real process, real pool-scheduler, no placeable remote', () => {
  it('enqueue-autofix manifest regen never runs the generator locally', () => {
    const repo = repoFixture(PASSING)
    const marker = join(repo, 'generator-ran')
    const gen = `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'x')`
    const env = {
      ...stateEnv(),
      KOVO_MANIFEST_REGEN_CMD: JSON.stringify([process.execPath, '-e', gen]),
    }
    const r = realProcess(
      [
        `const m = await import(${JSON.stringify(libUrl('merge-train-manifest-conflict.mts'))})`,
        `const row = m.generatedJsonRegenCommands(process.env).find(x => x.path === 'scripts/kernel-manifest.json')`,
        `const say = line => void process.stderr.write(line + '\\n')`,
        `process.stdout.write(JSON.stringify(m.runGeneratedJsonRegen(row, ${JSON.stringify(repo)}, process.env, say)) + '\\n')`,
      ].join('\n'),
      env,
    )
    assert.equal(r.status, 0, r.stderr)
    const outcome = JSON.parse(r.stdout.trim().split('\n').pop())
    assert.equal(outcome.kind, 'unplaced')
    assert.match(outcome.detail, /not offloaded/)
    assert.equal(existsSync(marker), false, 'the generator ran on the dispatcher host')
    assert.match(r.stderr, /POST_JOB_OFFLOAD host=none .*reason=local_disabled_unplaced/)
  })

  it('job-done salvage (jobDoneHeavyRunner, real scheduler) fails closed instead of running tsc + sim-gate here', () => {
    const repo = repoFixture(PASSING)
    const r = realProcess(
      [
        `const vel = await import(${JSON.stringify(libUrl('kovo-dispatch-velocity.mjs'))})`,
        `const off = await import(${JSON.stringify(libUrl('job-done-offload.mts'))})`,
        `const spy = (c, a) => { throw new Error('local spawn: ' + c + ' ' + a.join(' ')) }`,
        `const sha = (await import('node:child_process')).execFileSync('git', ['-C', ${JSON.stringify(repo)}, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim()`,
        `const v = vel.verifySalvagedCommit({ repoRoot: ${JSON.stringify(repo)}, sha, env: process.env, spawnSync: spy, runHeavy: off.jobDoneHeavyRunner() })`,
        `process.stdout.write(JSON.stringify(v) + '\\n')`,
      ].join('\n'),
      stateEnv(),
    )
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(JSON.parse(r.stdout.trim().split('\n').pop()), { ok: false, failed: 'runner' })
    assert.match(r.stderr, /JOB_DONE_OFFLOAD_UNPLACED kind=salvage-checks/)
  })

  it('job-done flake recheck (default scheduler) fails closed instead of running node --test here', () => {
    const repo = repoFixture(PASSING)
    const r = realProcess(
      [
        `const m = await import(${JSON.stringify(libUrl('kovo-dispatch-auto-merge.mts'))})`,
        `const { spawnSync } = await import('node:child_process')`,
        `const git = (cwd, args) => { const r = spawnSync('git', args, { cwd, encoding: 'utf8' }); return { code: r.status ?? 1, stdout: String(r.stdout).trim() } }`,
        `const input = { repoRoot: ${JSON.stringify(repo)}, branch: 'agents/feat', env: process.env, git }`,
        `const spy = (c, a) => { throw new Error('local spawn: ' + c + ' ' + a.join(' ')) }`,
        `process.stdout.write(JSON.stringify(m.rerunIsolatedOnMergedTree(input, ['tests/main.test.mjs'], spy)) + '\\n')`,
      ].join('\n'),
      stateEnv(),
    )
    assert.equal(r.status, 0, r.stderr)
    const v = JSON.parse(r.stdout.trim().split('\n').pop())
    assert.equal(v.kind, 'failed')
    assert.match(v.detail, /flake-recheck not run/)
    assert.match(r.stderr, /JOB_DONE_OFFLOAD_UNPLACED kind=flake-recheck/)
  })
})

describe('pre-gate oxfmt lock', () => {
  it('2 concurrent real processes holding withPreGateOxfmtLock never overlap (concurrency 1)', async () => {
    const env = stateEnv()
    const log = join(scratch(), 'log.txt')
    const dir = scratch()
    const driver = join(dir, 'lock.mjs')
    writeFileSync(
      driver,
      [
        `const { appendFileSync } = await import('node:fs')`,
        `const m = await import(${JSON.stringify(libUrl('job-done-offload.mts'))})`,
        `m.withPreGateOxfmtLock(() => {`,
        `  appendFileSync(${JSON.stringify(log)}, 'start\\n')`,
        `  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200)`,
        `  appendFileSync(${JSON.stringify(log)}, 'end\\n')`,
        `}, process.env)`,
      ].join('\n'),
    )
    const { spawn } = await import('node:child_process')
    const run = () =>
      new Promise((done, fail) => {
        const p = spawn(process.execPath, [driver], {
          env: { ...env, NODE_TEST_CONTEXT: undefined },
        })
        let err = ''
        p.stderr.on('data', d => (err += d))
        p.on('error', fail)
        p.on('exit', code => (code === 0 ? done() : fail(new Error(`exit ${code}: ${err}`))))
      })
    await Promise.all([run(), run()])
    const { readFileSync } = await import('node:fs')
    assert.deepEqual(readFileSync(log, 'utf8').trim().split('\n'), ['start', 'end', 'start', 'end'])
  })
})
