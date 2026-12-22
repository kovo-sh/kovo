import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import test, { type TestContext } from 'node:test'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
import { runFuzzGateStep } from '../scripts/lib/kernel-review-fuzz-gate.mts'
import { reviewerPreExitChecklist } from '../scripts/lib/kovo-dispatch-review-commit.mts'

const POOL_TEST = join(import.meta.dirname, '..', 'scripts', 'pool-test.mts')

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pool-offload-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(join(dir, 'ok.test.mjs'), "import test from 'node:test'; test('ok', () => {})\n")
  writeFileSync(
    join(dir, 'bad.test.mjs'),
    "import test from 'node:test'; test('bad', () => { throw new Error('red') })\n",
  )
  return dir
}

function poolTest(args: string[], env: Record<string, string>) {
  // Gate hosts export CI / KOVO_POOL_OFF / KOVO_POOL_REMOTE: each case pins its own routing env.
  const {
    NODE_TEST_CONTEXT: _parent,
    CI: _ci,
    KOVO_POOL_OFF: _off,
    KOVO_POOL_REMOTE: _remote,
    ...base
  } = process.env
  return spawnSync(process.execPath, [POOL_TEST, ...args], {
    encoding: 'utf8',
    env: { ...base, ...env },
    timeout: 60_000,
  })
}

test('pool-test.mts: through pool-exec off a pool node, exact node --test exit code', t => {
  const dir = scratch(t)
  // CI pins pool-exec to `local`; a scratch ledger keeps the lease out of the host state dir.
  const env = {
    CI: '1',
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: ['local'] }),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_STATE_DIR: join(dir, 'state'),
    // Port 0 = no pool daemon: a pool host's live daemon would otherwise place on its real pool, not this fixture.
    KOVO_POOL_DAEMON_PORT: '0',
    // Fixed idle probe: admission never depends on the gate host's live load.
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: IDLE_PROBE }),
  }
  const ok = poolTest([join(dir, 'ok.test.mjs')], env)
  assert.equal(ok.status, 0, ok.stderr)
  const bad = poolTest([join(dir, 'bad.test.mjs')], env)
  assert.equal(bad.status, 1, bad.stderr)
})

test('pool-test.mts: in place on a placed pool node; usage exit 2 without args', t => {
  const dir = scratch(t)
  assert.equal(poolTest([join(dir, 'ok.test.mjs')], { KOVO_POOL_REMOTE: '1' }).status, 0)
  assert.equal(poolTest([join(dir, 'bad.test.mjs')], { KOVO_POOL_REMOTE: '1' }).status, 1)
  const usage = poolTest([], {})
  assert.equal(usage.status, 2)
  assert.match(usage.stderr, /Usage: node scripts\/pool-test\.mts/)
})

/** process.env minus the pool routing switches a gate host exports (`CI`, `KOVO_POOL_OFF` force the local route). */
function hostEnv(): Record<string, string | undefined> {
  const { CI: _ci, KOVO_POOL_OFF: _off, ...rest } = process.env
  return rest
}

const fuzzOpts = (dir: string, env: Record<string, string>, calls: string[]) => ({
  worktree: dir,
  fuzzTest: 'ok.test.mjs',
  env: { ...hostEnv(), KOVO_STATE_DIR: join(dir, 'state'), ...env },
  timeoutMs: 10_000,
  logPath: join(dir, 'fuzz.log'),
  runHere: async () => {
    calls.push('here')
    return { code: 0, output: 'pass' }
  },
  scheduler: () => {
    calls.push('scheduler')
    return {
      status: 0,
      stdout: `${JSON.stringify({ action: 'wait', reason: 'no_remote' })}\n`,
      stderr: '',
    }
  },
  say: (line: string) => void calls.push(line),
})

test('fuzz gate: local enabled runs through the loop runner (here), never the scheduler', async t => {
  const dir = scratch(t)
  const calls: string[] = []
  const step = await runFuzzGateStep(
    fuzzOpts(dir, { KOVO_COMPUTE_POOL: JSON.stringify({ nodes: ['local'] }) }, calls),
  )
  assert.deepEqual(step, { kind: 'ran', where: 'here', run: { code: 0, output: 'pass' } })
  assert.ok(!calls.includes('scheduler'))
  assert.ok(calls.some(l => /POST_JOB_OFFLOAD host=local .*reason=local_enabled/.test(l)))
})

test('fuzz gate: a local run holds the host-wide post-job lock until runHere settles', async t => {
  const dir = scratch(t)
  const lock = join(dir, 'state', 'locks', 'post-job-kernel-review-fuzz.lock')
  const calls: string[] = []
  const opts = fuzzOpts(dir, { KOVO_COMPUTE_POOL: JSON.stringify({ nodes: ['local'] }) }, calls)
  let heldDuringRun = false
  const step = await runFuzzGateStep({
    ...opts,
    runHere: async () => {
      await delay(5)
      heldDuringRun = existsSync(lock)
      return { code: 0, output: 'pass' }
    },
  })
  assert.equal(step.kind, 'ran')
  assert.equal(heldDuringRun, true, 'runHere ran after the post-job lock was released')
  assert.equal(existsSync(lock), false, 'lock released once runHere settled')
})

test('fuzz gate: two concurrent local loops never run the fuzz test at the same time', async t => {
  const dir = scratch(t)
  let active = 0
  let peak = 0
  const step = (calls: string[]) => {
    const opts = fuzzOpts(dir, { KOVO_COMPUTE_POOL: JSON.stringify({ nodes: ['local'] }) }, calls)
    return runFuzzGateStep({
      ...opts,
      runHere: async () => {
        active += 1
        peak = Math.max(peak, active)
        await delay(100)
        active -= 1
        return { code: 0, output: 'pass' }
      },
    })
  }
  const [a, b] = await Promise.all([step([]), step([])])
  assert.equal(a.kind, 'ran')
  assert.equal(b.kind, 'ran')
  assert.equal(peak, 1, 'both loops ran node --test <fuzz> concurrently')
})

test('fuzz gate: local disabled never runs on the devbox; an unplaced pick is no verdict', async t => {
  const dir = scratch(t)
  const git = (...args: string[]) =>
    assert.equal(spawnSync('git', args, { cwd: dir, encoding: 'utf8' }).status, 0)
  git('init', '-q')
  git('add', '-A')
  git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'init')
  const calls: string[] = []
  const pool = { nodes: [{ name: 'local', disabled: true }, 'kovo-worker-1'] }
  const step = await runFuzzGateStep(
    fuzzOpts(dir, { KOVO_COMPUTE_POOL: JSON.stringify(pool) }, calls),
  )
  assert.equal(step.kind, 'no-verdict')
  assert.match(step.kind === 'no-verdict' ? step.detail : '', /not placed: pick: no_remote/)
  assert.ok(calls.includes('scheduler'))
  assert.ok(!calls.includes('here'))
})

const LOOP_MODULE: string = '../scripts/kernel-review-loop.mjs'

test('session prompts route repo test suites through pool-test, never bare node --test', async () => {
  const { buildAuthorPrompt } = (await import(LOOP_MODULE)) as {
    buildAuthorPrompt: (o: { base: string; round: number; fuzzTest: string }) => string
  }
  const checklist = reviewerPreExitChecklist('main').join('\n')
  assert.match(checklist, /`node scripts\/pool-test\.mts [^`]*tests\/kernel-parity-pin\.test\.ts/)
  assert.doesNotMatch(checklist, /`node --test /)
  const author = buildAuthorPrompt({ base: 'main', round: 1, fuzzTest: 'tests/fuzz.test.ts' })
  assert.match(author, /`node scripts\/pool-test\.mts tests\/fuzz\.test\.ts`/)
  assert.doesNotMatch(author, /`node --test /)
})
