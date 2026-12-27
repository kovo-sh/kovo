/**
 * `KOVO_POOL_OFF=1` is the only switch that keeps merge-stream.sh and pool-exec.mjs off the compute pool; `CI=true`
 * alone is not one. Real processes over a two-node pool whose remote outranks `local`, with `ssh` / `scp` PATH shims
 * that record each call and fail like an unreachable host.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  gateSaw,
  makeMergeLockRepo,
  mergeStatus,
  REPO_ROOT,
  runChild,
} from './helpers/merge-stream-lock-fixture.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
// @ts-expect-error untyped .mjs CLI module
import { selectFastTestsPoolTarget } from '../scripts/pool-exec.mjs'

const POOL_EXEC = join(REPO_ROOT, 'scripts/pool-exec.mjs')
/** Admits any job, but an idle `w1` outranks it. */
const BUSIER_PROBE = '16.00 16.00 64 268435456 134217728 1 1 1 0'
const POOL_OFF = { KOVO_POOL_OFF: '1', CI: undefined, GITHUB_ACTIONS: undefined }
const CI_ONLY = { KOVO_POOL_OFF: undefined, CI: 'true', GITHUB_ACTIONS: 'true' }

function fixture(t: TestContext) {
  const fx = makeMergeLockRepo(t)
  const dir = join(fx.repo, '..')
  const bin = join(dir, 'bin')
  const log = join(dir, 'ssh-calls')
  mkdirSync(bin)
  for (const cmd of ['ssh', 'scp'])
    writeFileSync(join(bin, cmd), `#!/bin/sh\necho ${cmd} >> '${log}'\nexit 255\n`, { mode: 0o755 })
  Object.assign(fx.env, {
    PATH: `${bin}:${process.env.PATH ?? ''}`,
    KOVO_SSH_BIN: undefined,
    KOVO_SCP_BIN: undefined,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_DAEMON_PORT: '0',
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: ['local', { name: 'w1', host: 'w1.invalid' }] }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: BUSIER_PROBE, w1: IDLE_PROBE }),
    KOVO_GATE_LOCAL_FIRST: '0',
  })
  const contacted = () => {
    const seen = existsSync(log) && readFileSync(log, 'utf8') !== ''
    rmSync(log, { force: true })
    return seen
  }
  return { fx, contacted }
}

test('merge-stream.sh --remote-gate auto: KOVO_POOL_OFF=1 gates here; CI=true alone asks the pool', async t => {
  const { fx, contacted } = fixture(t)
  const argv = [...fx.argv, '--dry-run', '--remote-gate', 'auto']
  const off = await runChild(t, fx, 'bash', argv, POOL_OFF)
  assert.equal(off.code, 0, off.stderr)
  assert.match(off.stderr, /--remote-gate auto -> local \(KOVO_POOL_OFF=1\)/)
  assert.equal(mergeStatus(off.stdout), 'PASS_DRY_RUN', off.stdout)
  assert.notEqual(gateSaw(fx), null, 'the gate ran on this host')
  assert.equal(contacted(), false, 'no worker was contacted')

  const ci = await runChild(t, fx, 'bash', argv, CI_ONLY)
  assert.doesNotMatch(ci.stderr, /auto -> local/)
  assert.equal(contacted(), true, ci.stderr)
})

test('pool-exec.mjs: KOVO_POOL_OFF=1 runs here; CI=true alone places on the pool', async t => {
  const { fx, contacted } = fixture(t)
  const argv = [POOL_EXEC, '--job', 'generic', '--', 'echo', 'ran-here']
  const off = await runChild(t, fx, process.execPath, argv, POOL_OFF)
  assert.equal(off.code, 0, off.stderr)
  assert.match(off.stdout, /ran-here/)
  assert.equal(contacted(), false, 'no worker was contacted')

  const ci = await runChild(t, fx, process.execPath, argv, CI_ONLY)
  assert.equal(contacted(), true, ci.stderr)

  // Live probes: placing the local lease probes `local` only (its admission depends on this host's load).
  const live = { ...POOL_OFF, KOVO_POOL_PROBE_FIXTURE: undefined }
  await runChild(t, fx, process.execPath, argv, live)
  assert.equal(contacted(), false, 'the lease probe opened no ssh')
})

test('selectFastTestsPoolTarget: KOVO_POOL_OFF=1 is pool_off; CI=true alone reads the pool', async () => {
  const deps = { getDaemonStatus: null, loadPoolConfig: () => [], probePool: () => ({ nodes: [] }) }
  const pick = (env: object) => selectFastTestsPoolTarget({ env, deps })
  assert.deepEqual(await pick({ KOVO_POOL_OFF: '1' }), { usePool: false, reason: 'pool_off' })
  assert.notEqual((await pick({ CI: 'true' })).reason, 'pool_off')
})
