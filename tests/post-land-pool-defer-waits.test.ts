/**
 * A busy pool makes post-land pool runs wait, never error: `poolRemoteRun` re-picks on a scheduler `wait` (doubling
 * pause, one `POOL_PICK_WAITING` line per minute waited) until the job's required `deadlineMs`, and only then returns
 * `defer`; a `place` naming `local` stays a transport `error`. Injected scheduler + clock (no child, no real sleep).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { closeExit } from '../scripts/lib/merge-infra-verdict.mts'
import {
  type PoolRemoteJob,
  type VerifierPool,
  poolRemoteRun,
} from '../scripts/lib/post-land-pool-verifier.mts'

const MIN_MS = 60_000
const child = (stdout: string, stderr = '') => ({ exit: closeExit(0, null, ''), stdout, stderr })
const WAIT = JSON.stringify({ action: 'wait', reason: 'pool_saturated' })
const place = (node: string) => JSON.stringify({ action: 'place', node, host: node, leaseId: null })

/** A pool whose picks answer `picks` in order (the last repeats) over a clock only `sleep` advances. */
function fakePool(picks: readonly string[]) {
  let t = 1_000_000
  const calls: string[][] = []
  const sleeps: number[] = []
  const pool: VerifierPool = {
    scheduler: async args => {
      calls.push([...args])
      if (args[0] === 'pick') {
        const n = calls.filter(a => a[0] === 'pick').length
        return child(picks[Math.min(n, picks.length) - 1]!)
      }
      const cmd = args[args.indexOf('--cmd') + 1]!
      const nonce = /KOVO_POST_LAND_VERIFY_RESULT ([0-9a-f]{16})/.exec(cmd)![1]
      return child('{"ok":true}', `KOVO_POST_LAND_VERIFY_RESULT ${nonce} rc=0\n`)
    },
    schedulerSync: () => ({ stdout: JSON.stringify({ released: true }) }),
    env: {},
    now: () => t,
    sleep: async ms => {
      sleeps.push(ms)
      t += ms
    },
  }
  return { pool, calls, sleeps, start: t }
}

const job = (deadlineMs: number): PoolRemoteJob => ({
  cmd: () => 'true',
  jobName: 'defer-waits',
  sha: 'a'.repeat(40),
  tag: 'DEFER_WAITS_TEST',
  deadlineMs,
})

function captureStderr(t: TestContext): string[] {
  const lines: string[] = []
  t.mock.method(process.stderr, 'write', (chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  })
  return lines
}

test('wait, wait, place: the re-pick places the job and it runs', async t => {
  captureStderr(t)
  const f = fakePool([WAIT, WAIT, place('node-a')])
  const run = await poolRemoteRun('/repo', f.pool, job(f.start + 30 * MIN_MS))
  assert.equal(run.kind, 'ran')
  assert.equal(run.kind === 'ran' && run.node, 'node-a')
  const picks = f.calls.filter(a => a[0] === 'pick')
  assert.equal(picks.length, 3)
  for (const p of picks)
    assert.deepEqual(p.slice(0, 5), ['pick', '--job', 'worker-gate', '--exclude-node', 'local'])
  assert.deepEqual(f.sleeps, [1_000, 2_000], 'doubling backoff between re-picks')
  assert.equal(f.calls.filter(a => a[0] === 'remote-exec').length, 1)
})

test('wait until the deadline: defer, never past the deadline, one POOL_PICK_WAITING line per minute', async t => {
  const err = captureStderr(t)
  const f = fakePool([WAIT])
  const deadline = f.start + 5 * MIN_MS
  const run = await poolRemoteRun('/repo', f.pool, job(deadline))
  assert.deepEqual(run, { kind: 'defer', reason: 'pick_wait:pool_saturated' })
  assert.equal(
    f.start + f.sleeps.reduce((a, b) => a + b, 0),
    deadline,
    'the last pause stops at the deadline',
  )
  assert.ok(
    f.sleeps.every(ms => ms > 0 && ms <= MIN_MS),
    f.sleeps.join(','),
  )
  assert.ok(!f.calls.some(a => a[0] === 'remote-exec'), 'nothing ran')
  const waiting = err
    .join('')
    .split('\n')
    .filter(l => l.includes('POOL_PICK_WAITING'))
  assert.deepEqual(
    waiting.map(l => l.replace(/^\[pool-remote-run\] /, '')),
    [63, 123, 183, 243].map(s => `POOL_PICK_WAITING node=- reason=pool_saturated waited=${s}`),
  )
})

test('a deadline already reached defers on the first wait without sleeping', async t => {
  captureStderr(t)
  const f = fakePool([WAIT])
  const run = await poolRemoteRun('/repo', f.pool, job(f.start))
  assert.deepEqual(run, { kind: 'defer', reason: 'pick_wait:pool_saturated' })
  assert.deepEqual(f.sleeps, [])
})

test('a place naming `local` is a transport error, as before (no wait, no run)', async t => {
  captureStderr(t)
  const f = fakePool([place('local')])
  const run = await poolRemoteRun('/repo', f.pool, job(f.start + 30 * MIN_MS))
  assert.equal(run.kind, 'error')
  assert.match(run.kind === 'error' ? run.detail : '', /^pick returned no remote placement/)
  assert.deepEqual(f.sleeps, [])
  assert.ok(!f.calls.some(a => a[0] === 'remote-exec'))
})
