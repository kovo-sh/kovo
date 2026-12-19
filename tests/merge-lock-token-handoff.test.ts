/**
 * Merge-lock hand-off by explicit lease token (QA shift-left f11287cc3), two real processes: a node holder takes the
 * repo merge lock (`withMergeLock`) and spawns the REAL merge-stream.sh as its own child. Ownership passes only
 * through `mergeLockTokenEnv(lease)`; ancestry, a forged nonce, or a dead holder's lease never confer it.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, realpathSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  gateSaw,
  LOCK_LIB,
  makeMergeLockRepo,
  type MergeLockRepo,
  mergeStatus,
  runChild,
} from './helpers/merge-stream-lock-fixture.ts'

const { withoutMergeLockLease } = (await import(pathToFileURL(LOCK_LIB).href)) as {
  withoutMergeLockLease(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv
}

/** Holder process: owns the lock, runs merge-stream.sh as its child (lease per `mode`), reports both sides. */
const HOLDER = `
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
const { mergeLockTokenEnv, withMergeLock } = await import(${JSON.stringify(pathToFileURL(LOCK_LIB).href)})
const [lockDir, mode, ...argv] = process.argv.slice(1)
const owner = () => readFileSync(join(lockDir, 'owner.json'), 'utf8')
const out = await withMergeLock(lockDir, async lease => {
  const env = { ...process.env }
  if (mode === 'token') Object.assign(env, mergeLockTokenEnv(lease))
  if (mode === 'forged') env.KOVO_MERGE_LOCK_TOKEN = JSON.stringify({ ...lease, nonce: 'forged-nonce' })
  const before = owner()
  const r = spawnSync('bash', argv, { env, encoding: 'utf8' })
  return { pid: process.pid, code: r.status, stdout: r.stdout, stderr: r.stderr, ownerKept: owner() === before }
})
console.log(JSON.stringify(out))
`

type HolderOut = { pid: number; code: number; stdout: string; stderr: string; ownerKept: boolean }

async function runHolder(t: TestContext, fx: MergeLockRepo, mode: 'none' | 'token' | 'forged') {
  const args = ['--input-type=module', '-e', HOLDER, fx.lockDir, mode, ...fx.argv]
  const run = await runChild(t, fx, process.execPath, args)
  assert.equal(run.code, 0, `holder failed: ${run.stderr}`)
  return JSON.parse(run.stdout) as HolderOut
}

describe('merge lock hand-off by explicit lease token', { concurrency: true }, () => {
  test(
    'a child WITHOUT the lease waits as a contender; base and lock untouched',
    { timeout: 5000 },
    async t => {
      const fx = makeMergeLockRepo(t)
      const out = await runHolder(t, fx, 'none')
      assert.equal(out.code, 1, out.stderr)
      assert.equal(mergeStatus(out.stdout), 'LOCK_TIMEOUT')
      assert.match(out.stderr, new RegExp(`waiting for merge lock .*held by pid ${out.pid}`))
      assert.equal(gateSaw(fx), null, 'gate never ran')
      assert.equal(fx.mainSha(), fx.baseSha)
      assert.equal(out.ownerKept, true)
      assert.equal(existsSync(fx.lockDir), false, 'holder released its own lock on exit')
    },
  )

  test('a child with a FORGED nonce is rejected and waits', { timeout: 5000 }, async t => {
    const fx = makeMergeLockRepo(t)
    const out = await runHolder(t, fx, 'forged')
    assert.equal(mergeStatus(out.stdout), 'LOCK_TIMEOUT', out.stderr)
    assert.match(out.stderr, /merge lock lease rejected \(lease does not name the live owner\)/)
    assert.equal(gateSaw(fx), null)
    assert.equal(fx.mainSha(), fx.baseSha)
  })

  test(
    'a child GIVEN the lease enters, never releases it, and never leaks it to the gate',
    { timeout: 5000 },
    async t => {
      const fx = makeMergeLockRepo(t)
      const out = await runHolder(t, fx, 'token')
      assert.equal(out.code, 0, out.stderr)
      assert.equal(mergeStatus(out.stdout), 'PASS')
      assert.match(
        out.stderr,
        new RegExp(`inherited from its holder pid ${out.pid} \\(explicit lease\\)`),
      )
      assert.doesNotMatch(out.stderr, /waiting for merge lock/)
      assert.equal(gateSaw(fx), 'none', 'lease consumed at startup: gate subprocesses never see it')
      assert.notEqual(fx.mainSha(), fx.baseSha, 'landed')
      assert.equal(
        out.ownerKept,
        true,
        'the inheriting child never released or rewrote the holder’s lock',
      )
    },
  )

  test(
    'a dead holder’s lock is taken over even when its stale lease is presented',
    { timeout: 5000 },
    async t => {
      const fx = makeMergeLockRepo(t)
      const deadPid = 2147483647
      assert.throws(() => process.kill(deadPid, 0), { code: 'ESRCH' })
      mkdirSync(fx.lockDir, { recursive: true })
      const owner = {
        pid: deadPid,
        host: hostname(),
        at: new Date().toISOString(),
        nonce: 'dead-nonce',
      }
      writeFileSync(join(fx.lockDir, 'owner.json'), JSON.stringify(owner))
      const lease = JSON.stringify({
        lockDir: realpathSync(fx.lockDir),
        pid: deadPid,
        nonce: owner.nonce,
      })
      const out = await runChild(t, fx, 'bash', fx.argv, { KOVO_MERGE_LOCK_TOKEN: lease })
      assert.equal(out.code, 0, out.stderr)
      assert.equal(mergeStatus(out.stdout), 'PASS')
      assert.match(out.stderr, /merge lock lease rejected/)
      assert.match(
        out.stderr,
        new RegExp(`reclaiming orphaned merge lock .*owner pid ${deadPid} gone`),
      )
      assert.notEqual(fx.mainSha(), fx.baseSha)
      assert.equal(existsSync(fx.lockDir), false, 'reclaimed lock released by its new owner')
    },
  )

  test('fan-out spawners strip their own lease from child envs without mutating the caller', () => {
    const env = { KOVO_MERGE_LOCK_TOKEN: '{"nonce":"x"}', KEEP: '1' }
    assert.deepEqual(withoutMergeLockLease(env), { KEEP: '1' })
    assert.equal(env.KOVO_MERGE_LOCK_TOKEN, '{"nonce":"x"}')
  })
})
