/**
 * Merge-train queue lock hand-off by explicit lease token (QA bug hunt a51aed10e), real processes: a node holder takes
 * `<state>/merge-queue.lock` through the shared primitive (merge-train-queue.mjs `acquireQueueLock`, as
 * merge-queue-daemon does) and spawns the REAL merge-stream.sh as its own child. The child enters the holder's queue
 * lock only through `queueLockTokenEnv(lease)`; ancestry alone or a forged nonce make it contend (LOCK_TIMEOUT), and
 * the lease never leaks into the gate.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  gateSaw,
  LOCK_LIB,
  makeMergeLockRepo,
  type MergeLockRepo,
  mergeStatus,
  REPO_ROOT,
  runChild,
} from './helpers/merge-stream-lock-fixture.ts'

const QUEUE_MODULE = pathToFileURL(join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs')).href

/** Holder process: owns the queue lock, runs merge-stream.sh as its child (lease per `mode`), reports both sides. */
const HOLDER = `
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
const { acquireQueueLock } = await import(${JSON.stringify(QUEUE_MODULE)})
const { queueLockTokenEnv } = await import(${JSON.stringify(pathToFileURL(LOCK_LIB).href)})
const [lockPath, mode, ...argv] = process.argv.slice(1)
const held = acquireQueueLock(lockPath, 0)
if (!held) throw new Error('queue lock busy')
const env = { ...process.env }
if (mode === 'token') Object.assign(env, queueLockTokenEnv(held.lease))
if (mode === 'forged') env.KOVO_QUEUE_LOCK_TOKEN = JSON.stringify({ ...held.lease, nonce: 'forged-nonce' })
const owner = () => readFileSync(lockPath + '.owner', 'utf8')
const before = owner()
const r = spawnSync('bash', argv, { env, encoding: 'utf8' })
const ownerKept = owner() === before
held.release()
console.log(JSON.stringify({ pid: process.pid, code: r.status, stdout: r.stdout, stderr: r.stderr, ownerKept }))
`

type HolderOut = { pid: number; code: number; stdout: string; stderr: string; ownerKept: boolean }

/** The fixture's merge-stream argv with a gate that records its queue lease env and whether the flock is held. */
function queueArgv(fx: MergeLockRepo, lockPath: string): string[] {
  const gate =
    `if flock -n '${lockPath}' true; then s=free; else s=held; fi; ` +
    `printf '%s %s' "\${KOVO_QUEUE_LOCK_TOKEN:-none}" "$s" > '${fx.gateMark}'`
  return [...fx.argv.slice(0, -1), gate]
}

async function runHolder(t: TestContext, mode: 'none' | 'token' | 'forged') {
  const fx = makeMergeLockRepo(t)
  const lockPath = join(fx.env.KOVO_GATE_STATE_DIR!, 'merge-queue.lock')
  const args = ['--input-type=module', '-e', HOLDER, lockPath, mode, ...queueArgv(fx, lockPath)]
  const run = await runChild(t, fx, process.execPath, args)
  assert.equal(run.code, 0, `holder failed: ${run.stderr}`)
  return { fx, out: JSON.parse(run.stdout) as HolderOut }
}

describe('merge-train queue lock hand-off by explicit lease token', { concurrency: true }, () => {
  test(
    "a child WITHOUT the token cannot enter its parent's queue lock: LOCK_TIMEOUT, gate never runs",
    { timeout: 5000 },
    async t => {
      const { fx, out } = await runHolder(t, 'none')
      assert.equal(out.code, 1, out.stderr)
      assert.equal(mergeStatus(out.stdout), 'LOCK_TIMEOUT')
      assert.match(out.stdout, /merge-train queue lock \S+merge-queue\.lock not acquired/)
      assert.doesNotMatch(out.stderr, /inherited/)
      assert.equal(gateSaw(fx), null, 'the gate never ran inside the parent-held queue lock')
      assert.equal(fx.mainSha(), fx.baseSha)
      assert.ok(out.ownerKept, "the holder's owner record is untouched")
    },
  )

  test(
    'a child WITH the token enters the lock, lands, never leaks the lease into the gate',
    { timeout: 5000 },
    async t => {
      const { fx, out } = await runHolder(t, 'token')
      assert.equal(out.code, 0, out.stderr)
      assert.equal(mergeStatus(out.stdout), 'PASS')
      assert.match(
        out.stderr,
        new RegExp(`queue lock \\S+ inherited from its holder pid ${out.pid} \\(explicit lease\\)`),
      )
      assert.equal(
        gateSaw(fx),
        'none held',
        'gate ran under the held lock without the lease in its env',
      )
      assert.notEqual(fx.mainSha(), fx.baseSha)
      assert.ok(out.ownerKept, 'an inherited queue lock is left to its holder')
    },
  )

  test(
    'a forged nonce is rejected: the child contends like any other caller',
    { timeout: 5000 },
    async t => {
      const { fx, out } = await runHolder(t, 'forged')
      assert.equal(out.code, 1, out.stderr)
      assert.equal(mergeStatus(out.stdout), 'LOCK_TIMEOUT')
      assert.match(out.stderr, /queue lock lease rejected \(lease does not name the live owner\)/)
      assert.equal(gateSaw(fx), null)
      assert.equal(fx.mainSha(), fx.baseSha)
    },
  )
})
