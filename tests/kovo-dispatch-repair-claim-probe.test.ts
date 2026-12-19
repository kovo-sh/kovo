/**
 * QA bug-hunt b6536c6c8 (P2): the repair-owned waiter's passive owner probe took the real claim flock (wait=0), so an
 * owner re-claiming between passes in that window was refused (REPAIR_SKIPPED_OWNED). The probe now reads the kernel
 * lock table and never takes or even opens the claim lock. Real `flock(1)` holders, real lock files.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import {
  REPAIR_NO_LANDING_DETAIL,
  acquireRepairClaim,
  awaitRepairOwnedLanding,
  repairClaimPath,
} from '../scripts/lib/kovo-dispatch-repair-claim.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))

function setup(stream: string) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kd-repair-probe-')))
  roots.push(root)
  const env = { ...process.env, KOVO_STATE_DIR: join(root, 'state') }
  const lock = repairClaimPath(stream, env)
  mkdirSync(dirname(lock), { recursive: true })
  return { root, env, lock }
}

/** A pid whose process has already exited. */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  })
  return Number(r.stdout)
}

/** Clock that jumps 1s per read: the wait loop reaches its 5s deadline in a few polls without real sleeping. */
function waitDeps(env: Record<string, string | undefined>, root: string, lines: string[]) {
  let t = 0
  return {
    repoRoot: root,
    env,
    say: (l: string) => lines.push(l),
    now: () => (t += 1000),
    sleep: async () => {},
    lockTimeoutMs: 5000,
    lockPollMs: 1,
  }
}

/** True once the kernel lock table shows a flock on `path`'s inode. */
function flockVisible(path: string): boolean {
  const ino = String(statSync(path).ino)
  return readFileSync('/proc/locks', 'utf8')
    .split('\n')
    .some(l => l.includes(' FLOCK ') && l.trim().split(/\s+/)[5]?.split(':')[2] === ino)
}

describe('repair-owned waiter probe is read-only', () => {
  it('never opens the claim lock: an unopenable lock path still resolves an ended owner', async () => {
    const stream = 'probe-readonly'
    const { root, env, lock } = setup(stream)
    // A directory at the lock path: any open-for-flock fails (EISDIR) even as root; a read-only probe is unaffected.
    mkdirSync(lock)
    writeFileSync(`${lock}.holder`, `pid=${deadPid()}\n`)
    const lines: string[] = []
    const r = await awaitRepairOwnedLanding(
      'n1',
      { stream, branch: 'agents/probe-readonly' },
      waitDeps(env, root, lines),
    )
    assert.deepEqual(
      r,
      { status: 'failed', exit: 1, detail: REPAIR_NO_LANDING_DETAIL },
      lines.join('\n'),
    )
  })

  it('a live flock holder keeps the owner pending even when the holder record names an ended pid', async t => {
    const stream = 'probe-held'
    const { root, env, lock } = setup(stream)
    writeFileSync(lock, '')
    writeFileSync(`${lock}.holder`, `pid=${deadPid()}\n`)
    // The owner: a real flock(1) holder whose process group the helper kills in `t.after`.
    let exited = false
    void spawnAsync(
      t,
      'flock',
      ['-n', lock, process.execPath, '-e', 'setInterval(() => {}, 1000)'],
      {
        cwd: root,
        signal: t.signal,
      },
    ).then(() => (exited = true))
    while (!flockVisible(lock)) {
      assert.equal(exited, false, 'flock holder exited early')
      await delay(10)
    }
    const lines: string[] = []
    const r = await awaitRepairOwnedLanding(
      'n2',
      { stream, branch: 'agents/probe-held' },
      waitDeps(env, root, lines),
    )
    assert.equal(r.status, 'failed')
    assert.notEqual(r.detail, REPAIR_NO_LANDING_DETAIL, 'a held claim is never "owner ended"')
    // The waiter's probes never took the claim: the live owner still holds it, so this process is refused.
    assert.equal(acquireRepairClaim(stream, { env }), null)
  })

  it('an unheld claim whose recorded holder ended is owner-done', async () => {
    const stream = 'probe-free'
    const { root, env, lock } = setup(stream)
    writeFileSync(lock, '')
    writeFileSync(`${lock}.holder`, `pid=${deadPid()}\n`)
    const r = await awaitRepairOwnedLanding(
      'n3',
      { stream, branch: 'agents/probe-free' },
      waitDeps(env, root, []),
    )
    assert.equal(r.detail, REPAIR_NO_LANDING_DETAIL)
  })
})
