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
import { hostname, tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import {
  REPAIR_NO_LANDING_DETAIL,
  acquireRepairClaim,
  awaitRepairOwnedLanding,
  repairClaimPath,
} from '../scripts/lib/kovo-dispatch-repair-claim.mts'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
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

  it('a holder record naming a reused live pid from another boot is owner-done', async () => {
    const stream = 'probe-reused'
    const { root, env, lock } = setup(stream)
    writeFileSync(lock, '')
    const owner = { host: hostname(), bootId: 'boot-before-power-cut', pidStart: null }
    writeFileSync(`${lock}.holder`, `pid=${process.pid}\nowner=${JSON.stringify(owner)}\n`)
    const r = await awaitRepairOwnedLanding(
      'n4',
      { stream, branch: 'agents/probe-reused' },
      waitDeps(env, root, []),
    )
    assert.equal(r.detail, REPAIR_NO_LANDING_DETAIL)
  })

  it('a live same-boot owner (or a legacy pid-only record) with a free flock keeps waiting', async () => {
    for (const [i, owner] of [bootIdentity(process.pid), null].entries()) {
      const stream = `probe-live-${i}`
      const { root, env, lock } = setup(stream)
      writeFileSync(lock, '')
      const rec = owner ? `owner=${JSON.stringify(owner)}\n` : ''
      writeFileSync(`${lock}.holder`, `pid=${process.pid}\n${rec}`)
      const lines: string[] = []
      const r = await awaitRepairOwnedLanding(
        `n5-${i}`,
        { stream, branch: `agents/${stream}` },
        waitDeps(env, root, lines),
      )
      assert.equal(r.status, 'failed')
      assert.notEqual(r.detail, REPAIR_NO_LANDING_DETAIL, lines.join('\n'))
    }
  })

  it('a live owner releasing between passes (release -> re-take handoff) keeps the waiter waiting', async () => {
    const stream = 'probe-release'
    const { root, env, lock } = setup(stream)
    const claim = acquireRepairClaim(stream, { env })
    assert.ok(claim)
    const text = readFileSync(`${lock}.holder`, 'utf8')
    assert.match(text, new RegExp(`^pid=${process.pid}$`, 'm'))
    const owner = JSON.parse(/^owner=(.*)$/m.exec(text)?.[1] ?? 'null')
    assert.deepEqual(owner, bootIdentity(process.pid))
    // e.g. the orphan sweep releases before spawning the dispatch that re-takes the claim
    claim.release()
    assert.equal(
      readFileSync(`${lock}.holder`, 'utf8'),
      text,
      'release keeps the last-holder record',
    )
    const lines: string[] = []
    const r = await awaitRepairOwnedLanding(
      'n6',
      { stream, branch: 'agents/probe-release' },
      waitDeps(env, root, lines),
    )
    assert.equal(r.status, 'failed')
    assert.notEqual(r.detail, REPAIR_NO_LANDING_DETAIL, lines.join('\n'))
    assert.ok(
      lines.some(l => l.includes('released by live owner')),
      lines.join('\n'),
    )
  })

  it('a free claim with no holder record is inconclusive (never REPAIR_NO_LANDING)', async () => {
    const stream = 'probe-norecord'
    const { root, env, lock } = setup(stream)
    writeFileSync(lock, '')
    const r = await awaitRepairOwnedLanding(
      'n7',
      { stream, branch: 'agents/probe-norecord' },
      waitDeps(env, root, []),
    )
    assert.equal(r.status, 'failed')
    assert.notEqual(r.detail, REPAIR_NO_LANDING_DETAIL)
  })
})
