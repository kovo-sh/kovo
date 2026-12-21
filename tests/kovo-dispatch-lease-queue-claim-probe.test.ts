/**
 * After-branch waiter claim probe (QA 1b5ccd802 item 7): `streamLiveWork` judges the stream's repair claim through the
 * read-only `/proc/locks` probe and never takes or releases the claim flock, so a real repair claiming with wait=0 is
 * never refused by a waiter's probe. A `flock` PATH shim logs every lock attempt; the probe must make none.
 * Hermetic: tmpdir state, real flock(1), zero network (<5s).
 */
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { spawnSync } from 'node:child_process'
import { staleTipHolder, streamLiveWork } from '../scripts/lib/kovo-dispatch-lease-queue.mts'
import { bootIdentity, ownerAlive } from '../scripts/lib/boot-safe-lock.mts'
import { repairClaimPath } from '../scripts/lib/kovo-dispatch-repair-claim.mts'

const { acquireQueueLock } = (await import('../scripts/lib/merge-train-queue.mjs')) as {
  acquireQueueLock(p: string, w: number): { release(): void } | null
}

const root = mkdtempSync(join(tmpdir(), 'kovo-claim-probe-'))
after(() => rmSync(root, { recursive: true, force: true }))
const realFlock = spawnSync('sh', ['-c', 'command -v flock'], { encoding: 'utf8' }).stdout.trim()
const shimDir = join(root, 'bin')
const shimLog = join(root, 'flock.log')

function installShim(): () => void {
  spawnSync('mkdir', ['-p', shimDir])
  const shim = join(shimDir, 'flock')
  writeFileSync(shim, `#!/bin/sh\necho "$*" >> '${shimLog}'\nexec '${realFlock}' "$@"\n`)
  chmodSync(shim, 0o755)
  const prev = process.env.PATH
  process.env.PATH = `${shimDir}:${prev ?? ''}`
  return () => {
    process.env.PATH = prev
  }
}
const flockCalls = () => (existsSync(shimLog) ? readFileSync(shimLog, 'utf8').trim() : '')

describe('streamLiveWork claim probe: read-only, never takes the repair claim', () => {
  it('reports a held claim with its owner and leaves the claim untouched; a free claim is never taken', async () => {
    const env = { ...process.env, KOVO_STATE_DIR: join(root, 'state') }
    const stateDir = join(root, 'state')
    const stream = 'producer'
    const path = repairClaimPath(stream, env)
    const o = { stateDir, env, nodeId: null, onUndecodable: () => {} }

    const repair = acquireQueueLock(path, 0)
    assert.ok(repair, 'the repair takes its claim')
    const ownerBefore = readFileSync(`${path}.owner`, 'utf8')
    const restore = installShim()
    try {
      assert.deepEqual(await streamLiveWork(stream, o), {
        kind: 'claim-held',
        pid: String(process.pid),
      })
      assert.equal(flockCalls(), '', 'the probe never attempts the claim flock')
      assert.equal(readFileSync(`${path}.owner`, 'utf8'), ownerBefore, 'owner sidecar untouched')

      repair.release()
      assert.deepEqual(await streamLiveWork(stream, o), { kind: 'none' })
      assert.equal(flockCalls(), '', 'a free claim is probed, never taken and released')
      assert.equal(existsSync(`${path}.owner`), false, 'the probe never writes an owner sidecar')
    } finally {
      restore()
      repair.release()
    }
    const again = acquireQueueLock(path, 0)
    assert.ok(again, 'a real repair still claims with wait=0')
    again.release()
  })
})

describe('staleTipHolder: the last holder is judged by its boot-safe owner identity', () => {
  const env = { ...process.env, KOVO_STATE_DIR: join(root, 'holder-state') }
  const probe = (pid: number) => ownerAlive(pid, null)
  const holderAt = (stream: string, text: string) => {
    const path = repairClaimPath(stream, env)
    spawnSync('mkdir', ['-p', join(path, '..')])
    writeFileSync(`${path}.holder`, text)
  }

  it('a live PID recorded under a foreign boot identity reads as dead (PID reuse)', async () => {
    const owner = { host: hostname(), bootId: 'boot-before-power-cut', pidStart: null }
    holderAt('reused', `pid=${process.pid}\nowner=${JSON.stringify(owner)}\n`)
    assert.deepEqual(await staleTipHolder('reused', env, probe), {
      kind: 'dead',
      pid: process.pid,
    })
  })

  it('a live same-boot owner and a legacy pid-only record both read as alive', async () => {
    holderAt('same', `pid=${process.pid}\nowner=${JSON.stringify(bootIdentity(process.pid))}\n`)
    holderAt('legacy', `pid=${process.pid}\n`)
    for (const stream of ['same', 'legacy'])
      assert.deepEqual(await staleTipHolder(stream, env, probe), {
        kind: 'alive',
        pid: process.pid,
      })
    assert.deepEqual(await staleTipHolder('absent', env, probe), { kind: 'unrecorded' })
  })
})
