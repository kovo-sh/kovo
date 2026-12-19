/**
 * `defaultFastLaneDeps().lockOwnerPid` reads `<lock>.owner` once: a `release()` that unlinks the marker between an
 * exists check and the read is "no owner", never an ENOENT thrown out of the fast lane. Simulated by making
 * `existsSync` claim the (already unlinked) marker still exists, exactly the losing interleaving on main.
 */
import assert from 'node:assert/strict'
import fs, { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { defaultFastLaneDeps } from '../scripts/lib/merge-train-stall.mts'

function deps(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lock-owner-race-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const lockPath = join(dir, 'consumer.lock')
  const d = defaultFastLaneDeps(
    { repo: dir, base: 'main', remoteGate: 'none', push: null },
    {
      ...{ lockPath, redLock: join(dir, 'red.lock'), stateDir: dir },
      ...{ acquireQueueLock: () => null, log: () => {}, persist: () => {} },
    },
  )
  return { d, owner: `${lockPath}.owner` }
}

test('lockOwnerPid: marker released between exists and read is absent, not a throw', t => {
  const { d, owner } = deps(t)
  const realExists = fs.existsSync
  fs.existsSync = ((p: fs.PathLike) => p === owner || realExists(p)) as typeof fs.existsSync
  syncBuiltinESMExports()
  t.after(() => {
    fs.existsSync = realExists
    syncBuiltinESMExports()
  })
  assert.equal(d.lockOwnerPid(), null)
})

test('lockOwnerPid: a present marker yields its pid; a non-ENOENT read error still throws', t => {
  const { d, owner } = deps(t)
  writeFileSync(owner, 'pid=4242\n')
  assert.equal(d.lockOwnerPid(), 4242)
  rmSync(owner)
  mkdirSync(owner)
  assert.throws(() => d.lockOwnerPid(), /EISDIR/)
})
