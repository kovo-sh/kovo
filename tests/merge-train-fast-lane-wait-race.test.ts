/**
 * `readFastLaneWait` reads the marker once: a fast lane clearing it between an exists check and the read is "no
 * wait", never an ENOENT thrown out of `drainRollingTrain`. Simulated by making `existsSync` claim the (already
 * unlinked) marker still exists, exactly the losing interleaving on main.
 */
import assert from 'node:assert/strict'
import fs, { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  fastLaneWaitPath,
  readFastLaneWait,
  writeFastLaneWait,
} from '../scripts/lib/merge-train-fast-lane-wait.mts'

function stateDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fast-lane-wait-race-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('readFastLaneWait: marker deleted between exists and read is absent, not a throw', t => {
  const dir = stateDir(t)
  const marker = fastLaneWaitPath(dir)
  const realExists = fs.existsSync
  fs.existsSync = ((p: fs.PathLike) => p === marker || realExists(p)) as typeof fs.existsSync
  syncBuiltinESMExports()
  t.after(() => {
    fs.existsSync = realExists
    syncBuiltinESMExports()
  })
  assert.equal(
    readFastLaneWait(dir, () => true),
    null,
  )
})

test('readFastLaneWait: a live marker is read; a non-ENOENT read error still throws', t => {
  const dir = stateDir(t)
  writeFastLaneWait(dir, { since: 'now', branches: ['agents/x'], holderPid: 7 })
  assert.equal(readFastLaneWait(dir, () => true)?.holderPid, 7)
  rmSync(fastLaneWaitPath(dir))
  mkdirSync(fastLaneWaitPath(dir))
  assert.throws(() => readFastLaneWait(dir, () => true), /EISDIR/)
})
