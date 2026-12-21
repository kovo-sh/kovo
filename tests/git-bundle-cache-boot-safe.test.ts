/**
 * git-bundle-cache boot-safe ownership (structural PID-liveness S2): the single-flight `<key>.lock` and the orphan
 * `<key>.bundle.tmp.<ownerTag>` files are judged through `ownerAlive` / `ownerTagAlive`, so a PID recycled after a
 * power cut (same number, another start time) never wedges the lock nor pins a dead creator's temp file. Real files,
 * real `/proc` facts; the git boundary is a stub exec that writes a minimal bundle header.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  currentOwner,
  ownerTag,
  ownerTagAlive,
  parseOwnerRecord,
} from '../scripts/lib/boot-safe-lock.mts'
import { type BundleExec, ensureCachedGitBundle } from '../scripts/lib/git-bundle-cache.mts'

const SHA = 'a'.repeat(40)
const onLinux = { skip: currentOwner().pidStart === null ? 'needs /proc pid start times' : false }

function dir(t: TestContext): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-bundle-boot-safe-'))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** `git bundle create -q <tmp> <ref>` writes a header naming `<ref>` at SHA; every other git call succeeds. */
const stubExec: BundleExec = async (_cmd, args) => {
  const at = args.indexOf('create')
  if (at >= 0) {
    const tmp = args[at + 2]!
    writeFileSync(tmp, `# v2 git bundle\n${SHA} ${args.at(-1)}\n\nPACK`)
  }
  return { code: 0, stdout: '', stderr: '' }
}

const deadPid = (): number => spawnSync(process.execPath, ['-e', '0']).pid!

test('owner records and tags: live self, dead PID, recycled PID, torn text', onLinux, () => {
  const me = currentOwner()
  assert.deepEqual(parseOwnerRecord(JSON.stringify({ pid: process.pid, owner: me })), {
    pid: process.pid,
    owner: me,
  })
  assert.equal(parseOwnerRecord('4242:nonce'), null, 'a torn / foreign text names no owner')
  assert.equal(parseOwnerRecord(JSON.stringify({ pid: 0, owner: me })), null)
  assert.equal(ownerTagAlive(ownerTag()), true)
  assert.equal(ownerTagAlive(`${process.pid}-1`), false, 'same PID, another start time: recycled')
  assert.equal(ownerTagAlive(`${deadPid()}-x`), false)
  assert.equal(ownerTagAlive('garbage'), false)
})

test('a recycled-PID lock holder is reclaimed and its orphan tmp pruned; a live tmp stays', onLinux, async t => {
  const cacheDir = dir(t)
  const recycled = { ...currentOwner(), pidStart: '1' }
  writeFileSync(join(cacheDir, `${SHA}.lock`), JSON.stringify({ pid: process.pid, owner: recycled }))
  const orphan = join(cacheDir, `old.bundle.tmp.${process.pid}-1`)
  const dead = join(cacheDir, `older.bundle.tmp.${deadPid()}-x`)
  const live = join(cacheDir, `mine.bundle.tmp.${ownerTag()}`)
  for (const f of [orphan, dead, live]) writeFileSync(f, '')

  const r = await ensureCachedGitBundle('/repo', SHA, { cacheDir, exec: stubExec, keep: 4 })
  assert.equal(r.kind, 'ok', JSON.stringify(r))
  if (r.kind === 'ok') assert.equal(r.created, true)
  assert.ok(!existsSync(join(cacheDir, `${SHA}.lock`)), 'the lock is released after the create')
  assert.ok(!existsSync(orphan) && !existsSync(dead), 'dead / recycled creators leave no tmp behind')
  assert.ok(existsSync(live), "a live creator's tmp is kept")
})
