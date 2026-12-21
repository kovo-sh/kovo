/**
 * A PID match alone never keeps a dead holder's claim: when the claim file names our pid but records a foreign boot
 * identity (a reboot or pid wrap left the dead holder's `owner`), `acquirePidLock` restamps it with our identity, so
 * every other claimant then reads it as live instead of reclaiming it (two holders).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { type BootIdentity, bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { acquirePidLock, readLivePidLockHolder } from '../scripts/lib/pid-claim.mts'

function scratch(t: TestContext): { stateDir: string; pidFile: string } {
  const stateDir = mkdtempSync(join(tmpdir(), 'pid-claim-owner-match-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  return { stateDir, pidFile: join(stateDir, 'claim.pid') }
}

/** Our pid recorded with a dead holder's identity: another boot and another start time. */
const foreignOwner = (): BootIdentity => {
  const id = bootIdentity(process.pid)
  return {
    ...id,
    bootId: `${id.bootId ?? 'boot'}-previous`,
    pidStart: `${Number(id.pidStart) + 1}`,
  }
}

const recorded = (pidFile: string) =>
  JSON.parse(readFileSync(pidFile, 'utf8')) as { pid: number; owner: BootIdentity | null }

test('a claim holding our pid with a foreign boot identity is restamped with ours on acquire', t => {
  const paths = scratch(t)
  writeFileSync(paths.pidFile, `${JSON.stringify({ pid: process.pid, owner: foreignOwner() })}\n`)
  assert.equal(
    readLivePidLockHolder(paths.pidFile),
    null,
    'precondition: others read the stale claim as dead',
  )

  assert.equal(acquirePidLock(paths), true)
  const rec = recorded(paths.pidFile)
  assert.equal(rec.pid, process.pid)
  assert.deepEqual(rec.owner, bootIdentity(process.pid), 'the claim now records our own identity')

  assert.equal(readLivePidLockHolder(paths.pidFile), process.pid, 'another claimant sees it live')
  const other = process.ppid
  assert.equal(acquirePidLock(paths, { pid: other }), false, 'another claimant cannot reclaim it')
  assert.equal(recorded(paths.pidFile).pid, process.pid)
})

test('a claim holding our pid with our own identity is kept as is', t => {
  const paths = scratch(t)
  const text = `${JSON.stringify({ pid: process.pid, owner: bootIdentity(process.pid) })}\n`
  writeFileSync(paths.pidFile, text)
  assert.equal(acquirePidLock(paths), true)
  assert.equal(readFileSync(paths.pidFile, 'utf8'), text)
})

test('a legacy bare-pid claim naming our pid stays ours unchanged (no owner to judge)', t => {
  const paths = scratch(t)
  writeFileSync(paths.pidFile, `${process.pid}\n`)
  assert.equal(acquirePidLock(paths), true)
  assert.equal(readFileSync(paths.pidFile, 'utf8'), `${process.pid}\n`)
})
