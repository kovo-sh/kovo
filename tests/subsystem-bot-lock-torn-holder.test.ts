/**
 * A torn `holder.json` is judged by the owner marker published beside it (`o-<base64url {pid, boot}>`, a file name a
 * crash cannot tear): a dead marker owner is reclaimed, a live one holds, and a key dir with no marker fails closed.
 * Markers follow `transferSubsystemLock`, so a torn holder is judged by the pid it was handed to.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  acquireSubsystemLock,
  transferSubsystemLock,
} from '../scripts/lib/subsystem-bot-lock.mts'

const FILES = ['scripts/lib/app-a-widget.mts']

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-torn-holder-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
const deadPid = () =>
  Number(spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))']).stdout)

const take = (lockDir: string, owner: string, pid: number) =>
  acquireSubsystemLock({ owner, botKind: 'test', files: FILES, ticketId: owner, pid, ttlMs: null, lockDir })

const keyDirs = (lockDir: string) =>
  readdirSync(lockDir)
    .filter(name => name.startsWith('k-'))
    .map(name => join(lockDir, name))
const markers = (dir: string) => readdirSync(dir).filter(name => name.startsWith('o-'))
const markerPid = (name: string): number =>
  (JSON.parse(Buffer.from(name.slice(2), 'base64url').toString('utf8')) as { pid: number }).pid

function tearHolders(lockDir: string): void {
  const dirs = keyDirs(lockDir)
  assert.ok(dirs.length > 0)
  for (const dir of dirs) writeFileSync(join(dir, 'holder.json'), '{"key":"file:scr')
}

test('every published key dir carries exactly one marker naming the holder pid', t => {
  const lockDir = scratch(t)
  const pid = process.ppid
  assert.equal(take(lockDir, 'bot-a', pid).ok, true)
  for (const dir of keyDirs(lockDir)) assert.deepEqual(markers(dir).map(markerPid), [pid])
})

test('a torn holder whose marker owner is dead is reclaimed: the next owner acquires', t => {
  const lockDir = scratch(t)
  assert.equal(take(lockDir, 'bot-dead', deadPid()).ok, true)
  tearHolders(lockDir)
  const next = take(lockDir, 'bot-next', process.pid)
  assert.equal(next.ok, true, JSON.stringify(next))
  if (next.ok) next.release()
})

test('a torn holder whose marker owner is live holds (never reads free, never reclaimed)', t => {
  const lockDir = scratch(t)
  assert.equal(take(lockDir, 'bot-live', process.ppid).ok, true) // the live `node --test` runner
  tearHolders(lockDir)
  const before = keyDirs(lockDir)
  assert.throws(
    () => take(lockDir, 'bot-next', process.pid),
    /unreadable subsystem lock holder \(torn: .*; owner live\)/,
  )
  for (const dir of before) assert.ok(existsSync(join(dir, 'holder.json')))
})

test('a torn holder with no marker fails closed (throws), never reclaimed', t => {
  const lockDir = scratch(t)
  assert.equal(take(lockDir, 'bot-dead', deadPid()).ok, true)
  tearHolders(lockDir)
  for (const dir of keyDirs(lockDir)) for (const m of markers(dir)) rmSync(join(dir, m))
  assert.throws(
    () => take(lockDir, 'bot-next', process.pid),
    /unreadable subsystem lock holder \(torn: .*; owner unjudgeable\)/,
  )
})

test('a torn holder with an undecodable marker beside a dead one fails closed', t => {
  const lockDir = scratch(t)
  assert.equal(take(lockDir, 'bot-dead', deadPid()).ok, true)
  tearHolders(lockDir)
  for (const dir of keyDirs(lockDir)) writeFileSync(join(dir, 'o-not-an-owner'), '')
  assert.throws(() => take(lockDir, 'bot-next', process.pid), /owner unjudgeable/)
})

test('transfer moves the marker: a torn holder is judged by the pid it was handed to', t => {
  const toDead = scratch(t)
  const held = take(toDead, 'bot-a', process.pid)
  assert.ok(held.ok)
  const dead = deadPid()
  assert.equal(
    transferSubsystemLock({ lockDir: toDead, keys: held.keys, owner: 'bot-a', from: process.pid, to: dead }),
    true,
  )
  for (const dir of keyDirs(toDead)) assert.deepEqual(markers(dir).map(markerPid), [dead])
  tearHolders(toDead)
  assert.equal(take(toDead, 'bot-next', process.pid).ok, true, 'handed to a dead worker: reclaimed')

  const toLive = scratch(t)
  const live = take(toLive, 'bot-a', deadPid())
  assert.ok(live.ok)
  const from = Number(markerPid(markers(keyDirs(toLive)[0]!)[0]!))
  assert.equal(
    transferSubsystemLock({ lockDir: toLive, keys: live.keys, owner: 'bot-a', from, to: process.ppid }),
    true,
  )
  tearHolders(toLive)
  assert.throws(() => take(toLive, 'bot-next', process.pid), /owner live/)
})
