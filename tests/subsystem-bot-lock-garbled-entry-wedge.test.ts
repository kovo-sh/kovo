/**
 * Proof (P1 candidate `garbled-entry-wedge`, scripts/lib/subsystem-bot-lock.mts `liveHolder`): a crash-torn
 * `t-*.json` ticket or `holder.json` left in a key dir whose owner pid is dead must not wedge the key forever. The
 * next acquirer should reclaim the stale dir and take the key, never throw on every attempt.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { acquireSubsystemLock } from '../scripts/lib/subsystem-bot-lock.mts'

const FILE = 'scripts/lib/app-a-module.mts'
const KEY = `file:${FILE}`
const keyDirOf = (lockDir: string, key: string) =>
  join(lockDir, `k-${createHash('sha256').update(key).digest('hex').slice(0, 32)}`)

function deadPid(): number {
  const child = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'])
  return Number(child.stdout.toString())
}

function freshLockDir(): string {
  return mkdtempSync(join(tmpdir(), 'kovo-garbled-wedge-'))
}

function acquire(lockDir: string) {
  return acquireSubsystemLock({
    owner: 'bot-b',
    botKind: 'proof',
    files: [FILE],
    ticketId: 'ticket-b',
    pid: process.pid,
    ttlMs: null,
    lockDir,
  })
}

test('torn ticket under a dead-owner holder is reclaimed, not a permanent throw', () => {
  const lockDir = freshLockDir()
  try {
    const dir = keyDirOf(lockDir, KEY)
    mkdirSync(dir, { recursive: true })
    const holder = {
      key: KEY,
      owner: 'bot-a',
      botKind: 'proof',
      pid: deadPid(),
      boot: null,
      acquiredAt: new Date(0).toISOString(),
    }
    writeFileSync(join(dir, 'holder.json'), `${JSON.stringify(holder)}\n`)
    writeFileSync(join(dir, `t-${'0'.repeat(32)}.json`), '{"ticketId":"ticket-a","fil')
    const result = acquire(lockDir)
    assert.equal(result.ok, true, 'stale dead-owner key with a torn ticket must be reclaimable')
    if (result.ok) result.release()
  } finally {
    rmSync(lockDir, { recursive: true, force: true })
  }
})

test('torn holder.json (crash before the writer could finish) is reclaimed, not a permanent throw', () => {
  const lockDir = freshLockDir()
  try {
    const dir = keyDirOf(lockDir, KEY)
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, 'holder.json'), '{"key":"file:scr')
    // The owner marker the writer publishes beside holder.json: a file name, so a crash cannot tear it.
    const owner = Buffer.from(JSON.stringify({ pid: deadPid(), boot: null })).toString('base64url')
    writeFileSync(join(dir, `o-${owner}`), '')
    const result = acquire(lockDir)
    assert.equal(result.ok, true, 'torn holder.json must be reclaimable')
    if (result.ok) result.release()
  } finally {
    rmSync(lockDir, { recursive: true, force: true })
  }
})

test('clean twin: a well-formed dead-owner holder is reclaimed', () => {
  const lockDir = freshLockDir()
  try {
    const dir = keyDirOf(lockDir, KEY)
    mkdirSync(dir, { recursive: true })
    const holder = {
      key: KEY,
      owner: 'bot-a',
      botKind: 'proof',
      pid: deadPid(),
      boot: null,
      acquiredAt: new Date(0).toISOString(),
    }
    writeFileSync(join(dir, 'holder.json'), `${JSON.stringify(holder)}\n`)
    const ticket = {
      ticketId: 'ticket-a',
      files: [FILE],
      acquiredAt: holder.acquiredAt,
      expiresAt: null,
    }
    writeFileSync(join(dir, `t-${'0'.repeat(32)}.json`), `${JSON.stringify(ticket)}\n`)
    const result = acquire(lockDir)
    assert.equal(result.ok, true)
    if (result.ok) result.release()
  } finally {
    rmSync(lockDir, { recursive: true, force: true })
  }
})
