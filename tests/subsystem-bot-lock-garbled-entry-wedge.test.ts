/**
 * QA bug-hunt 36a0da537 item 2 (P1): `liveHolder` parsed every ticket before judging the holder's owner, so a torn
 * `t-*.json` (tmp write + rename without fsync, then a host crash) under a DEAD holder threw on every read and the key
 * was never reclaimed (post-merge-p0-subsystem-lock.mts turned that into a permanent lock_unreadable hold). Now a dead
 * holder is reclaimed before its tickets are read; under a live holder a torn ticket still holds; a torn holder naming
 * no owner fails closed.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { acquireSubsystemLock } from '../scripts/lib/subsystem-bot-lock.mts'

const FILES = ['scripts/lib/widget-core.mts']

function lockDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-subsystem-lock-garbled-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const deadPid = (): number =>
  Number(spawnSync(process.execPath, ['-e', 'console.log(process.pid)'], { encoding: 'utf8' }).stdout)

const take = (dir: string, owner: string, pid: number) =>
  acquireSubsystemLock({ owner, botKind: 'test', files: FILES, ticketId: owner, pid, ttlMs: null, lockDir: dir })

/** Overwrite every `<name>` file (glob `t-*.json` or `holder.json`) of every key dir with `text`. */
function garble(dir: string, match: (name: string) => boolean, text: string): number {
  let n = 0
  for (const key of readdirSync(dir).filter(k => k.startsWith('k-')))
    for (const name of readdirSync(join(dir, key)).filter(match)) {
      writeFileSync(join(dir, key, name), text)
      n++
    }
  return n
}
const isTicket = (name: string) => name.startsWith('t-')

for (const [label, text] of [
  ['zero-length', ''],
  ['torn', '{"ticketId":"x",'],
] as const)
  test(`a ${label} ticket under a dead holder is reclaimed: the next owner acquires`, t => {
    const dir = lockDir(t)
    assert.equal(take(dir, 'bot-dead', deadPid()).ok, true)
    assert.ok(garble(dir, isTicket, text) > 0)
    const next = take(dir, 'bot-next', process.pid)
    assert.equal(next.ok, true, JSON.stringify(next))
  })

test('a torn ticket under a live holder still holds the key', t => {
  const dir = lockDir(t)
  assert.equal(take(dir, 'bot-live', process.ppid).ok, true) // the live `node --test` runner
  assert.ok(garble(dir, isTicket, '') > 0)
  const next = take(dir, 'bot-next', process.pid)
  assert.equal(next.ok, false)
  if (!next.ok) assert.equal(next.holder.owner, 'bot-live')
})

test('a torn holder naming no owner fails closed (throws), never reads as free', t => {
  const dir = lockDir(t)
  assert.equal(take(dir, 'bot-dead', deadPid()).ok, true)
  assert.ok(garble(dir, name => name === 'holder.json', '') > 0)
  assert.throws(() => take(dir, 'bot-next', process.pid), /unreadable subsystem lock holder \(empty; owner unjudgeable\)/)
})
