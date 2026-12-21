/**
 * QA bug-hunt 36a0da537 item 1 (P1): a torn or zero-length `.queue-claims/<pid>.<key>.json` (tmp write + rename
 * without fsync, then a host crash) used to throw out of `firstCollision` before the dead-pid prune, so every later
 * claim check threw for good. The reservation is now read through the shared state-record reader: a dead writer (the
 * pid its file name embeds) is pruned, a live one still blocks, and a record naming no writer blocks (fail closed).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { ownerAlive } from '../scripts/lib/boot-safe-lock.mts'
import {
  type QueueReservation,
  queueClaimBlocker,
  tryQueueClaim,
} from '../scripts/lib/kovo-dispatch-queue-claim.mts'

const mine: QueueReservation = { streams: ['s-mine'], files: ['a.ts'], exclusive: true, key: 'dispatch' }
const deps = { pid: process.pid, isPidAlive: ownerAlive, overlap: (a: string, b: string) => a === b }

function claims(t: TestContext): { state: string; dir: string } {
  const state = mkdtempSync(join(tmpdir(), 'kovo-queue-claim-garbled-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const dir = join(state, '.queue-claims')
  mkdirSync(dir)
  return { state, dir }
}

const deadPid = (): number =>
  Number(spawnSync(process.execPath, ['-e', 'console.log(process.pid)'], { encoding: 'utf8' }).stdout)

for (const [label, text] of [
  ['zero-length', ''],
  ['torn', '{"pid":'],
] as const)
  test(`a ${label} reservation of a dead writer is pruned and the claim goes through`, t => {
    const { state, dir } = claims(t)
    const file = join(dir, `${deadPid()}.dispatch.json`)
    writeFileSync(file, text)
    assert.equal(queueClaimBlocker(state, mine, deps), null)
    assert.equal(existsSync(file), false, 'the abandoned record is pruned')
    writeFileSync(file, text)
    const claim = tryQueueClaim(state, mine, deps)
    assert.equal(claim.kind, 'claimed')
    if (claim.kind === 'claimed') claim.release()
  })

test('a torn reservation of a live writer still blocks, and is kept', t => {
  const { state, dir } = claims(t)
  const file = join(dir, `${process.ppid}.dispatch.json`) // the live `node --test` runner
  writeFileSync(file, '')
  const why = queueClaimBlocker(state, mine, deps)
  assert.match(why ?? '', /^claim:\d+\.dispatch\.json\(unreadable:empty\)$/)
  const claim = tryQueueClaim(state, mine, deps)
  assert.equal(claim.kind, 'blocked')
  assert.ok(existsSync(file))
})

test('a torn reservation naming no writer blocks (fail closed), never throws', t => {
  const { state, dir } = claims(t)
  writeFileSync(join(dir, 'stray.json'), '{')
  assert.match(queueClaimBlocker(state, mine, deps) ?? '', /^claim:stray\.json\(unjudgeable:torn/)
})

test("a torn record under this process's own pid is never its live claim: pruned", t => {
  const { state, dir } = claims(t)
  const file = join(dir, `${process.pid}.n1.json`)
  writeFileSync(file, '')
  assert.equal(queueClaimBlocker(state, mine, deps), null)
  assert.equal(existsSync(file), false)
})
