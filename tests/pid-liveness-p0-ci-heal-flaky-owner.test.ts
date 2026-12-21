/**
 * Structural PID liveness S4: post-merge P0 owner rows, the ci-auto-heal owned fix and flaky-test dispatch attempts
 * are judged by their boot-safe owner identity (`ownerAlive`), never a bare `kill(pid, 0)`. A live PID whose recorded
 * identity names another process (reused after a reboot / on this boot) is a dead owner; the matching identity and a
 * legacy row without one (PID probe only) stay live. Real live / exited processes, real `/proc` facts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  type BootIdentity,
  bootIdentity,
  currentOwner,
  ownerAlive,
} from '../scripts/lib/boot-safe-lock.mts'
import { type OwnedFix, ownedFixOwnerAlive } from '../scripts/lib/ci-heal-state.mts'
import {
  appendFlakyRows,
  flakyLedgerPath,
  readFlakyRows,
} from '../scripts/lib/flaky-test-ledger.mts'
import { settleFlakyStarts } from '../scripts/lib/flaky-test-dispatch.mts'
import { collectP0Status } from '../scripts/lib/post-merge-p0-status.mts'
import { appendLedger, ledgerPath, readLedger } from '../scripts/lib/post-merge-review-ledger.mts'

const LINUX = existsSync('/proc/sys/kernel/random/boot_id')
const onLinux = { skip: LINUX ? false : 'needs /proc boot_id + pid start times' }

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pid-s4-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The `node --test` runner that spawned this file: alive throughout. */
const livePeer = (): number => {
  assert.ok(process.ppid > 1)
  return process.ppid
}
const deadPid = (): number =>
  Number(
    spawnSync(process.execPath, ['-e', 'console.log(process.pid)'], { encoding: 'utf8' }).stdout,
  )

/** `pid`'s identity with another start time: the record of a process that once carried this (now reused) PID. */
const reusedIdentity = (pid: number): BootIdentity => {
  const id = bootIdentity(pid)
  assert.notEqual(id.pidStart, null)
  return { ...id, pidStart: String(Number(id.pidStart) + 1) }
}

function seedP0(stateDir: string, pid: number, owner: BootIdentity | null, legacy = false): void {
  const ts = new Date().toISOString()
  const id = 'pmr-000000000001'
  appendLedger(ledgerPath(stateDir), [
    {
      kind: 'finding',
      id,
      reviewId: 'review-1',
      severity: 'P0',
      ruleId: 'R6',
      file: 'scripts/lib/app-a.mts',
      line: 1,
      edge: null,
      proof: 'synthetic',
      branch: null,
      blame: 'synthetic',
      landed: [],
      base: 'a',
      head: 'b',
      status: 'open',
      ts,
    },
  ])
  const claimed = { kind: 'p0_claimed', id, stream: `fix-p0-${id}`, pid, reclaim: false, ts }
  // A legacy row (written before the owner identity) has no `owner` key at all.
  writeFileSync(
    ledgerPath(stateDir),
    `${JSON.stringify(legacy ? claimed : { ...claimed, owner })}\n`,
    { flag: 'a' },
  )
}

test('currentOwner is this process boot identity', onLinux, () => {
  assert.deepEqual(currentOwner(), bootIdentity(process.pid))
  assert.equal(currentOwner().host, hostname())
})

test(
  'P0 status: a live pid whose owner identity names another process is a dead claim',
  onLinux,
  t => {
    const peer = livePeer()
    const cases: Array<[string, BootIdentity | null, boolean, string]> = [
      ['matching identity', bootIdentity(peer), false, 'claimed'],
      ['reused pid', reusedIdentity(peer), false, 'dead'],
      ['legacy row (no identity)', null, true, 'claimed'],
    ]
    for (const [label, owner, legacy, want] of cases) {
      const dir = tmp(t)
      seedP0(dir, peer, owner, legacy)
      const parsed = readLedger(ledgerPath(dir)).records.find(r => r.kind === 'p0_claimed')
      assert.deepEqual(parsed && 'owner' in parsed ? parsed.owner : 'missing', owner, label)
      assert.equal(collectP0Status(dir)[0]?.claim, want, label)
    }
    const gone = tmp(t)
    seedP0(gone, deadPid(), null)
    assert.equal(collectP0Status(gone)[0]?.claim, 'dead')
  },
)

test(
  'ci-heal owned fix: a reused owner pid escalates; the live owner and another host never do',
  onLinux,
  () => {
    const peer = livePeer()
    const fix = (owner: BootIdentity | null, host = hostname()): OwnedFix => ({
      stream: 'ci-heal-owned',
      host,
      pid: peer,
      owner,
      startedAt: '2026-01-01T00:00:00.000Z',
      status: 'running',
    })
    const probe = { host: hostname(), isAlive: ownerAlive }
    assert.equal(ownedFixOwnerAlive(fix(bootIdentity(peer)), probe), true)
    assert.equal(ownedFixOwnerAlive(fix(reusedIdentity(peer)), probe), false)
    assert.equal(ownedFixOwnerAlive(fix(null), probe), true, 'legacy state: PID probe only')
    assert.equal(ownedFixOwnerAlive(fix(reusedIdentity(peer), 'other-host'), probe), true)
  },
)

test(
  'flaky start check: a pending attempt whose dispatcher pid was reused is failed, not pending',
  onLinux,
  t => {
    const peer = livePeer()
    const say = (_: string) => undefined
    const now = () => new Date('2026-01-01T00:00:00.000Z')
    for (const [owner, want] of [
      [bootIdentity(peer), 'pending'],
      [reusedIdentity(peer), 'failed'],
    ] as const) {
      const dir = tmp(t)
      const log = join(dir, 'dispatch.log')
      writeFileSync(log, 'no start marker yet\n')
      appendFlakyRows(dir, [
        {
          kind: 'flaky_spawned',
          test: 'tests/app-a.test.ts',
          stream: 'flaky-app-a',
          pid: peer,
          owner,
          log,
          logOffset: 0,
          ts: now().toISOString(),
        },
      ])
      const v = settleFlakyStarts(dir, { isAlive: ownerAlive, say, now })
      assert.deepEqual(
        v.map(x => x.kind),
        [want],
      )
    }
    // A legacy spawned row (no `owner` key) parses to null: the PID probe alone.
    const dir = tmp(t)
    const row = {
      kind: 'flaky_spawned',
      test: 't',
      stream: 's',
      pid: peer,
      log: 'x',
      logOffset: 0,
      ts: 'z',
    }
    writeFileSync(flakyLedgerPath(dir), `${JSON.stringify(row)}\n`)
    const parsed = readFlakyRows(dir)
    assert.equal(parsed.length, 1)
    assert.equal(parsed[0]?.kind === 'flaky_spawned' ? parsed[0].owner : 'other', null)
  },
)
