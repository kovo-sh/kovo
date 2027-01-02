/**
 * Once a gate or a container suite of a branch failed, a head of it shares a landing group only if that same head passed
 * a whole check after its own last failure (scripts/lib/branch-failure-record.mts). First the rule alone, then the real
 * ledger, enqueue, claim, settlement and re-check over a temp queue dir.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  mayShareGroup,
  noteBranchFailure,
  readBranchFailures,
} from '../scripts/lib/branch-failure-record.mts'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import * as trainQueue from '../scripts/lib/merge-train-queue.mjs'
import {
  dropBranch,
  enqueueBranch,
  readQueue,
  withQueue,
} from '../scripts/lib/merge-train-queue-store.mts'
import {
  RED_REVERT_RECORD_SCHEMA,
  writeRedRevertRecord,
} from '../scripts/lib/merge-train-red-revert-record.mts'
import { settleOwedReopen } from '../scripts/lib/merge-train-red-revert-ticket.mts'
import { mayJoinRetest } from '../scripts/lib/merge-train-batch-size.mts'
import { applyBatchResults, settleFailedNow } from '../scripts/lib/merge-train-settlement.mts'
import { recheckUnverifiedTickets } from '../scripts/lib/merge-train-unverified-recheck.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import {
  containersLeftResult,
  deferredResult,
  recordFlakeRecheckOutcome,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'
import { makeMergeLockRepo, runChild } from './helpers/merge-stream-lock-fixture.ts'

const X = 'agents/x'
const OTHERS = ['agents/v1', 'agents/v2']
const MAIN = 'f'.repeat(40)
const FILES = ['tests/a.test.ts']
const stats = { elapsedMs: 0, selected: 0, deferredBuild: 0, selection: 'test' }
const PASS: PreEnqueueResult = { ok: true, tsc: 'ok', ...stats }
const LEFT = containersLeftResult('docker suites: a landing goes first', 0, MAIN)
const NO_HOST = deferredResult('setup', 'no host', 0)
const UNPLACED = deferredResult('unplaced', 'no node', 0)
const failed = (reason: 'docker-suite' | 'fast-test', file: string): PreEnqueueResult => ({
  ...{ ok: false, reason, detail: `${file} failed`, failedFiles: [file], firstError: 'not ok 1' },
  ...{ ...stats, testedMain: 'e'.repeat(40) },
})
const DOCKER_FAIL = failed('docker-suite', 'tests/s0-docker.test.ts')
/** Read by the claim, absent from its JSDoc type. */
const SLOTS: object = { soloSlots: 4 }
const shaOf = (i: number) => i.toString(16).padStart(40, '0')
const HEAD = shaOf(7)
/** Two stamps a real train never makes in the same millisecond. */
const tick = () => new Promise(r => setTimeout(r, 4))
type Claim = { branch: string; sha: string }

test('the rule: may this head share a group?', t => {
  const at = (minute: number) => new Date(Date.UTC(2027, 0, 2, 0, minute)).toISOString()
  type Write = (dir: string) => void
  /** Each head's failure, as the writers record it. */
  const failures =
    (heads: Record<string, number>): Write =>
    dir => {
      for (const [sha, m] of Object.entries(heads)) noteBranchFailure(dir, X, { sha, at: at(m) })
    }
  /** A check of `HEAD` that ended at `minute` and was asked for then, or at `askedAt`. */
  const check =
    (result: PreEnqueueResult, minute: number, askedAt = at(minute)): Write =>
    dir =>
      recordPreEnqueueVerdict(
        dir,
        { branch: X, sha: HEAD, result, askedAt },
        () => new Date(at(minute)),
      )
  /** A directory in the record's place. */
  const unreadable: Write = dir => {
    const log = join(dir, 'branch-failures', `${encodeURIComponent(X)}.jsonl`)
    rmSync(log)
    mkdirSync(log)
  }
  const rows: readonly [string, Write, Write | null, 'may_share' | 'alone'][] = [
    ['no failure, no check', failures({}), null, 'may_share'],
    ['no failure, containers left', failures({}), check(LEFT, 5), 'may_share'],
    ['another head failed, no check', failures({ old: 1 }), null, 'alone'],
    ['another head failed, containers left', failures({ old: 1 }), check(LEFT, 5), 'alone'],
    ['another head failed, no verdict', failures({ old: 1 }), check(NO_HOST, 5), 'alone'],
    [
      'another head failed, check failed',
      failures({ old: 1 }),
      check(failed('fast-test', FILES[0]!), 5),
      'alone',
    ],
    [
      'a pass that is not whole',
      failures({ old: 1 }),
      check({ ...PASS, containersNotRun: true }, 5),
      'alone',
    ],
    ['a whole pass', failures({ old: 1 }), check(PASS, 5), 'may_share'],
    ['a whole pass, then another head failed', failures({ old: 9 }), check(PASS, 5), 'may_share'],
    [
      'a whole pass after its own failure',
      failures({ old: 9, [HEAD]: 4 }),
      check(PASS, 5),
      'may_share',
    ],
    ['a whole pass before its own failure', failures({ [HEAD]: 6 }), check(PASS, 5), 'alone'],
    ['a whole pass at its own failure', failures({ [HEAD]: 5 }), check(PASS, 5), 'alone'],
    ['asked for before its own failure', failures({ [HEAD]: 4 }), check(PASS, 5, at(3)), 'alone'],
    ['a check without a time', failures({ old: 1 }), check(PASS, 5, ''), 'alone'],
    ['an unreadable record', unreadable, check(PASS, 5), 'alone'],
  ]
  for (const [what, record, row, kind] of rows) {
    const { dir } = train(t)
    row?.(dir)
    record(dir)
    assert.equal(mayShareGroup(readBranchFailures(dir, X), HEAD).kind, kind, what)
  }
})

function train(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-branch-failure-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const record = async (i: number, result: PreEnqueueResult, branch = X, askedAt?: string) => {
    await tick()
    recordPreEnqueueVerdict(dir, {
      branch,
      sha: shaOf(i),
      result,
      askedAt: askedAt ?? new Date().toISOString(),
    })
    await tick()
  }
  const enqueue = (i: number, branch = X, mainSha?: string) =>
    enqueueBranch({ branch, sha: shaOf(i), nonKernel: true, mainSha }, { file })
  const ticket = (branch = X) => readQueue(file).entries.find(e => e.branch === branch)
  const fact = () => (ticket()?.preEnqueue as { kind?: string } | undefined)?.kind
  const checked = async (i: number, result: PreEnqueueResult) => {
    await record(i, result)
    enqueue(i)
    return fact()
  }
  const claim = () => trainQueue.dequeueReadyBatch({ file, ...SLOTS }) as Claim[]
  const settle = (claimed: Claim[], status: string, row: object = {}) =>
    applyBatchResults(claimed, [{ branch: X, status, ...row }], { file, mainSha: MAIN })
  const gate = async (status: string) => {
    const claimed = claim()
    assert.deepEqual(
      claimed.map(c => c.branch),
      [X],
      'control: X is claimed',
    )
    await tick()
    settle(claimed, status)
    await tick()
  }
  const queueOthers = async () => {
    for (const [k, branch] of OTHERS.entries()) {
      await record(100 + k, PASS, branch)
      enqueue(100 + k, branch)
    }
  }
  /** Two checked tickets beside X as it is queued now: is X in their group? */
  const ridesWithOthers = async (): Promise<boolean> => {
    await queueOthers()
    const claimed = claim().map(c => c.branch)
    return claimed.includes(X) && claimed.length > 1
  }
  /** Two checked tickets first, then X at head `i`: the branches of the next claim. */
  const batchWith = async (i: number): Promise<string[]> => {
    await queueOthers()
    enqueue(i)
    return claim().map(c => c.branch)
  }
  const recheck = (check: () => Promise<PreEnqueueResult> | PreEnqueueResult) =>
    recheckUnverifiedTickets({
      ...{ file, mainSha: MAIN, say: () => {} },
      mainHealth: async () => ({ kind: 'green', main: MAIN }) as const,
      flake: () => ({ kind: 'still-failing', files: FILES, detail: 'not ok 1' }),
      check: check as () => PreEnqueueResult,
    })
  return {
    ...{ dir, file, record, enqueue, ticket, fact, checked, claim, settle, gate },
    ...{ ridesWithOthers, batchWith, recheck },
  }
}

test('control: which facts let a branch without a failure share a group with checked ones', async t => {
  for (const [what, result, rides] of [
    ['verified', PASS, true],
    ['unchecked', null, true],
    ['containers left', LEFT, true],
    ['no machine took its check', UNPLACED, false], // it groups with its like: see the never-checked test below
    ['its check reached no verdict', NO_HOST, false],
  ] as const) {
    const x = train(t)
    if (result) await x.record(1, result)
    assert.deepEqual(await x.batchWith(1), rides ? [...OTHERS, X] : OTHERS, what)
  }
})

test('the second gate failure of one head still counts after its ticket was retired to another branch', async t => {
  const x = train(t)
  await x.record(1, PASS)
  x.enqueue(1)
  await x.gate('GATE_FAILED')
  await x.record(1, PASS) // main moved: the same head is checked and queued again
  x.enqueue(1, X, 'a'.repeat(40))
  await x.gate('GATE_FAILED')
  x.enqueue(1, 'agents/y')
  assert.equal(x.ticket()?.state, 'superseded', 'control: the other branch took the commit')
  dropBranch('agents/y', 'out of the way', x.file)
  await x.record(2, LEFT)
  x.enqueue(2)
  assert.equal(await x.ridesWithOthers(), false)
})

/** The red-revert of X's landing at head `i`, through the real ledger and the consumer's own wake. */
async function revertLanding(x: ReturnType<typeof train>, i: number) {
  const culprit = 'c'.repeat(40)
  const revertSha = 'd'.repeat(40)
  writeRedRevertRecord(x.dir, {
    ...{
      schema: RED_REVERT_RECORD_SCHEMA,
      lockKey: 'k',
      lockId: 'k',
      source: 'local',
      redSha: culprit,
    },
    ...{ tests: ['tests/d.test.ts'], at: new Date().toISOString(), head: culprit, searched: [] },
    ...{ settled: [], outcome: 'REVERTED', culprit, revertSha, landedSha: revertSha, joined: [] },
    revertBranch: 'agents/revert-cccccccc',
    ticket: { kind: 'owed', branch: X, sha: shaOf(i), reason: 'REVERTED_RED' },
  } as unknown as Parameters<typeof writeRedRevertRecord>[1])
  const io = { queueFile: x.file, now: () => new Date().toISOString(), log: () => {} }
  settleOwedReopen({ ...io, repo: x.dir, base: 'main', push: false, stateDir: x.dir })
  assert.equal(x.ticket()?.status, 'REVERTED_RED', 'control: the landing was reverted')
  await tick()
}

test('a gate failure is not closed by a landing that was reverted', async t => {
  const x = train(t)
  await x.record(1, PASS)
  x.enqueue(1)
  await x.gate('GATE_FAILED')
  await x.record(2, LEFT)
  x.enqueue(2)
  await x.gate('MERGED')
  await revertLanding(x, 2)
  await x.record(3, LEFT)
  x.enqueue(3)
  assert.equal(await x.ridesWithOthers(), false)
})

test('a container failure is not closed by a landing that was reverted', async t => {
  const x = train(t)
  await x.record(1, DOCKER_FAIL)
  await x.record(2, LEFT)
  x.enqueue(2)
  await x.gate('MERGED')
  await revertLanding(x, 2)
  await x.record(3, LEFT)
  x.enqueue(3)
  assert.equal(await x.ridesWithOthers(), false)
})

/** The container failure of head 1, `text` or as the version before this record wrote it. */
function writeOldRecord(x: ReturnType<typeof train>, text?: string) {
  const old = join(x.dir, 'pre-enqueue-open-container-failures')
  mkdirSync(old, { recursive: true })
  const rec = { at: new Date().toISOString(), branch: X, sha: shaOf(1), main: MAIN }
  writeFileSync(
    join(old, `${encodeURIComponent(X)}.json`),
    text ?? `${JSON.stringify({ ...rec, failedTests: ['tests/d.test.ts'] })}\n`,
  )
}

test('a container failure written by the version before holds the next head, after a landing too', async t => {
  const x = train(t)
  writeOldRecord(x)
  await x.record(2, LEFT)
  x.enqueue(2)
  assert.equal(x.fact(), 'unverified', 'control: it stands before the landing')
  await x.gate('MERGED')
  await x.record(3, LEFT)
  x.enqueue(3)
  assert.equal(await x.ridesWithOthers(), false)
})

test('a later head whose whole check passed is not held by a gate claimed while that check ran', async t => {
  const x = train(t)
  await x.record(1, PASS)
  x.enqueue(1)
  const askedAt = new Date().toISOString() // job-done asks for the check of head 2; head 1 is still queued
  await tick()
  await x.gate('GATE_FAILED')
  await x.record(2, PASS, X, askedAt)
  x.enqueue(2)
  assert.equal(await x.ridesWithOthers(), true)
})

test('the gate failure of a claimed head counts when a newer head was queued meanwhile', async t => {
  const x = train(t)
  await x.record(1, PASS)
  x.enqueue(1)
  const claimed = x.claim()
  await x.record(2, LEFT)
  x.enqueue(2)
  x.settle(claimed, 'GATE_FAILED')
  assert.equal(await x.ridesWithOthers(), false)
})

test('a container failure that arrives after a newer head was queued keeps that head out of a group', async t => {
  const x = train(t)
  await x.record(1, NO_HOST)
  x.enqueue(1)
  await x.recheck(() => {
    recordPreEnqueueVerdict(x.dir, {
      branch: X,
      sha: shaOf(2),
      result: LEFT,
      askedAt: new Date().toISOString(),
    })
    x.enqueue(2)
    return DOCKER_FAIL
  })
  assert.equal(await x.ridesWithOthers(), false)
})

test('the landing of an older head does not close the container failure of a newer one', async t => {
  const x = train(t)
  await x.record(1, PASS)
  x.enqueue(1)
  const claimed = x.claim()
  await x.record(2, DOCKER_FAIL) // job-done stops there, nothing is enqueued: the ticket stays at head 1
  x.settle(claimed, 'MERGED')
  assert.equal(x.ticket()?.state, 'landed')
  await x.record(3, LEFT)
  x.enqueue(3)
  assert.equal(await x.ridesWithOthers(), false)
})

test('a container failure that landed once keeps the next heads out of a group', async t => {
  const x = train(t)
  await x.record(1, DOCKER_FAIL)
  await x.checked(2, LEFT)
  x.settle(x.claim(), 'MERGED')
  assert.equal(x.ticket()?.state, 'landed', 'control: it landed')
  assert.equal(await x.checked(3, LEFT), 'unverified')
  x.enqueue(3)
  assert.equal(x.fact(), 'unverified', 'nor when the head is enqueued again')
  await x.record(4, LEFT)
  assert.deepEqual(await x.batchWith(4), OTHERS)
})

test('the whole pass of a repair does not speak for its next head', async t => {
  const x = train(t)
  await x.checked(1, PASS)
  x.settle(x.claim(), 'GATE_FAILED')
  assert.equal(await x.checked(2, PASS), 'verified')
  await x.record(3, LEFT)
  assert.deepEqual(await x.batchWith(3), OTHERS)
})

test('a late container failure of a replaced head holds the heads after the one that passed', async t => {
  const x = train(t)
  await x.checked(1, NO_HOST)
  await x.recheck(() => {
    recordPreEnqueueVerdict(x.dir, {
      branch: X,
      sha: shaOf(2),
      result: PASS,
      askedAt: new Date().toISOString(),
    })
    x.enqueue(2) // the worker pushed a fix meanwhile
    assert.equal(x.fact(), 'verified')
    return DOCKER_FAIL
  })
  await x.record(3, LEFT)
  assert.deepEqual(await x.batchWith(3), OTHERS)
})

test('a late pass of a replaced head does not close the container failure of the new one', async t => {
  const x = train(t)
  await x.checked(1, NO_HOST)
  await x.recheck(() => {
    recordPreEnqueueVerdict(x.dir, {
      branch: X,
      sha: shaOf(2),
      result: DOCKER_FAIL,
      askedAt: new Date().toISOString(),
    })
    return PASS
  })
  await x.record(3, LEFT)
  assert.deepEqual(await x.batchWith(3), OTHERS)
})

test('a recovered flake, whose check never came to the containers, does not ride with a failure on record', async t => {
  const x = train(t)
  await x.record(1, DOCKER_FAIL)
  await x.record(2, failed('fast-test', FILES[0]!))
  const head = { branch: X, sha: shaOf(2) }
  const got = recordFlakeRecheckOutcome(x.dir, head, { files: FILES }, { kind: 'passed' })
  assert.equal(got.kind, 'ledgered')
  assert.deepEqual(await x.batchWith(2), OTHERS)
})

test('an unchecked new head does not ride with a container failure on record', async t => {
  const x = train(t)
  await x.record(1, DOCKER_FAIL)
  assert.deepEqual(await x.batchWith(2), OTHERS)
})

test('a head whose check no node took does not ride with a container failure on record', async t => {
  const x = train(t)
  await x.record(1, DOCKER_FAIL)
  await x.record(2, UNPLACED)
  assert.deepEqual(await x.batchWith(2), OTHERS)
})

test('a head that failed shares a group again once it passed a whole check itself', async t => {
  for (const [again, batch] of [
    [PASS, [...OTHERS, X]],
    [null, OTHERS],
  ] as const) {
    const x = train(t)
    await x.checked(1, PASS)
    await x.gate('GATE_FAILED')
    if (again) await x.record(1, again)
    await x.record(100, PASS, OTHERS[0])
    await x.record(101, PASS, OTHERS[1])
    OTHERS.forEach((branch, k) => x.enqueue(100 + k, branch))
    x.enqueue(1, X, 'a'.repeat(40)) // main moved
    assert.equal(x.ticket()?.state, 'queued')
    assert.deepEqual(
      x.claim().map(c => c.branch),
      batch,
    )
  }
})

test('a conflict and an infrastructure fault are no failure of the branch', async t => {
  for (const row of [
    { status: 'CONFLICT_DEFERRED' },
    { status: 'GATE_FAILED', outcome: 'infra_fault', fault: 'crash', sha: shaOf(1) },
  ]) {
    const x = train(t)
    await x.checked(1, PASS)
    // Until the ticket has spent its retries.
    while (x.ticket()?.state === 'queued') x.settle(x.claim(), row.status, row)
    assert.equal(x.ticket()?.state, 'failed', row.status)
    await x.record(2, LEFT)
    assert.deepEqual((await x.batchWith(2)).sort(), [...OTHERS, X], row.status) // X kept its place in line
  }
})

test('a record that cannot be read, and a gate failure from before there was one, hold the next head', async t => {
  const torn = train(t)
  noteBranchFailure(torn.dir, X, { sha: shaOf(1), at: new Date().toISOString() })
  writeFileSync(join(torn.dir, 'branch-failures', `${encodeURIComponent(X)}.jsonl`), '{"sha":')
  await torn.record(2, PASS)
  assert.deepEqual(await torn.batchWith(2), OTHERS)

  const old = train(t)
  writeOldRecord(old, '{"at":')
  await old.record(2, PASS)
  assert.deepEqual(await old.batchWith(2), OTHERS)

  const before = train(t)
  await before.checked(1, PASS)
  await before.gate('GATE_FAILED')
  rmSync(join(before.dir, 'branch-failures'), { recursive: true })
  await before.record(2, LEFT)
  assert.deepEqual(await before.batchWith(2), OTHERS)
})

test('a failure settled while the batch still runs is recorded once, and keeps the branch out of a retest', async t => {
  const x = train(t)
  await x.checked(1, PASS)
  const claimed = x.claim()
  const waiting = { branch: X, sha: shaOf(2), nonKernel: true, preEnqueue: { kind: 'unchecked' } }
  assert.equal(mayJoinRetest(waiting, [{ nonKernel: true }], x.dir), true)
  const row = { branch: X, sha: shaOf(1), status: 'GATE_FAILED' }
  assert.equal(settleFailedNow(row, { file: x.file, mainSha: MAIN }), true)
  const at = () => [...readBranchFailures(x.dir, X).lastFailedMs]
  const first = at()
  assert.deepEqual(
    first.map(([sha]) => sha),
    [shaOf(1)],
  )
  await tick()
  x.settle(claimed, 'GATE_FAILED', { settledFailed: true })
  assert.deepEqual(at(), first)
  assert.equal(mayJoinRetest(waiting, [{ nonKernel: true }], x.dir), false)
})

test('an older time never moves a head back', t => {
  const { dir } = train(t)
  for (const at of ['2027-01-02T00:05:00.000Z', '2027-01-02T00:01:00.000Z'])
    noteBranchFailure(dir, X, { sha: shaOf(1), at })
  const { lastFailedMs } = readBranchFailures(dir, X)
  assert.deepEqual([...lastFailedMs], [[shaOf(1), Date.UTC(2027, 0, 2, 0, 5)]])
})

/** What the version before this record leaves behind: the same queue file, no `branch-failures`. */
const asOldVersionLeftIt = ({ dir }: ReturnType<typeof train>) =>
  rmSync(join(dir, 'branch-failures'), { recursive: true, force: true })

test('upgrade: a gate failure the old queue holds only in `requeues` keeps the next head alone', async t => {
  const x = train(t)
  await x.record(1, PASS)
  x.enqueue(1)
  await x.gate('GATE_FAILED')
  await x.record(2, PASS)
  x.enqueue(2) // the repair is queued when the new version starts
  asOldVersionLeftIt(x)
  await x.record(3, LEFT)
  x.enqueue(3)
  assert.match(JSON.stringify(x.ticket()?.requeues), /"prevStatus":"GATE_FAILED"/, 'control')
  assert.equal(await x.ridesWithOthers(), false)
})

test('upgrade: the re-check of such a queued repair, whose containers gave way, keeps it alone', async t => {
  const x = train(t)
  await x.record(1, PASS)
  x.enqueue(1)
  await x.gate('GATE_FAILED')
  await x.record(2, NO_HOST)
  x.enqueue(2)
  asOldVersionLeftIt(x)
  await x.recheck(() => LEFT)
  assert.equal(await x.ridesWithOthers(), false)
})

for (const [what, result] of [
  ['unchecked', null],
  ['containers left', LEFT],
] as const)
  test(`upgrade: a gate failure on a dropped ticket keeps the repair alone (${what})`, async t => {
    const x = train(t)
    await x.checked(1, PASS)
    await x.gate('GATE_FAILED')
    dropBranch(X, 'operator: wait for the repair', x.file) // the failure now stands only in the ticket's `failure`
    asOldVersionLeftIt(x)
    await tick()
    if (result) await x.record(2, result)
    assert.deepEqual(await x.batchWith(2), OTHERS)
  })

test('upgrade: an empty or torn container record is brought in once, and whole passes answer it', async t => {
  for (const text of ['', '{"at":']) {
    const x = train(t)
    writeOldRecord(x, text)
    await x.checked(1, PASS)
    assert.ok(readBranchFailures(x.dir, X).unknownFailedMs > 0, 'control: it counts')
    await x.gate('MERGED')
    await x.checked(2, PASS) // the next line dates the torn one, at the latest
    await x.gate('MERGED')
    await x.record(3, PASS)
    assert.deepEqual((await x.batchWith(3)).sort(), [...OTHERS, X])
  }
})

test('upgrade: the old failures are brought in once, not at every queue change', async t => {
  const x = train(t)
  await x.checked(1, PASS)
  await x.gate('GATE_FAILED')
  asOldVersionLeftIt(x)
  const log = join(x.dir, 'branch-failures', `${encodeURIComponent(X)}.jsonl`)
  withQueue(x.file, () => {})
  const first = readFileSync(log, 'utf8')
  assert.match(first, /"kind":"failed"/, 'control')
  rmSync(log)
  withQueue(x.file, () => {})
  assert.equal(existsSync(log), false)
})

test('a head that passed a whole check still shares after a re-check of it left the containers out', async t => {
  const x = train(t)
  await x.record(1, DOCKER_FAIL)
  await x.record(2, PASS) // the whole check of head 2, which never fails
  x.enqueue(2)
  while (x.ticket()?.state === 'queued') await x.gate('CONFLICT_DEFERRED') // spends its retries
  assert.equal(x.ticket()?.state, 'failed', 'control')
  await x.record(2, LEFT) // main moved: the enqueue command checks the same head again
  x.enqueue(2, X, 'a'.repeat(40))
  assert.equal(x.ticket()?.state, 'queued', 'control')
  assert.equal(await x.ridesWithOthers(), true)
})

test('a background re-check begun before the head failed does not answer that failure', async t => {
  const x = train(t)
  await x.record(1, NO_HOST)
  x.enqueue(1)
  await x.recheck(() => {
    // Meanwhile a dispatcher's own check of the same head ends with a failed container suite.
    recordPreEnqueueVerdict(x.dir, {
      branch: X,
      sha: shaOf(1),
      result: DOCKER_FAIL,
      askedAt: new Date().toISOString(),
    })
    const until = Date.now() + 5
    while (Date.now() < until);
    return PASS
  })
  assert.equal(await x.ridesWithOthers(), false)
})

test('one torn line does not keep every later head alone, whole passes and landings or not', async t => {
  const x = train(t)
  await x.record(1, DOCKER_FAIL)
  const log = join(x.dir, 'branch-failures', `${encodeURIComponent(X)}.jsonl`)
  if (existsSync(log)) appendFileSync(log, '{"sha":"00') // an append cut by a full disk or a crash
  for (const i of [2, 3]) {
    await x.record(i, PASS)
    x.enqueue(i)
    await x.gate('MERGED')
  }
  await x.record(4, PASS)
  x.enqueue(4)
  assert.equal(await x.ridesWithOthers(), true)
})

test('a failure of the old version outlives the landing that empties the rows it stands in', async t => {
  const x = train(t)
  await x.checked(1, PASS)
  await x.gate('GATE_FAILED')
  await x.checked(2, PASS)
  asOldVersionLeftIt(x)
  await x.checked(3, LEFT)
  await x.gate('MERGED')
  await x.checked(4, LEFT)
  assert.deepEqual(x.ticket()?.requeues, [], 'control: the landed ticket starts afresh')
  assert.equal(await x.ridesWithOthers(), false)
})

test('a failure written after a torn line is not lost in it', async t => {
  const { dir, record } = train(t)
  await record(1, DOCKER_FAIL)
  const log = join(dir, 'branch-failures', `${encodeURIComponent(X)}.jsonl`)
  appendFileSync(log, '{"sha":"00')
  await record(2, DOCKER_FAIL)
  const { lastFailedMs, unknownFailedMs } = readBranchFailures(dir, X)
  assert.deepEqual([...lastFailedMs.keys()], [shaOf(1), shaOf(2)])
  assert.ok(unknownFailedMs >= lastFailedMs.get(shaOf(2))!, 'bounded by the next line')
  appendFileSync(log, '{"sha":"00')
  assert.equal(readBranchFailures(dir, X).unknownFailedMs, statSync(log).mtimeMs, 'by the file')
})

test('never-checked branches share a group, but not one whose branch failed before', async t => {
  for (const pending of [false, true]) {
    const x = train(t)
    await x.record(1, DOCKER_FAIL)
    for (const [i, branch] of [...OTHERS, X].entries()) {
      await x.record(10 + i, UNPLACED, branch)
      x.enqueue(10 + i, branch)
    }
    const pid = process.pid
    const since = new Date().toISOString()
    if (pending)
      withQueue(x.file, q => {
        for (const e of q.entries) {
          const { diagnostic } = e.preEnqueue as { diagnostic: string }
          const own = { since, pid, owner: bootIdentity(pid), diagnostic }
          Object.assign(e, { preEnqueue: { kind: 'recheck_pending', ...own } })
        }
      })
    assert.deepEqual(
      x.claim().map(c => c.branch),
      OTHERS,
      `recheck_pending=${pending}`,
    )
    assert.equal(x.ticket()?.state, 'queued')
    assert.deepEqual(
      x.claim().map(c => c.branch),
      [X],
    )
  }
})

test('merge-stream.sh run by itself records the branch its gate failed, and none for a gate without a verdict', async t => {
  for (const [args, gate, failed] of [
    [[], 'exit 1', true],
    [[], 'exit 75', false],
    [['--train'], 'exit 1', true],
  ] as const) {
    const fx = makeMergeLockRepo(t)
    const state = dirname(fx.lockDir)
    const [script, branch, ...opts] = fx.argv
    const argv = [script!, ...args, branch!, ...opts.slice(0, -1), gate]
    const r = await runChild(t, fx, 'bash', argv, { KOVO_STATE_DIR: state })
    assert.notEqual(r.code, 0, r.stderr)
    const head = execFileSync('git', ['-C', fx.repo, 'rev-parse', branch!], { encoding: 'utf8' })
    assert.deepEqual(
      [...readBranchFailures(state, branch!).lastFailedMs.keys()],
      failed ? [head.trim()] : [],
      `${args.join(' ')} ${gate}: ${r.stdout}${r.stderr}`,
    )
  }
})

/** Shell text that pushes a repair of `branch`: a new commit on it, as a worker does. */
const pushRepair = (repo: string, branch: string) =>
  `git -C '${repo}' update-ref refs/heads/${branch} ` +
  `"$(git -C '${repo}' commit-tree '${branch}^{tree}' -p '${branch}' -m repair)"`

test('merge-stream.sh records the head its gate ran on, whenever a repair is pushed', async t => {
  for (const [what, args, when] of [
    ['a group run, pushed while the gate runs', ['--train'], 'gate'],
    ['a direct run, pushed while the gate runs', [], 'gate'],
    ['a direct run, pushed after it first read the branch', [], 'checkout'],
  ] as const) {
    const fx = makeMergeLockRepo(t)
    const state = dirname(fx.lockDir)
    const [script, branch, ...opts] = fx.argv
    const gated = join(state, 'gated')
    const push = pushRepair(fx.repo, branch!)
    if (when === 'checkout')
      // Runs when the run makes its merge checkout, which is after it took the locks.
      writeFileSync(
        join(fx.repo, '.git', 'hooks', 'post-checkout'),
        `#!/bin/sh\nunset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE\n` +
          `[ -e '${state}/pushed' ] && exit 0\ntouch '${state}/pushed'\n${push}\n`,
        { mode: 0o755 },
      )
    const gate = `git log --format=%H > '${gated}'; ${when === 'gate' ? push : ':'}; exit 1`
    const argv = [script!, ...args, branch!, ...opts.slice(0, -1), gate]
    const r = await runChild(t, fx, 'bash', argv, { KOVO_STATE_DIR: state })
    const rev = (ref: string) =>
      execFileSync('git', ['-C', fx.repo, 'rev-parse', ref], { encoding: 'utf8' }).trim()
    const [old, repair] = [rev(`${branch}^`), rev(branch!)]
    assert.notEqual(old, fx.baseSha, `control: a repair was pushed (${what}): ${r.stderr}`)
    const judged = readFileSync(gated, 'utf8').includes(repair) ? repair : old
    assert.equal(judged, when === 'checkout' ? repair : old, `control: ${what}`)
    assert.deepEqual([...readBranchFailures(state, branch!).lastFailedMs.keys()], [judged], what)
  }
})
