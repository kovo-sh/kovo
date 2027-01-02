/**
 * Once a gate or a container suite of a branch failed, a head of it shares a landing group only if that same head passed
 * a whole check after its own last failure (scripts/lib/branch-failure-record.mts). First the rule alone, then the real
 * ledger, enqueue, claim, settlement and re-check over a temp queue dir.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  type BranchFailures,
  type HeadCheck,
  mayShareGroup,
  noteBranchFailure,
  readBranchFailures,
} from '../scripts/lib/branch-failure-record.mts'
import * as trainQueue from '../scripts/lib/merge-train-queue.mjs'
import { dropBranch, enqueueBranch, readQueue } from '../scripts/lib/merge-train-queue-store.mts'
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
/** Two stamps a real train never makes in the same millisecond. */
const tick = () => new Promise(r => setTimeout(r, 4))
type Claim = { branch: string; sha: string }

test('the rule: may this head share a group?', () => {
  const at = (minute: number) => new Date(Date.UTC(2027, 0, 2, 0, minute)).toISOString()
  const failures = (heads: Record<string, number>, unreadable = false): BranchFailures => ({
    lastFailedMs: new Map(Object.entries(heads).map(([sha, m]) => [sha, Date.parse(at(m))])),
    unreadable,
  })
  const check = (kind: string, minute: number, more: Partial<HeadCheck> = {}): HeadCheck => ({
    ...{ at: at(minute), askedAt: null, verdict: { kind }, isWhole: kind === 'passed', ...more },
  })
  const rows: readonly [string, BranchFailures, HeadCheck | null, 'may_share' | 'alone'][] = [
    ['no failure, no check', failures({}), null, 'may_share'],
    ['no failure, containers left', failures({}), check('containers_left', 5), 'may_share'],
    ['another head failed, no check', failures({ old: 1 }), null, 'alone'],
    [
      'another head failed, containers left',
      failures({ old: 1 }),
      check('containers_left', 5),
      'alone',
    ],
    ['another head failed, no verdict', failures({ old: 1 }), check('inconclusive', 5), 'alone'],
    ['another head failed, check failed', failures({ old: 1 }), check('failed', 5), 'alone'],
    [
      'a pass that is not whole',
      failures({ old: 1 }),
      check('passed', 5, { isWhole: false }),
      'alone',
    ],
    ['a whole pass', failures({ old: 1 }), check('passed', 5), 'may_share'],
    [
      'a whole pass, then another head failed',
      failures({ old: 9 }),
      check('passed', 5),
      'may_share',
    ],
    [
      'a whole pass after its own failure',
      failures({ old: 9, head: 4 }),
      check('passed', 5),
      'may_share',
    ],
    ['a whole pass before its own failure', failures({ head: 6 }), check('passed', 5), 'alone'],
    ['a whole pass at its own failure', failures({ head: 5 }), check('passed', 5), 'alone'],
    [
      'asked for before its own failure',
      failures({ head: 4 }),
      check('passed', 5, { askedAt: at(3) }),
      'alone',
    ],
    ['a check without a time', failures({ old: 1 }), check('passed', 5, { at: '' }), 'alone'],
    ['an unreadable record', failures({}, true), check('passed', 5), 'alone'],
  ]
  for (const [what, record, row, kind] of rows)
    assert.equal(mayShareGroup(record, 'head', row).kind, kind, what)
})

function train(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-branch-failure-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const record = async (i: number, result: PreEnqueueResult, branch = X, askedAt?: string) => {
    await tick()
    recordPreEnqueueVerdict(dir, { branch, sha: shaOf(i), result, askedAt })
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

test('control: a branch without a failure shares a group for each fact as before', async t => {
  for (const [what, result, rides] of [
    ['verified', PASS, true],
    ['unchecked', null, true],
    ['containers left', LEFT, true],
    ['no machine took its check', UNPLACED, true],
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
    recordPreEnqueueVerdict(x.dir, { branch: X, sha: shaOf(2), result: LEFT })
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
    recordPreEnqueueVerdict(x.dir, { branch: X, sha: shaOf(2), result: PASS })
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
    recordPreEnqueueVerdict(x.dir, { branch: X, sha: shaOf(2), result: DOCKER_FAIL })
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
