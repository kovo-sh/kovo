/**
 * QA 9bbe1d4c0 P2 (merge-train-red-revert attemptRedRevert): a throw that is no FailClosed verdict (the revert gate's
 * merge-batch child failing to spawn: `spawn merge-batch: <err>`) became a permanent FAIL_CLOSED `error` that was
 * never retried, idling the train on the lock. Faults retry; only verdicts are terminal: it is ledgered INFRA_RETRY
 * (`fault`) with the bounded backoff, the unlanded revert branch is dropped so the retry rebuilds it (never
 * `revert_branch_exists`), and once the gate spawns the retry lands the revert and re-opens the culprit's ticket.
 * Real git repo (a merge landing of one ticket turns `tests/x.test.ts` red); the base re-run reads the tree.
 *
 * Also: no verdict of the lane is final while the lock is live. Whatever ended the attempt, the lock owes a proof on
 * main's current head (main-red-lock-proof.mts), again once main moved, so a green main never stays locked; one head is
 * settled once, and a lock another writer stamped is never proven.
 *
 * And a revert that landed while nobody could read it (`landing_unknown`) still re-opens its tickets, once origin answers
 * (infra-2da7e8da49).
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { conclusive, inconclusive } from '../scripts/lib/merge-infra-verdict.mts'
import {
  attemptRedRevert,
  type RedRevertDeps,
  settleOwedReopen,
} from '../scripts/lib/merge-train-red-revert.mts'
import {
  readRedRevertRecord,
  recordState,
  redRevertStatusLine,
} from '../scripts/lib/merge-train-red-revert-record.mts'
import {
  LOCK,
  type LockRig,
  lockRig,
  OTHER,
  rig,
  TEST_FILE,
  type TwoReds,
  gating,
  tickets,
  twoRedRig,
} from './helpers/red-revert-rig.ts'

test('attemptRedRevert: a merge-batch spawn fault is an INFRA_RETRY, and the retry lands the revert', async t => {
  const { deps, git, red, stateDir, queueFile, revertRef, lines, gateCalls, clock, gate } = rig(t)
  gate.spawnFails = true
  const first = await attemptRedRevert(deps)
  assert.ok(first?.outcome === 'INFRA_RETRY', `${JSON.stringify(first)}\n${lines.join('\n')}`)
  assert.equal(first.reason, 'fault')
  assert.equal(first.culprit, red)
  assert.match(first.detail, /spawn merge-batch: spawn EAGAIN/)
  assert.equal(recordState(first).kind, 'transient')
  assert.deepEqual(readRedRevertRecord(stateDir), first)
  assert.ok(
    lines.some(l => /^RED_REVERT_INFRA_RETRY reason=fault .*attempt=1/.test(l)),
    lines.join('\n'),
  )
  assert.deepEqual(gateCalls, [`agents/revert-${red.slice(0, 8)}`])
  assert.equal(
    git('for-each-ref', revertRef),
    '',
    'the unlanded revert branch is dropped for the retry',
  )

  clock.nowMs += 30_000 // inside the 60s backoff: no attempt
  assert.equal(await attemptRedRevert(deps), null)
  assert.equal(gateCalls.length, 1)

  clock.nowMs += 31_000
  gate.spawnFails = false
  const second = await attemptRedRevert(deps)
  assert.ok(second?.outcome === 'REVERTED', `${JSON.stringify(second)}\n${lines.join('\n')}`)
  assert.equal(second.culprit, red)
  assert.deepEqual(second.ticket, { kind: 'reopened', branch: 'agents/culprit' })
  assert.equal(git('show', `main:${TEST_FILE}`), 'ok', 'main is green again')
  const q = JSON.parse(readFileSync(queueFile, 'utf8')) as {
    entries: Array<{ state: string; status: string }>
  }
  assert.deepEqual([q.entries[0]?.state, q.entries[0]?.status], ['failed', 'REVERTED_RED'])
})

test('a revert gate killed before its verdict row is retried like one that never started; a red gate is final', async t => {
  const { deps, git, red, revertRef, lines, gateCalls, clock } = rig(t)
  const killed: RedRevertDeps = {
    ...deps,
    runMergeBatch: async branch => {
      gateCalls.push(branch)
      return { verdict: 'unreported', status: 'INVALID_SUMMARY rc=137 no json' }
    },
  }
  for (const [attempt, backoffMs] of [
    [1, 60_000],
    [2, 120_000],
  ] as const) {
    const rec = await attemptRedRevert(killed)
    assert.ok(rec?.outcome === 'INFRA_RETRY', `${JSON.stringify(rec)}\n${lines.join('\n')}`)
    assert.deepEqual([rec.reason, rec.culprit, rec.attempt], ['fault', red, attempt])
    assert.match(rec.detail, /INVALID_SUMMARY rc=137 no json fault=no_verdict/)
    assert.equal(Date.parse(rec.retryAt) - clock.nowMs, backoffMs, 'the backoff of every fault')
    assert.equal(git('for-each-ref', revertRef), '', 'the retry builds the branch again')
    assert.equal(await attemptRedRevert(killed), null, 'not before the backoff is over')
    assert.equal(gateCalls.length, attempt)
    clock.nowMs += backoffMs + 1000
  }
  const landed = await attemptRedRevert(deps)
  assert.ok(landed?.outcome === 'REVERTED', lines.join('\n'))
  assert.equal(git('show', `main:${TEST_FILE}`), 'ok')

  const other = rig(t)
  const redGate: RedRevertDeps = {
    ...other.deps,
    runMergeBatch: async () => ({
      ...{ verdict: 'reported', status: 'GATE_FAILED', sha: '', note: '', fault: null },
    }),
  }
  const final = await attemptRedRevert(redGate)
  assert.ok(final?.outcome === 'FAIL_CLOSED' && final.reason === 'land_failed')
  other.clock.nowMs += 86_400_000
  assert.equal(await attemptRedRevert(redGate), null)
})

test('a queue that cannot be written when the revert lands: the ticket stays owed until it is re-opened', async t => {
  const { deps, red, stateDir, queueFile, lockFile, lines, gateCalls, gate } = rig(t)
  const queue = readFileSync(queueFile, 'utf8')
  gate.onLanded = () => writeFileSync(queueFile, '{ torn')
  const rec = await attemptRedRevert(deps)
  assert.ok(rec?.outcome === 'REVERTED' && rec.ticket.kind === 'owed', lines.join('\n'))
  assert.match(redRevertStatusLine(rec) ?? '', / ticket=owed:agents\/culprit /)

  // Still unwritable: a new red lock never replaces the record that remembers the debt.
  writeFileSync(
    lockFile,
    `source=merge_batch_main_red\nsha=${red}\nfailed_tests=${TEST_FILE}\nreason=b\n`,
  )
  assert.equal(await attemptRedRevert(deps), null)
  assert.equal(gateCalls.length, 1)
  assert.deepEqual(readRedRevertRecord(stateDir), rec)

  writeFileSync(queueFile, queue)
  assert.equal(settleOwedReopen(deps), true)
  const q = JSON.parse(readFileSync(queueFile, 'utf8')) as {
    entries: Array<{ state: string; status: string; failedMainSha: string }>
  }
  assert.deepEqual(
    [q.entries[0]?.state, q.entries[0]?.status, q.entries[0]?.failedMainSha],
    ['failed', 'REVERTED_RED', rec.landedSha],
  )
  const settled = readRedRevertRecord(stateDir)
  assert.ok(settled?.outcome === 'REVERTED')
  assert.deepEqual(settled.ticket, { kind: 'reopened', branch: 'agents/culprit' })
})

test('red_sha_not_red: a lock whose own head passes is cleared, not left on a green main', async t => {
  const r = lockRig(t)
  const head = r.push('ok') // one flaky base run locked a green head: nothing fails when it is probed again
  writeFileSync(r.lockFile, LOCK(head))
  const rec = await attemptRedRevert(r.deps)
  assert.ok(rec?.outcome === 'FAIL_CLOSED' && rec.reason === 'red_sha_not_red', r.log())
  await r.wake()
  assert.equal(existsSync(r.lockFile), false, `the lock outlived a green main:\n${r.log()}`)
  assert.deepEqual(r.gateCalls, [], 'nothing was reverted')
})

/** Each verdict that reverts nothing, and how main gets there. */
const NO_REVERT: Record<string, (r: LockRig) => Partial<RedRevertDeps>> = {
  direct_commit_culprit: r => {
    writeFileSync(r.queueFile, readFileSync(r.queueFile, 'utf8').replace('"landed"', '"dropped"'))
    return {}
  },
  no_green_bound: () => ({ greenBound: () => null }),
  unmapped_landing: r => {
    const q = JSON.parse(readFileSync(r.queueFile, 'utf8')) as { entries: { branch: string }[] }
    q.entries.push({ ...q.entries[0]!, branch: 'agents/same-head' })
    writeFileSync(r.queueFile, JSON.stringify(q))
    return {}
  },
  no_failing_tests: r => {
    writeFileSync(r.lockFile, LOCK(r.red, 'failed_jobs=static: a, b'))
    return {}
  },
  land_failed: () => ({
    runMergeBatch: async () => ({
      ...{ verdict: 'reported', status: 'GATE_FAILED', sha: '', note: '', fault: null },
    }),
  }),
}

for (const [reason, arrange] of Object.entries(NO_REVERT))
  test(`${reason}: the lock stays while main is red, is proven once per head, and clears once main is repaired`, async t => {
    const r = lockRig(t)
    const deps = { ...r.deps, ...arrange(r) }
    const rec = await attemptRedRevert(deps)
    assert.ok(
      rec?.outcome === 'FAIL_CLOSED' && rec.reason === reason,
      `${rec?.outcome}\n${r.log()}`,
    )
    assert.ok(existsSync(r.lockFile), 'main is still red')
    const settled = r.count.runs
    await r.wake(deps)
    await r.wake(deps)
    assert.equal(r.count.runs, settled, `the same red head is not proven again:\n${r.log()}`)

    r.push('broken') // main moved and is still red: one more proof, then settled again
    await r.wake(deps)
    assert.ok(existsSync(r.lockFile), r.log())
    const moved = r.count.runs
    assert.ok(moved > settled, 'a moved main is proven again')
    await r.wake(deps)
    assert.equal(r.count.runs, moved)

    r.push('ok')
    await r.wake(deps)
    assert.equal(existsSync(r.lockFile), false, `the lock outlived the repair:\n${r.log()}`)
  })

test('ambiguous: a probe that flips between runs keeps no lock once every named test passes on the head', async t => {
  const r = lockRig(t)
  let flips = 0
  const flipping: RedRevertDeps['rerunOnBase'] = async req => {
    req.ranOn('h1')
    const failed: Record<string, readonly string[]> = flips++ ? {} : { [TEST_FILE]: ['case'] }
    return conclusive(failed)
  }
  Object.assign(r.deps, { rerunOnBase: flipping })
  const rec = await attemptRedRevert(r.deps)
  assert.ok(rec?.outcome === 'FAIL_CLOSED' && rec.reason === 'ambiguous', r.log())
  await r.wake()
  assert.equal(existsSync(r.lockFile), false, r.log())
})

test('landing_unknown: once origin answers again, the lock is proven on what main is then', async t => {
  const r = lockRig(t)
  const deps: RedRevertDeps = {
    ...r.deps,
    push: true, // origin is unreachable (none yet): whether the revert landed cannot be read
    runMergeBatch: async () => ({
      ...{
        verdict: 'unreported',
        status: 'INVALID_SUMMARY rc=137',
        sha: '',
        note: '',
        fault: null,
      },
    }),
  }
  const rec = await attemptRedRevert(deps)
  assert.ok(rec?.outcome === 'FAIL_CLOSED' && rec.reason === 'landing_unknown', r.log())
  await r.wake(deps)
  assert.ok(existsSync(r.lockFile), "main's head is unknown: no verdict")
  const origin = join(r.deps.repo, '..', 'origin.git')
  r.git('init', '-q', '--bare', '-b', 'main', origin)
  r.git('remote', 'add', 'origin', origin)
  r.push('ok')
  r.git('push', '-q', 'origin', 'main')
  r.git('reset', '-q', '--hard', r.red) // the repair is on origin only: the local main lags
  await r.wake(deps)
  assert.equal(existsSync(r.lockFile), false, r.log())
})

/** The gate child dies without a verdict row after its landing reached origin, and origin does not answer. */
function killedAfterPush(r: TwoReds, landed: boolean) {
  const origin = join(r.deps.repo, '..', 'origin.git')
  r.git('init', '-q', '--bare', '-b', 'main', origin)
  r.git('remote', 'add', 'origin', origin)
  r.git('push', '-q', 'origin', 'main')
  const gate = gating(r)
  const deps: RedRevertDeps = {
    ...gate,
    push: true,
    runMergeBatch: async (branch, sha, token) => {
      const failing = [TEST_FILE, OTHER].some(f => r.git('show', `${sha}:${f}`) === 'broken')
      if (failing) return gate.runMergeBatch(branch, sha, token)
      if (landed) r.git('push', '-q', 'origin', `${sha}:refs/heads/main`)
      renameSync(origin, `${origin}.down`)
      return {
        ...{ verdict: 'unreported', status: 'INVALID_SUMMARY rc=137' },
        ...{ sha: '', note: '', fault: null },
      }
    },
  }
  return { deps, back: () => renameSync(`${origin}.down`, origin) }
}

test('a joint revert nobody could read as landed re-opens both tickets, once, when origin holds it', async t => {
  const r = twoRedRig(t, [])
  r.stamp(r.fixHead, [OTHER])
  const { deps, back } = killedAfterPush(r, true)
  const rec = await r.wake(deps)
  assert.ok(rec?.outcome === 'FAIL_CLOSED' && rec.reason === 'landing_unknown', r.log())
  assert.match(
    redRevertStatusLine(readRedRevertRecord(r.stateDir)) ?? '',
    / ticket=landing_unread:agents\/breaks-other ticket=landing_unread:agents\/culprit /,
  )
  // Still unreadable: another lock never replaces the record that remembers the reverts.
  assert.equal(settleOwedReopen(deps), false)
  r.stamp(r.fixHead, [TEST_FILE])
  assert.equal(await r.wake(deps), null)
  assert.deepEqual(readRedRevertRecord(r.stateDir), rec)
  assert.equal(tickets(r)['agents/culprit'], 'landed')

  back()
  assert.equal(settleOwedReopen(deps), true)
  const both = { 'agents/culprit': 'REVERTED_RED', 'agents/breaks-other': 'REVERTED_RED' }
  assert.deepEqual(tickets(r), { ...both, 'agents/fix-forward': 'landed' })
  const now = readRedRevertRecord(r.stateDir)
  const landedSha = r.git('rev-parse', 'origin/main')
  assert.ok(now?.outcome === 'REVERTED', r.log())
  assert.deepEqual([now.culprit, now.landedSha], [r.red, landedSha])
  assert.deepEqual(
    [now, ...now.joined].map(x => x.ticket),
    [
      { kind: 'reopened', branch: 'agents/culprit' },
      { kind: 'reopened', branch: 'agents/breaks-other' },
    ],
  )

  // Once: a ticket that moved on since is not touched again.
  const queue = readFileSync(r.queueFile, 'utf8').replaceAll('"failed"', '"landed"')
  writeFileSync(r.queueFile, queue)
  assert.equal(settleOwedReopen(deps), true)
  assert.equal(readFileSync(r.queueFile, 'utf8'), queue)
})

test('a revert that never reached origin re-opens nothing once origin answers', async t => {
  const r = twoRedRig(t, [])
  r.stamp(r.fixHead, [OTHER])
  const { deps, back } = killedAfterPush(r, false)
  assert.equal((await r.wake(deps))?.outcome, 'FAIL_CLOSED')
  const queue = readFileSync(r.queueFile, 'utf8')
  back()
  assert.equal(settleOwedReopen(deps), true)
  assert.equal(readFileSync(r.queueFile, 'utf8'), queue)
  const now = readRedRevertRecord(r.stateDir)
  assert.ok(now?.outcome === 'FAIL_CLOSED' && now.reason === 'landing_unknown', r.log())
  assert.deepEqual(now.unread, [])
})

test('an operator hold over a green main is never proven or cleared', async t => {
  const r = lockRig(t)
  r.push('ok')
  for (const source of ['', 'source=manual\n']) {
    const hold = `${source}reason=operator hold\nsha=${r.red}\nfailed_tests=${TEST_FILE}\n`
    writeFileSync(r.lockFile, hold)
    await r.wake()
    await r.wake()
    assert.equal(readFileSync(r.lockFile, 'utf8'), hold)
  }
  assert.equal(r.count.runs, 0, r.log())
})

test('a fault never clears the lock and is retried after a backoff', async t => {
  const r = lockRig(t)
  const down = {
    ...r.deps,
    greenBound: () => null,
    rerunOnBase: async () => ((r.count.runs += 1), inconclusive('remote', 'no node')),
  }
  Object.assign(r.deps, { rerunOnBase: down.rerunOnBase })
  r.push('ok')
  await attemptRedRevert(down)
  const runs = r.count.runs
  assert.ok(runs > 0 && existsSync(r.lockFile), r.log())
  r.clock.nowMs += 30_000
  await attemptRedRevert(down)
  assert.equal(r.count.runs, runs, 'inside the backoff nothing is re-run')
  r.clock.nowMs += 31_000
  await attemptRedRevert(down)
  assert.ok(r.count.runs > runs && existsSync(r.lockFile), r.log())
})

test('main that moves during its proof is not cleared on the head it left', async t => {
  const r = lockRig(t)
  r.push('ok')
  const real = r.deps.rerunOnBase
  let moved = ''
  Object.assign(r.deps, {
    greenBound: () => null,
    rerunOnBase: (req: Parameters<typeof real>[0]) => {
      moved ||= r.push('broken')
      return real(req)
    },
  })
  await attemptRedRevert(r.deps)
  assert.ok(existsSync(r.lockFile), `cleared on a head main had left:\n${r.log()}`)
  await r.wake()
  assert.match(r.log(), new RegExp(`RED_LOCK_KEPT .*sha=${moved.slice(0, 12)} reason=still_red`))
  assert.ok(existsSync(r.lockFile))
})
