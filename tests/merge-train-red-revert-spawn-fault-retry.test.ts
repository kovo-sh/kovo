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
 * And a lock that names several reds: the lane searches the culprit of what is red on the lock's `sha=` only. A test the
 * lock merely holds (red under an older stamp) never blocks that search, still blocks the clear, and gets its own search
 * once the newest red is gone.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { clearProvenRedLock } from '../scripts/lib/main-red-lock-proof.mts'
import { readRedLock } from '../scripts/lib/main-red-lock-ownership.mts'
import { writeMainRedLock } from '../scripts/lib/merge-batch-main-red.mts'
import { parseRedLock } from '../scripts/lib/merge-train-red-lock.mts'
import { conclusive, inconclusive } from '../scripts/lib/merge-infra-verdict.mts'
import {
  attemptRedRevert,
  type RedRevertDeps,
  settleOwedReopen,
} from '../scripts/lib/merge-train-red-revert.mts'
import {
  type RedRevertRecord,
  readRedRevertRecord,
  recordState,
  redRevertStatusLine,
} from '../scripts/lib/merge-train-red-revert-record.mts'

const IDENTITY = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const TEST_FILE = 'tests/x.test.ts'
/** A second test, for locks that name two; green unless a case breaks it. */
const OTHER = 'tests/other.test.ts'

/** `main` red by one landed ticket, its lock, its queue, and a revert gate that lands (or, `spawnFails`, never runs). */
function rig(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'red-revert-spawn-fault-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  // The revert's own git calls (commit-tree) read process.env: give them the identity, never the host's git config.
  const saved = Object.fromEntries(Object.keys(IDENTITY).map(k => [k, process.env[k]]))
  Object.assign(process.env, IDENTITY)
  t.after(() => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'tests'), { recursive: true })
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', env: { ...process.env, ...IDENTITY } })
      .toString()
      .trim()
  git('init', '-q', '-b', 'main')
  for (const f of [TEST_FILE, OTHER]) writeFileSync(join(repo, f), 'ok\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'green')
  const green = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', 'agents/culprit')
  writeFileSync(join(repo, TEST_FILE), 'broken\n')
  git('commit', '-q', '-am', 'culprit change')
  const ticketHead = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/culprit', 'agents/culprit')
  const red = git('rev-parse', 'HEAD')

  const queueFile = join(root, 'queue.json')
  const ticket = { branch: 'agents/culprit', sha: ticketHead, state: 'landed', landedSha: red }
  writeFileSync(
    queueFile,
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries: [ticket] }),
  )
  const lockFile = join(root, 'main-red.lock')
  writeFileSync(
    lockFile,
    `source=merge_batch_main_red\nsha=${red}\nfailed_tests=${TEST_FILE}\nreason=red\n`,
  )
  const stateDir = join(root, 'state')
  mkdirSync(stateDir)

  const clock = { nowMs: Date.parse('2026-01-01T00:00:00.000Z') }
  const gate = { spawnFails: false, onLanded: () => {} }
  const gateCalls: string[] = []
  const lines: string[] = []
  const revertRef = 'refs/heads/agents/revert-' + red.slice(0, 8)
  const deps: RedRevertDeps = {
    repo,
    base: 'main',
    push: false,
    lockFile,
    stateDir,
    queueFile,
    greenBound: () => green,
    // The tree is the test: red wherever x.test.ts is broken, on any host (first and second-host confirmation).
    rerunOnBase: async req => {
      req.ranOn(req.scope.kind === 'any' ? 'h1' : 'h2')
      const red = req.files.filter(f => git('show', `${req.baseSha}:${f}`) === 'broken')
      return conclusive(Object.fromEntries(red.map(f => [f, ['case']])))
    },
    runMergeBatch: async branch => {
      gateCalls.push(branch)
      // Production (defaultRedRevertDeps): a spawn_error exit of the gate child is thrown as this message.
      if (gate.spawnFails) throw new Error('spawn merge-batch: spawn EAGAIN')
      const tip = git('rev-parse', `refs/heads/${branch}`)
      git('update-ref', 'refs/heads/main', tip, red)
      gate.onLanded()
      return { verdict: 'reported', status: 'MERGED', sha: tip, note: '', fault: null }
    },
    clearProvenLock: async () => false, // main is still red: `lockRig` runs the real proof
    landingWait: {
      budgetMs: 0,
      pollMs: 1,
      nowMs: () => clock.nowMs,
      sleep: async () => {},
      signal: new AbortController().signal,
    },
    acquireLock: () => ({ release() {} }),
    log: l => lines.push(l),
    now: () => new Date(clock.nowMs).toISOString(),
  }
  return { deps, git, red, stateDir, queueFile, lockFile, revertRef, lines, gateCalls, clock, gate }
}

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

/** `rig` with the real proof over the same tree-reading re-runs; `runs` counts every re-run of a test or check. */
function lockRig(t: TestContext) {
  const r = rig(t)
  const count = { runs: 0 }
  const rerunOnBase: RedRevertDeps['rerunOnBase'] = req => {
    count.runs += 1
    return r.deps.rerunOnBase(req)
  }
  const broken = (sha: string) => r.git('show', `${sha}:${TEST_FILE}`) === 'broken'
  const { repo, lockFile, now, log } = r.deps
  const deps: RedRevertDeps = {
    ...r.deps,
    rerunOnBase,
    clearProvenLock: (owns, sha) =>
      clearProvenRedLock(
        {
          ...{ repo, lockFile, now, say: log, rerunOnBase: req => deps.rerunOnBase(req) },
          rerunChecksOnBase: async ({ baseSha, phases }) => {
            count.runs += 1
            return conclusive({ failing: new Map(phases.map(p => [p, broken(baseSha)])) })
          },
        },
        sha,
        owns,
      ),
  }
  /** A commit pushed straight to main: `body` is what the locked test (and check) sees there. */
  const push = (body: string) => {
    writeFileSync(join(repo, TEST_FILE), `${body}\n`)
    r.git('commit', '-q', '--allow-empty', '-am', `main is ${body}`)
    return r.git('rev-parse', 'HEAD')
  }
  /** Every later wake (one per hour: past any backoff). */
  const wake = async (d: RedRevertDeps = deps) => {
    r.clock.nowMs += 3_600_000
    return attemptRedRevert(d)
  }
  return { ...r, deps, count, push, wake, log: () => r.lines.join('\n') }
}
type LockRig = ReturnType<typeof lockRig>

const LOCK = (red: string, names = `failed_tests=${TEST_FILE}`) =>
  `source=merge_batch_main_red\nsha=${red}\n${names}\nreason=red\n`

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

/**
 * `lockRig` whose main got a second landing that breaks OTHER, then a ticketed fix-forward writing `fixed`. The gate lands
 * the revert on main and proves the lock there, as merge-batch does (merge-batch-finish.mts).
 */
function twoRedRig(t: TestContext, fixed: readonly string[]) {
  const r = lockRig(t)
  const land = (branch: string, files: readonly string[], body: string) => {
    r.git('checkout', '-q', '-b', branch)
    for (const f of files) writeFileSync(join(r.deps.repo, f), `${body}\n`)
    r.git('commit', '-q', '--allow-empty', '-am', `${branch}: ${files.join(' ')} ${body}`)
    const sha = r.git('rev-parse', 'HEAD')
    r.git('checkout', '-q', 'main')
    r.git('merge', '-q', '--no-ff', '-m', `Merge ${branch}`, branch)
    const landedSha = r.git('rev-parse', 'HEAD')
    const q = JSON.parse(readFileSync(r.queueFile, 'utf8')) as { entries: object[] }
    q.entries.push({ branch, sha, state: 'landed', landedSha })
    writeFileSync(r.queueFile, JSON.stringify(q))
    return landedSha
  }
  const breaksOther = land('agents/breaks-other', [OTHER], 'broken')
  const fixHead = land('agents/fix-forward', fixed, 'fixed')
  const deps: RedRevertDeps = {
    ...r.deps,
    runMergeBatch: async (branch, sha, token) => {
      r.gateCalls.push(branch)
      r.git('merge', '-q', '--ff-only', branch)
      await r.deps.clearProvenLock(cur => cur.token === token, sha)
      return { verdict: 'reported', status: 'MERGED', sha, note: '', fault: null }
    },
  }
  rmSync(r.lockFile)
  const stamp = (baseSha: string, tests: readonly string[], checks: readonly string[] = []) =>
    writeMainRedLock(r.lockFile, { base: 'main', baseSha, tests, checks, at: deps.now() })
  const onMain = () => [TEST_FILE, OTHER].map(f => r.git('show', `main:${f}`))
  const named = () => {
    const { sha, failedTests, heldTests } = parseRedLock(readFileSync(r.lockFile, 'utf8'))
    return { sha, failedTests, heldTests }
  }
  const culpritOf = (rec: RedRevertRecord | null) =>
    rec?.outcome === 'REVERTED' ? rec.culprit : `${rec?.outcome}\n${r.log()}`
  return { ...r, deps, breaksOther, fixHead, stamp, onMain, named, culpritOf }
}

test('a lock re-stamped on a head that repaired one named test still reverts the culprit of the other', async t => {
  const r = twoRedRig(t, [TEST_FILE])
  r.stamp(r.breaksOther, [TEST_FILE, OTHER])
  r.stamp(r.fixHead, [OTHER]) // the full sweep of the fix-forward's head confirmed only OTHER red there
  assert.deepEqual(r.named(), { sha: r.fixHead, failedTests: [OTHER], heldTests: [TEST_FILE] })
  assert.equal(r.culpritOf(await attemptRedRevert(r.deps)), r.breaksOther)
  assert.deepEqual(r.onMain(), ['fixed', 'ok'])
  assert.equal(existsSync(r.lockFile), false, r.log())
})

test('clean twin: a re-stamped lock whose tests all pass on its head reverts nothing', async t => {
  const r = twoRedRig(t, [TEST_FILE, OTHER])
  r.stamp(r.breaksOther, [TEST_FILE, OTHER])
  r.stamp(r.fixHead, [OTHER]) // a bad sweep host
  const rec = await attemptRedRevert(r.deps)
  assert.ok(rec?.outcome === 'FAIL_CLOSED' && rec.reason === 'red_sha_not_red', r.log())
  assert.deepEqual(r.gateCalls, [])
  assert.equal(r.git('rev-parse', 'main'), r.fixHead)
})

test('a held test still red after the newest culprit is reverted keeps the lock, and then gets its own revert', async t => {
  const r = twoRedRig(t, [])
  r.stamp(r.red, [TEST_FILE])
  const token = readRedLock(r.lockFile)?.token
  r.stamp(r.fixHead, [OTHER])
  assert.equal(r.culpritOf(await attemptRedRevert(r.deps)), r.breaksOther, 'the newest red first')
  assert.deepEqual(r.onMain(), ['broken', 'ok'])
  const head = r.git('rev-parse', 'main')
  assert.deepEqual(r.named(), { sha: head, failedTests: [TEST_FILE], heldTests: [OTHER] })
  assert.equal(readRedLock(r.lockFile)?.token, token, 'the same lock')

  assert.equal(r.culpritOf(await attemptRedRevert(r.deps)), r.red, 'then the held one')
  assert.deepEqual(r.onMain(), ['ok', 'ok'])
  assert.equal(existsSync(r.lockFile), false, r.log())
})

test('a held test that cannot be reverted is searched once per red set, not on every wake or head', async t => {
  const r = twoRedRig(t, [])
  r.stamp(r.red, [TEST_FILE])
  r.stamp(r.fixHead, [OTHER])
  const deps = { ...r.deps, greenBound: () => null }
  await attemptRedRevert(deps) // no revert; both are red on the head, so the newest red's one attempt stands
  assert.deepEqual(r.named(), { sha: r.fixHead, failedTests: [OTHER], heldTests: [TEST_FILE] })
  writeFileSync(join(r.deps.repo, OTHER), 'fixed\n')
  r.git('commit', '-q', '-am', 'OTHER repaired by hand')
  const head = r.git('rev-parse', 'HEAD')
  assert.equal(await r.wake(deps), null)
  assert.deepEqual(r.named(), { sha: head, failedTests: [TEST_FILE], heldTests: [OTHER] })
  const rec = await r.wake(deps)
  assert.deepEqual(rec?.tests, [TEST_FILE], 'its own search')
  const runs = r.count.runs
  assert.equal(await r.wake(deps), null)
  assert.equal(r.count.runs, runs, 'one head, one proof')
  r.git('commit', '-q', '--allow-empty', '-m', 'main moves, the same test stays red')
  assert.equal(await r.wake(deps), null, 'no second search')
  assert.equal(r.named().sha, head)
  assert.ok(r.count.runs > runs && existsSync(r.lockFile), 'proven again on the new head')
})

test('a pending revert retry is not lost to the proof that finds a held test red too', async t => {
  const r = twoRedRig(t, [])
  r.stamp(r.red, [TEST_FILE])
  r.stamp(r.fixHead, [OTHER])
  const spawnFails: RedRevertDeps['runMergeBatch'] = async () => {
    throw new Error('spawn merge-batch: spawn EAGAIN')
  }
  const first = await attemptRedRevert({ ...r.deps, runMergeBatch: spawnFails })
  assert.equal(first?.outcome, 'INFRA_RETRY', r.log())
  assert.equal(r.culpritOf(await r.wake(r.deps)), r.breaksOther)
})

test('a lock written before the split searches as before: every named test must be red on its sha', async t => {
  const r = twoRedRig(t, [])
  writeFileSync(r.lockFile, LOCK(r.fixHead, `failed_tests=${OTHER},${TEST_FILE}`))
  assert.deepEqual(r.named().heldTests, [])
  const rec = await attemptRedRevert(r.deps)
  assert.deepEqual(rec?.tests, [OTHER, TEST_FILE])
  assert.ok(rec?.outcome === 'FAIL_CLOSED' && rec.reason === 'ambiguous', r.log())
  assert.ok(existsSync(r.lockFile))
})
