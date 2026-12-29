/**
 * The red-revert lane when `main-red.lock` names several reds. It searches the culprit of what is red on the lock's
 * `sha=` only. A test the lock merely holds (red under an older stamp) never blocks that search, still blocks the clear,
 * and gets its own search once the newest red is gone.
 *
 * Two independent reds whose revert gates each fail on the other one: both culprits are reverted by one gated branch, and
 * main is green. When that cannot be, the lane ends with one line: the same red set is never searched twice on one head.
 * Real git repo, lock, proof and ledger (helpers/red-revert-rig.ts); one case runs the real merge-batch child.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { readRedLock, stampRedLock } from '../scripts/lib/main-red-lock-ownership.mts'
import { conclusive } from '../scripts/lib/merge-infra-verdict.mts'
import {
  attemptRedRevert,
  defaultRedRevertDeps,
  type RedRevertDeps,
  settleOwedReopen,
} from '../scripts/lib/merge-train-red-revert.mts'
import {
  readRedRevertRecord,
  redRevertStatusLine,
} from '../scripts/lib/merge-train-red-revert-record.mts'
import { LOCK, OTHER, TEST_FILE, twoRedRig } from './helpers/red-revert-rig.ts'

type TwoReds = ReturnType<typeof twoRedRig>

/**
 * A revert gate that runs both tests, and settles as merge-batch does: a pass lands and proves the lock; a red whose every
 * test also fails on main is MAIN_RED and re-stamps the lock with those (merge-batch-main-red.mts `lockRedBase`); any other
 * red is GATE_FAILED. `alsoFails(tip)`: a test of its own that fails there and passes on main.
 */
function gating(r: TwoReds, alsoFails: (tip: string) => boolean = () => false): RedRevertDeps {
  const failing = (rev: string) =>
    [TEST_FILE, OTHER].filter(f => r.git('show', `${rev}:${f}`) === 'broken')
  return {
    ...r.deps,
    runMergeBatch: async (branch, sha, token) => {
      const row = { verdict: 'reported', sha, note: '', fault: null } as const
      const red = failing(sha)
      if (!red.length && !alsoFails(sha)) return r.deps.runMergeBatch(branch, sha, token)
      r.gateCalls.push(branch)
      if (alsoFails(sha) || red.some(f => !failing('main').includes(f)))
        return { ...row, status: 'GATE_FAILED' }
      r.stamp(r.git('rev-parse', 'main'), red)
      return { ...row, status: 'MAIN_RED' }
    },
  }
}

const tickets = (r: TwoReds) => {
  const q = JSON.parse(readFileSync(r.queueFile, 'utf8')) as {
    entries: { branch: string; state: string; status?: string }[]
  }
  return Object.fromEntries(q.entries.map(e => [e.branch, e.status ?? e.state]))
}
const failClosedLines = (r: TwoReds) =>
  r.lines.filter(l => l.startsWith('RED_REVERT_FAIL_CLOSED')).length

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

test('two culprits whose revert gates fail on each other are reverted by one gated branch', async t => {
  const r = twoRedRig(t, [])
  r.stamp(r.fixHead, [OTHER])
  const deps = gating(r)
  for (let i = 0; i < 6 && existsSync(r.lockFile); i += 1) await r.wake(deps)
  assert.deepEqual(r.onMain(), ['ok', 'ok'], r.log())
  assert.equal(existsSync(r.lockFile), false, r.log())
  assert.equal(r.gateCalls.length, 2, r.gateCalls.join(' '))
  assert.deepEqual(tickets(r), {
    'agents/culprit': 'REVERTED_RED',
    'agents/breaks-other': 'REVERTED_RED',
    'agents/fix-forward': 'landed',
  })
})

test('a queue that cannot be written when a joint revert lands: both tickets stay owed until re-opened', async t => {
  const r = twoRedRig(t, [])
  r.stamp(r.fixHead, [OTHER])
  const queue = readFileSync(r.queueFile, 'utf8')
  const deps = gating(r)
  const rec = await r.wake({
    ...deps,
    runMergeBatch: async (branch, sha, token) => {
      const row = await deps.runMergeBatch(branch, sha, token)
      if (row.status === 'MERGED') writeFileSync(r.queueFile, '{ torn')
      return row
    },
  })
  assert.ok(rec?.outcome === 'REVERTED', r.log())
  assert.deepEqual([rec.culprit, rec.joined.map(j => j.culprit)], [r.red, [r.breaksOther]])
  const line = redRevertStatusLine(readRedRevertRecord(r.stateDir)) ?? ''
  assert.match(line, / ticket=owed:agents\/culprit joined=\w+ ticket=owed:agents\/breaks-other /)
  assert.equal(settleOwedReopen(deps), false)
  writeFileSync(r.queueFile, queue)
  assert.equal(settleOwedReopen(deps), true)
  assert.equal(tickets(r)['agents/culprit'], 'REVERTED_RED')
  assert.equal(tickets(r)['agents/breaks-other'], 'REVERTED_RED')
})

test('a record written before joint reverts still parses, and still settles its lock and its ticket', async t => {
  const r = twoRedRig(t, [])
  r.stamp(r.fixHead, [OTHER])
  const deps = { ...r.deps, greenBound: () => null }
  assert.equal((await r.wake(deps))?.outcome, 'FAIL_CLOSED')
  const file = join(r.stateDir, 'red-revert.json')
  const {
    lockId: _l,
    head: _h,
    searched: _s,
    settled: _t,
    ...old
  } = readRedRevertRecord(r.stateDir)!
  writeFileSync(file, JSON.stringify(old))
  assert.equal(await r.wake(deps), null, 'the same lock content is not attempted again')
  const { reason: _r, detail: _d, ...base } = old as Record<string, unknown>
  const ticket = {
    kind: 'owed',
    branch: 'agents/culprit',
    sha: r.git('rev-parse', 'agents/culprit'),
  }
  const reverted = { outcome: 'REVERTED', revertBranch: 'agents/revert-x', revertSha: r.red }
  const landed = { culprit: r.red, landedSha: r.red, ticket: { ...ticket, reason: 'reverted' } }
  writeFileSync(file, JSON.stringify({ ...base, ...reverted, ...landed }))
  assert.match(redRevertStatusLine(readRedRevertRecord(r.stateDir)) ?? '', /ticket=owed:agents/)
  assert.equal(settleOwedReopen(deps), true)
  assert.equal(tickets(r)['agents/culprit'], 'REVERTED_RED')
})

test('a joint revert whose own gate fails never lands, and is not searched again on that head', async t => {
  const r = twoRedRig(t, [])
  r.stamp(r.fixHead, [OTHER])
  // Reverting both breaks a third test that passes on main: a verdict on the revert itself.
  const both = (tip: string) => [TEST_FILE, OTHER].every(f => r.git('show', `${tip}:${f}`) === 'ok')
  const deps = gating(r, both)
  for (let i = 0; i < 6; i += 1) await r.wake(deps)
  assert.equal(r.git('rev-parse', 'main'), r.fixHead, 'main did not move')
  assert.equal(r.gateCalls.length, 2, r.log())
  assert.equal(failClosedLines(r), 1, r.log())

  // Other gates of the same head name the reds in turn: each set was searched there.
  for (const red of [OTHER, TEST_FILE, OTHER]) {
    r.stamp(r.fixHead, [red])
    assert.equal(await r.wake(deps), null)
  }
  assert.equal(r.gateCalls.length, 2, r.log())

  r.git('commit', '-q', '--allow-empty', '-m', 'main moves')
  r.stamp(r.git('rev-parse', 'main'), [OTHER])
  assert.equal((await r.wake(deps))?.outcome, 'FAIL_CLOSED', 'a new head is searched')
  assert.equal(r.gateCalls.length, 4)
})

test('a revert refused only because a hold replaced its lock is attempted again under the next lock on that head', async t => {
  const r = twoRedRig(t, [TEST_FILE])
  r.stamp(r.fixHead, [OTHER])
  const held: RedRevertDeps = {
    ...r.deps,
    runMergeBatch: async (branch, sha) => {
      r.gateCalls.push(branch)
      stampRedLock(r.lockFile, `sha=${r.fixHead}\nfailed_tests=${OTHER}\nreason=hold\n`, 'replace')
      const note = 'a foreign red lock'
      return { verdict: 'reported', status: 'BLOCKED_RED_MAIN', sha, note, fault: null }
    },
  }
  const refused = await r.wake(held)
  assert.ok(refused?.outcome === 'FAIL_CLOSED' && refused.reason === 'land_failed', r.log())
  const onHold = await r.wake(r.deps)
  assert.ok(onHold?.outcome === 'FAIL_CLOSED' && onHold.reason === 'unsupported_source', r.log())
  assert.equal(await r.wake(r.deps), null, 'the hold itself is attempted once')

  rmSync(r.lockFile) // the operator lifts the hold; the next train gate finds the same red on the same head
  r.stamp(r.fixHead, [OTHER])
  assert.equal(r.culpritOf(await r.wake(r.deps)), r.breaksOther)
  assert.deepEqual(r.onMain(), ['fixed', 'ok'])
})

test('an attempt that ended before any probe settles nothing for the next lock on that head', async t => {
  const r = twoRedRig(t, [TEST_FILE])
  r.stamp(r.fixHead, [OTHER])
  const rec = await r.wake({ ...r.deps, greenBound: () => null })
  assert.ok(rec?.outcome === 'FAIL_CLOSED' && rec.reason === 'no_green_bound', r.log())
  assert.equal(await r.wake(r.deps), null, 'the same lock is attempted once')
  rmSync(r.lockFile)
  r.stamp(r.fixHead, [OTHER])
  assert.equal(r.culpritOf(await r.wake(r.deps)), r.breaksOther)
})

test('a second culprit that no revert may touch ends the search with one line', async t => {
  const r = twoRedRig(t, [])
  const queue = readFileSync(r.queueFile, 'utf8')
  writeFileSync(r.queueFile, queue.replace('"state":"landed"', '"state":"dropped"')) // its ticket is gone: a direct commit
  r.stamp(r.fixHead, [OTHER])
  const deps = gating(r)
  for (let i = 0; i < 6; i += 1) await r.wake(deps)
  assert.equal(r.git('rev-parse', 'main'), r.fixHead)
  assert.equal(r.gateCalls.length, 1, r.log())
  assert.equal(failClosedLines(r), 1, r.log())
  assert.match(r.log(), /RED_REVERT_FAIL_CLOSED reason=direct_commit_culprit/)
  assert.ok(existsSync(r.lockFile))
})

test('a revert that does not cure its own red is a verdict, never stacked', async t => {
  const r = twoRedRig(t, [])
  r.stamp(r.fixHead, [OTHER])
  const deps: RedRevertDeps = {
    ...r.deps,
    runMergeBatch: async (branch, sha) => {
      r.gateCalls.push(branch)
      r.stamp(r.fixHead, [OTHER, TEST_FILE])
      return { verdict: 'reported', status: 'MAIN_RED', sha, note: '', fault: null }
    },
  }
  const rec = await r.wake(deps)
  assert.ok(rec?.outcome === 'FAIL_CLOSED' && rec.reason === 'land_failed', r.log())
  assert.equal(r.gateCalls.length, 1)
})

test('a fault at the joint gate backs off and is retried, whichever red the lock names by then', async t => {
  const r = twoRedRig(t, [])
  r.stamp(r.fixHead, [OTHER])
  const deps = gating(r)
  const faulting: RedRevertDeps = {
    ...deps,
    runMergeBatch: async (branch, sha, token) => {
      if (r.gateCalls.length % 2 === 0) return deps.runMergeBatch(branch, sha, token)
      r.gateCalls.push(branch)
      throw new Error('spawn merge-batch: spawn EAGAIN')
    },
  }
  assert.equal((await r.wake(faulting))?.outcome, 'INFRA_RETRY', r.log())
  assert.deepEqual(r.named().failedTests, [TEST_FILE], 'the first gate re-stamped the lock')
  assert.equal(await attemptRedRevert(faulting), null, 'inside the backoff')
  const again = await r.wake(faulting)
  assert.ok(again?.outcome === 'INFRA_RETRY' && again.attempt === 2, r.log())
  await r.wake(deps)
  assert.deepEqual(r.onMain(), ['ok', 'ok'], r.log())
})

test('real merge-batch child: both culprits land reverted on a green main', async t => {
  const r = twoRedRig(t, [])
  const { repo, stateDir, queueFile } = r.deps
  const root = join(repo, '..')
  // The runner every gate and base re-run uses: it runs the named tests, or both.
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(
    join(repo, 'scripts/run-fast-tests.sh'),
    `files='${TEST_FILE},${OTHER}'; [ "$1" = --files ] && files="$2"; rc=0\n` +
      'for f in ${files//,/ }; do\n' +
      '  if grep -q broken "$f"; then echo "TEST_FAIL $f: 1 of 1 test(s) failed: case"; rc=1; else echo "PASS $f: 1 passed"; fi\n' +
      'done; exit $rc\n',
  )
  r.git('add', '-A')
  r.git('commit', '-q', '-m', 'the runner')
  r.stamp(r.git('rev-parse', 'HEAD'), [OTHER])
  const lockFile = join(stateDir, 'main-red.lock')
  renameSync(r.lockFile, lockFile)
  const pool = join(root, 'pool.json')
  writeFileSync(pool, JSON.stringify({ nodes: [{ name: 'local', local: true }] }))
  const inherited = Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_'))
  const env = {
    ...Object.fromEntries(inherited),
    KOVO_MERGE_BATCH_GATE_CMD: 'bash scripts/run-fast-tests.sh',
    ...{ KOVO_NO_OPUS_REVIEW: '1', KOVO_STATE_DIR: stateDir, KOVO_GATE_STATE_DIR: stateDir },
    ...{ KOVO_TMPDIR: join(root, 'tmp'), KOVO_POOL_CONFIG: pool },
    KOVO_POOL_LEASES_PATH: join(root, 'leases.json'),
  }
  const { log, acquireLock, landingWait } = r.deps
  const io = { lockFile, stateDir, queueFile, env, acquireLock, log }
  const production = await defaultRedRevertDeps(
    { repo, base: 'main', remoteGate: 'local', push: false },
    { ...io, abortSignal: landingWait.signal },
  )
  const { greenBound, rerunOnBase, now } = r.deps
  const deps: RedRevertDeps = { ...production, greenBound, rerunOnBase, landingWait, now }
  const rec = await attemptRedRevert(deps)
  assert.equal(rec?.outcome, 'REVERTED', `${JSON.stringify(rec)}\n${r.log()}`)
  assert.deepEqual(r.onMain(), ['ok', 'ok'])
  assert.equal(existsSync(lockFile), false, 'the landing proved the lock')
})

/** Proof re-runs of OTHER and TEST_FILE as kernel suites: `other(n)`, whether OTHER fails in the n-th run. */
async function kernelProof(r: TwoReds, other: (run: number) => boolean) {
  for (const f of [TEST_FILE, OTHER]) writeFileSync(join(r.deps.repo, f), '// @kernel\n') // the lane reads tags here
  let run = 0
  Object.assign(r.lock, {
    rerunOnBase: (async req => {
      run += 1
      req.ranOn('h1')
      const red = req.files.filter(f => f === TEST_FILE || other(run))
      return conclusive(Object.fromEntries(red.map(f => [f, ['case']])))
    }) satisfies RedRevertDeps['rerunOnBase'],
  })
  const rec = await r.wake({ ...r.deps, greenBound: () => null })
  return { rec, runs: () => run }
}

test('a kernel suite that passed every confirm run is not open: the one still red gets its own search', async t => {
  const r = twoRedRig(t, [])
  r.stamp(r.red, [TEST_FILE])
  r.stamp(r.breaksOther, [OTHER]) // main moved since; OTHER passes there now, TEST_FILE is still red
  const { runs } = await kernelProof(r, () => false)
  assert.deepEqual(
    r.named(),
    { sha: r.fixHead, failedTests: [TEST_FILE], heldTests: [OTHER] },
    r.log(),
  )
  assert.equal(runs(), 3, 'the bar: every confirm run')
  const rec = await r.wake({ ...r.deps, greenBound: () => null })
  assert.deepEqual(rec?.tests, [TEST_FILE])
})

test('a kernel suite that fails any confirm run stays red, also beside another red one', async t => {
  const r = twoRedRig(t, [])
  r.stamp(r.red, [TEST_FILE])
  r.stamp(r.breaksOther, [OTHER])
  await kernelProof(r, run => run === 3)
  assert.deepEqual(r.named(), { sha: r.breaksOther, failedTests: [OTHER], heldTests: [TEST_FILE] })
  assert.match(r.log(), /RED_LOCK_KEPT .*reason=still_red tests=.*other\.test\.ts/)
})
