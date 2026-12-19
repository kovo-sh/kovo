/**
 * Flaky owners are liveness claims and new fix workers are paced by real pool headroom. Real processes end to end:
 * `scripts/merge-batch.mjs` against tests/helpers/flaky-merge-batch-sandbox.ts. That sandbox has an ssh-shim
 * compute pool whose probe admits a fixed number of coding-workers, plus a stub dispatcher that stays alive.
 * `scripts/merge-queue-daemon.mjs --status` shows the deferrals.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { appendFlakyRows, flakyStream, readFlakyRows } from '../scripts/lib/flaky-test-ledger.mts'
import { flakyMergeBatchSandbox } from './helpers/flaky-merge-batch-sandbox.ts'

const sha = (n: number) => n.toString(16).padStart(4, '0').repeat(10)
const file = (i: number) => `tests/chronic-${String(i).padStart(2, '0')}.test.ts`

/** A pid that existed and has exited (never reused within the test's lifetime in practice). */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  })
  return Number(r.stdout)
}

test('10 recurring files, headroom for 2 -> 2 dispatched (most recurrent first), 8 deferred with a reason', t => {
  const s = flakyMergeBatchSandbox(t, { availGb: 14 })
  // file(i) recurs on 2 + (i % 3) distinct SHAs: files 2, 5, 8 on 4 (one sweep: equal recency, path order breaks the tie).
  for (let i = 0; i < 10; i++)
    s.seed(
      file(i),
      Array.from({ length: 2 + (i % 3) }, (_, k) => sha(i * 10 + k)),
      1 + i,
    )
  const err = s.mergeBatch()
  const owners = s.dispatched().map(r => r.test)
  assert.deepEqual(owners.sort(), [file(2), file(5)], err)
  const deferredLines = err.split('\n').filter(l => l.startsWith('FLAKY_DEFERRED '))
  assert.equal(deferredLines.length, 8, err)
  for (const l of deferredLines)
    assert.match(l, /rank=\d+\/10 distinct_shas=\d .*reason=pool headroom: pool_saturated$/)
  assert.match(deferredLines[0], new RegExp(`test=${file(8)} .*rank=3/10 distinct_shas=4`))
  const deferredRows = readFlakyRows(s.stateDir).filter(r => r.kind === 'flaky_deferred')
  assert.equal(deferredRows.length, 8)
  const status = s.status()
  assert.equal(status.match(/deferred=pool headroom: pool_saturated/g)?.length, 8, status)
  assert.match(status, new RegExp(`${file(5)} .*owner=${flakyStream(file(5))}`))

  // A saturated pool: deferred tests are retried without fresh rows; same reason -> no duplicate rows, no owners.
  s.setAvailGb(8)
  const saturated = s.mergeBatch()
  assert.equal(
    saturated.split('\n').filter(l => l.startsWith('FLAKY_DEFERRED ')).length,
    8,
    saturated,
  )
  assert.equal(readFlakyRows(s.stateDir).filter(r => r.kind === 'flaky_deferred').length, 8)
  assert.equal(s.dispatched().length, 2)
  // Headroom for 2 again: the next two by rank get owners, still without any fresh flaky row.
  s.setAvailGb(14)
  s.mergeBatch()
  assert.deepEqual(
    s
      .dispatched()
      .map(r => r.test)
      .slice(2)
      .sort(),
    [file(1), file(8)],
  )
  assert.equal(s.status().match(/deferred=pool headroom/g)?.length, 6)
})

test('dead owner without branch commits is reclaimed; dead owner with commits and live owner are kept', t => {
  const s = flakyMergeBatchSandbox(t, { availGb: 32 })
  const [orphan, progressed, live] = [file(1), file(2), file(3)]
  const ts = '2026-12-12T00:30:00.000Z'
  const owner = (test: string, pid: number) => ({
    kind: 'flaky_dispatched' as const,
    test,
    stream: flakyStream(test),
    pid,
    log: '/x.log',
    ts,
  })
  appendFlakyRows(s.stateDir, [
    owner(orphan, deadPid()),
    owner(progressed, deadPid()),
    owner(live, process.pid),
  ])
  s.git('checkout', '-q', '-b', `agents/${flakyStream(progressed)}`)
  s.commit('wip: deterministic clock')
  s.git('checkout', '-q', 'main')
  for (const [i, f] of [orphan, progressed, live].entries())
    s.seed(f, [sha(i * 10), sha(i * 10 + 1)], 1 + i)
  const err = s.mergeBatch()
  assert.match(
    err,
    new RegExp(`FLAKY_RECLAIM test=${orphan} stream=${flakyStream(orphan)} dead_pid=\\d+`),
  )
  assert.doesNotMatch(err, new RegExp(`FLAKY_RECLAIM test=(${progressed}|${live})`))
  const fresh = s.dispatched().filter(r => r.ts !== ts)
  assert.deepEqual(
    fresh.map(r => r.test),
    [orphan],
    err,
  )
  // The reclaimed owner is the live stub dispatcher now: the next run keeps it.
  s.seed(orphan, [sha(99)], 9)
  assert.doesNotMatch(s.mergeBatch(), /FLAKY_RECLAIM/)
  assert.equal(s.dispatched().filter(r => r.ts !== ts).length, 1)

  // Teardown may signal the stub's process group. The seeded owners are outside its custody.
  const kill = process.kill.bind(process)
  const killStub = t.mock.method(
    process,
    'kill',
    (pid: number, signal?: NodeJS.Signals | number) => {
      assert.equal(pid, -fresh[0].pid)
      return kill(pid, signal)
    },
  )
  t.after(() => assert.equal(killStub.mock.callCount(), 1))
})
