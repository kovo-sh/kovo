/**
 * Every pre-queue check starts on the tests-only machines and waits up to MAC_WAIT_MS for one before Linux takes the work
 * (scripts/lib/pre-enqueue-mac-wait.mts). The real check in a process of its own over a scripted pool and a clock the test
 * moves (helpers/placed-check-rig.ts).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { appendFileSync, existsSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { readLeaseSnapshot } from '../scripts/lib/pool-leases.mjs'
import { MAC_WAIT_MS, refusalPasses } from '../scripts/lib/pre-enqueue-mac-wait.mts'
import { shardLineBoard } from '../scripts/lib/pre-enqueue-shard-line.mts'
import { allRan, BRANCH, kinds, MAC2, onMacs, rigFor, TESTS } from './helpers/placed-check-rig.ts'
import { IDLE_PROBE } from './helpers/pool-probe-fixture.ts'
import { startForTest } from './helpers/spawn-async.ts'
import {
  KERNEL_FILE,
  LINUX,
  MAC,
  PRIMARY,
  ranOn,
  type RigRun,
} from './helpers/tests-only-fanout-rig.ts'

const SCHEDULER = fileURLToPath(new URL('../scripts/pool-scheduler.mjs', import.meta.url))
const PASS = { checksInTurn: ['pass'] } as const
type Rig = ReturnType<typeof rigFor>
const onWorker = (runs: readonly RigRun[]) => runs.filter(r => r.node === PRIMARY)

/** Both machines are busy until `free`. */
function busyMacs(rig: Rig) {
  const leases = [rig.take(MAC), rig.take(MAC2)]
  return { free: () => leases.forEach(rig.drop) }
}
/** Real time enough for the check to ask the pool a few times. */
const asked = (ms = 4000) => {
  const at = Date.now() + ms
  return () => Date.now() > at
}
/** What stands on the boards beside the lease ledger that hold a place for a waiting job. */
const waiters = (rig: Rig) =>
  ['pool-admission-waiters', 'pool-pick-line'].flatMap(board => {
    const dir = join(rig.dir, board)
    return existsSync(dir)
      ? readdirSync(dir, { recursive: true }).filter(f => /json$/.test(String(f)))
      : []
  })
const checkLeases = (rig: Rig) =>
  readLeaseSnapshot({ env: rig.env }).leases.filter(l => l.jobKind !== 'generic')
/** The check as a process that the test may kill. */
function start(t: TestContext, rig: Rig) {
  writeFileSync(rig.scriptPath, JSON.stringify(PASS))
  writeFileSync(rig.runsLog, '')
  const args = ['--input-type=module', '-e', rig.program]
  return startForTest(t, process.execPath, args, { cwd: rig.local, env: rig.env })
}

describe('a pre-queue check while a Linux worker is free', { concurrency: 3 }, () => {
  test('a machine is free too: all of it runs there, and no worker is leased', async t => {
    const { result, stderr, runs } = await rigFor(t, { taken: false }).check(PASS)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(onWorker(runs), [])
    assert.deepEqual([...onMacs(runs)].sort(), [...TESTS].sort())
    assert.equal(result.neededWorker, false)
    assert.equal(result.linuxLeaseMs, 0)
    assert.doesNotMatch(stderr, /WORKER_WANTED|POST_JOB_PLACEMENT/)
    assert.match(stderr, / mac_wait_ms=\d+ linux_lease_ms=0 needed_worker=0$/m)
  })

  test('all machines are busy for 20 seconds: it waits, and runs there', async t => {
    const rig = rigFor(t, { taken: false })
    const macs = busyMacs(rig)
    const ready = asked()
    const { result, stderr, before, runs } = await rig.check(PASS, () => {
      if (!ready()) return false
      rig.advance(20_000)
      macs.free()
      return true
    })
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(before, [], 'nothing ran while it waited')
    assert.deepEqual(onWorker(runs), [])
    assert.equal(result.neededWorker, false)
    const waited = result.macWaitMs ?? 0
    assert.ok(waited >= 20_000 && waited < MAC_WAIT_MS, `${waited}`)
  })

  test('all machines are busy for longer: a worker takes the work after 60 seconds, not before', async t => {
    const rig = rigFor(t, { taken: false })
    busyMacs(rig)
    const [first, second] = [asked(), asked(6000)]
    let early = false
    const { result, stderr, before, runs } = await rig.check(PASS, () => {
      if (!early && first()) {
        early = true
        rig.advance(MAC_WAIT_MS - 20_000)
      }
      if (!second()) return false
      assert.deepEqual(checkLeases(rig), [])
      rig.advance(20_000)
      return true
    })
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(before, [])
    assert.deepEqual(kinds(runs, 'checks'), [PRIMARY], 'plan and checks in one run')
    assert.equal(ranOn(runs, PRIMARY).length, TESTS.length)
    assert.equal(result.neededWorker, true)
    assert.ok((result.linuxLeaseMs ?? 0) > 0)
    assert.match(stderr, /PRE_ENQUEUE_WORKER_WANTED reason=/)
  })

  test('the queue still holds files after 60 seconds: a worker joins for them', async t => {
    const rig = rigFor(t, { taken: false })
    const hold = { holdFor: `${PRIMARY}:stream` }
    const script = { ...PASS, [MAC]: hold, [MAC2]: hold }
    const { result, stderr, before, runs } = await rig.check(script, runs => {
      if (!kinds(runs, 'stream').length) return false
      rig.advance(MAC_WAIT_MS)
      return true
    })
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(onWorker(before), [])
    assert.match(stderr, /WORKER_WANTED reason=files in the queue/)
    assert.deepEqual([...new Set(onWorker(runs).map(r => r.kind))], ['stream'])
    assert.ok(ranOn(runs, PRIMARY).length > 0 && onMacs(runs).length > 0)
    assert.equal(result.checksNodeOs, 'darwin')
  })

  test('the checks step needs Linux: the worker is asked for at once and gets only that', async t => {
    const rig = rigFor(t, { taken: false, change: { [KERNEL_FILE]: '// k\n' } })
    // The tests end only after the worker had the time to take some.
    const hold = { holdFor: `${PRIMARY}:checks` }
    const { result, stderr, runs } = await rig.check({ [MAC]: hold, [MAC2]: hold })
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual([...new Set(onWorker(runs).map(r => r.kind))], ['checks'])
    assert.equal(onMacs(runs).length, TESTS.length)
    assert.match(stderr, /WORKER_WANTED reason=the checks step/)
  })

  test('a file kept off the machines: the worker is asked for at once and gets only that file', async t => {
    const rig = rigFor(t, { taken: false })
    const only = 'tests/f3.test.ts'
    const blob = rig.git('rev-parse', `${BRANCH}:${only}`)
    const row = `${JSON.stringify({ file: only, blob })}\n`
    mkdirSync(join(rig.dir, 'state'), { recursive: true })
    writeFileSync(join(rig.dir, 'state', 'tests-only-second-runs.jsonl'), row)
    const hold = { holdFor: `${PRIMARY}:retry` }
    const { result, stderr, runs } = await rig.check({ ...PASS, [MAC]: hold, [MAC2]: hold })
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(ranOn(runs, PRIMARY), [only])
    assert.equal(onMacs(runs).length, TESTS.length - 1)
    assert.deepEqual([...(result.ran ?? [])].sort(), [...TESTS].sort())
  })

  test('landing Docker suites: the worker is asked for at once, and the machines keep the rest', async t => {
    const rig = rigFor(t, { taken: false, change: { Dockerfile: 'FROM scratch\n' } })
    const { result, stderr, runs } = await rig.check(PASS)
    assert.match(stderr, /POST_JOB_PLACEMENT job=work kind=pre-enqueue-check host=rig-primary/)
    assert.doesNotMatch(stderr, /WORKER_WANTED/)
    assert.deepEqual(onWorker(runs), [])
    assert.equal(onMacs(runs).length, TESTS.length)
    assert.equal(result.neededWorker, true)
  })

  test('a file fails on a machine: Linux decides it at once', async t => {
    const macs = { fail: ['tests/f1.test.ts'], holdEnd: [] }
    const script = { ...PASS, [MAC]: macs, [MAC2]: macs }
    const { result, stderr, runs } = await rigFor(t, { taken: false }).check(script)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(ranOn(runs, PRIMARY), ['tests/f1.test.ts'])
    assert.ok((result.macWaitMs ?? 0) < MAC_WAIT_MS / 2)
  })

  test('a machine is lost with its files: another machine runs them, no worker', async t => {
    const script = { ...PASS, [MAC]: { die: true }, [MAC2]: { holdFor: `${MAC}:stream` } }
    const { result, stderr, runs } = await rigFor(t, { taken: false }).check(script)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(kinds(runs, 'retry'), [MAC2])
    assert.deepEqual(onWorker(runs), [])
  })

  for (const [nodes, waits] of [
    [[MAC, MAC2], false],
    [[MAC], true],
  ] as const)
    test(`busy machines, an older check in line for ${nodes.length} of 2: ${waits ? 'it waits' : 'no wait'}`, async t => {
      const rig = rigFor(t, { taken: false })
      busyMacs(rig)
      const older = { owner: 'older', pid: process.pid, job: 'pre-enqueue-check' }
      const entry = { ...older, priority: 'normal', since: 1, nodes: [...nodes] }
      shardLineBoard(rig.env).put(older.owner, entry)
      const ready = asked()
      const { result, stderr, before, runs } = await rig.check(PASS, () => {
        if (!waits || !ready()) return false
        rig.advance(MAC_WAIT_MS)
        return true
      })
      assert.ok(result.ok && !result.skipped, stderr)
      if (waits) assert.deepEqual(before, [], 'nothing ran before its minute was over')
      assert.deepEqual(kinds(runs, 'checks'), [PRIMARY])
      assert.equal(ranOn(runs, PRIMARY).length, TESTS.length)
      assert.equal((result.macWaitMs ?? 0) >= MAC_WAIT_MS, waits, `${result.macWaitMs}`)
    })

  test('all machines are offline: no wait', async t => {
    const rig = rigFor(t, {
      taken: false,
      probes: { [MAC]: null, [MAC2]: null, [LINUX]: IDLE_PROBE },
    })
    const { result, stderr, runs } = await rig.check(PASS)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.equal(ranOn(runs, PRIMARY).length + ranOn(runs, LINUX).length, TESTS.length)
    assert.ok((result.macWaitMs ?? 0) < 5000, `${result.macWaitMs}`)
  })
})

test('the machines finish while the check waits for a worker: that wait ends', async t => {
  const rig = rigFor(t, { taken: true })
  const hold = { holdFor: 'the-test:queue' }
  let late = false
  const { result, stderr, runs } = await rig.check({ ...PASS, [MAC]: hold, [MAC2]: hold }, runs => {
    if (!late && kinds(runs, 'stream').length) {
      late = true
      rig.advance(MAC_WAIT_MS)
    }
    // The placement waits for a worker now: let the machines go on.
    if (late && waiters(rig).length) {
      const go = { kind: 'queue', node: 'the-test', files: [], phase: 'start' }
      appendFileSync(rig.runsLog, `${JSON.stringify(go)}\n`)
      late = false
    }
    return false
  })
  assert.ok(result.ok && !result.skipped, stderr)
  assert.ok(allRan(runs))
  assert.match(stderr, /host=none reason=unplaced \(settled_without_node\)/)
  assert.equal(result.neededWorker, false)
})

test('a check that waits for a machine holds nothing, changes no placement, and leaves nothing when cancelled', async t => {
  const rig = rigFor(t, { taken: false })
  busyMacs(rig)
  const pick = () => {
    const args = [SCHEDULER, 'pick', '--job', 'coding-worker', '--dry-run', '--json']
    const r = spawnSync(process.execPath, args, { env: rig.env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout) as { action: string; node: string }
  }
  const alone = pick()
  assert.equal(alone.action, 'place')
  const { child, output } = start(t, rig)
  const line = () =>
    existsSync(join(rig.dir, 'pool-shard-line')) &&
    readdirSync(join(rig.dir, 'pool-shard-line')).length > 0
  while (!line()) {
    assert.equal(child.exitCode, null, output())
    await delay(50)
  }
  assert.deepEqual(pick(), alone)
  assert.deepEqual(checkLeases(rig), [])
  assert.deepEqual(waiters(rig), [])
  child.kill('SIGKILL')
  const left = () => readdirSync(join(rig.dir, 'tmp')).filter(f => f.includes('mac-first'))
  while (left().length > 0 || line()) await delay(50)
  assert.deepEqual(checkLeases(rig), [])
  assert.deepEqual(waiters(rig), [])
  assert.deepEqual(rig.runs(), [])
})

test('refusalPasses: a machine whose own CI job runs is worth the wait, one that is gone is not', () => {
  assert.equal(refusalPasses({}, null), true)
  assert.equal(refusalPasses({ offlineReason: 'ci_busy' }, 'offline'), true)
  assert.equal(refusalPasses({}, 'scan_running'), true)
  assert.equal(refusalPasses({ offlineReason: 'ci_busy_missing' }, 'offline'), false)
  assert.equal(refusalPasses({ offlineReason: 'ssh_failed' }, 'offline'), false)
  assert.equal(refusalPasses({}, 'disk_low'), false)
})
