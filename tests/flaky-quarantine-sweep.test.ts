/**
 * Auto-quarantine owner sweep (QUARANTINE-EXPIRY, scripts/lib/flaky-quarantine-sweep.mts): fake clock, owner liveness
 * and dispatchers over real temp flaky / post-merge ledgers, plus one real-process run of
 * `merge-queue-daemon.mjs --flaky-sweep` then `--status` in the flaky merge-batch sandbox (stub dispatcher).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  type FlakyTestRow,
  appendFlakyRows,
  collectFlakyStatus,
  flakyStatusLines,
  flakyStream,
  readFlakyRows,
} from '../scripts/lib/flaky-test-ledger.mts'
import {
  FLAKY_ESCALATE_LEAD_MS,
  type QuarantineGen,
  type QuarantineSweepDeps,
  autoQuarantineGens,
  flakyEscalationP0Id,
  runQuarantineSweep,
} from '../scripts/lib/flaky-quarantine-sweep.mts'
import {
  type FindingRecord,
  foldLedger,
  ledgerPath,
  readLedger,
} from '../scripts/lib/post-merge-review-ledger.mts'
import { flakyMergeBatchSandbox } from './helpers/flaky-merge-batch-sandbox.ts'
import { quarantineDocOf } from './helpers/quarantine-doc.ts'

const T = 'tests/patch-repair-loop-gate6.test.ts'
const STREAM = flakyStream(T)
const H = 3_600_000
const T0 = Date.parse('2026-12-15T13:15:00.000Z')
const iso = (ms: number) => new Date(ms).toISOString()
const MAIN = 'a'.repeat(40)

function gen(expiresMs: number): QuarantineGen {
  return { test: T, quarantinedAt: iso(T0), expiresAt: iso(expiresMs), cases: ['gate6 race'] }
}

function flakyRow(): FlakyTestRow {
  return {
    kind: 'flaky_test',
    origin: 'gate_rerun',
    id: 'flaky-patch-repair-loop-gate6-aaaaaaaa-1',
    test: T,
    cases: ['gate6 race'],
    baseSha: MAIN,
    fails: 1,
    runs: 3,
    log: '/state/merge-logs/gate.log',
    quarantine: 'quarantined@aaaaaaaaaaaa',
    ts: iso(T0),
  }
}

function harness(t: TestContext, opts: { gens: QuarantineGen[]; live: boolean }) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-flaky-sweep-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const clock = { now: T0 + H }
  let nextPid = 5000
  const calls = { redispatch: [] as string[][], p0: [] as FindingRecord[], said: [] as string[] }
  const world = { gens: opts.gens, live: opts.live }
  appendFlakyRows(stateDir, [
    flakyRow(),
    {
      kind: 'flaky_dispatched',
      test: T,
      stream: STREAM,
      pid: 4999,
      log: '/logs/first.log',
      ts: iso(T0),
    },
  ])
  const deps: QuarantineSweepDeps = {
    repo: stateDir,
    stateDir,
    now: () => clock.now,
    say: l => calls.said.push(l),
    baseSha: () => MAIN,
    readQuarantine: () => quarantineDocOf(world.gens),
    ownerLive: () => world.live,
    ownerVerdict: log => `[kovo-dispatch] DONE exit=1 merge-failed (${log})`,
    redispatch: async (_ctx, rows) => {
      calls.redispatch.push(rows.map(r => r.test))
      const pid = nextPid++
      appendFlakyRows(stateDir, [
        {
          kind: 'flaky_dispatched',
          test: T,
          stream: STREAM,
          pid,
          log: `/logs/${pid}.log`,
          ts: iso(clock.now),
        },
      ])
      return rows.map(r => ({ test: r.test, action: 'dispatch' as const, stream: STREAM, pid }))
    },
    dispatchP0: async f => {
      calls.p0.push(f)
      return [`P0 ${f.id} disabled`]
    },
  }
  const sweep = () => runQuarantineSweep(deps)
  const findings = () => foldLedger(readLedger(ledgerPath(stateDir)).records).findings
  return { stateDir, clock, calls, world, sweep, findings }
}

test('dead owner with no fix: re-dispatched once per sweep, at most 2 times, then one P0', async t => {
  const h = harness(t, { gens: [gen(T0 + 24 * H)], live: false })
  const kinds = async () => (await h.sweep()).map(s => s.kind)
  assert.deepEqual(await kinds(), ['reclaimable'])
  assert.deepEqual(h.calls.redispatch, [[T]])
  h.clock.now += H
  assert.deepEqual(await kinds(), ['reclaimable'])
  assert.deepEqual(h.calls.redispatch, [[T], [T]])
  const attempts = readFlakyRows(h.stateDir).flatMap(r =>
    r.kind === 'flaky_redispatch' ? [[r.attempt, r.outcome, r.expiresAt]] : [],
  )
  assert.deepEqual(attempts, [
    [1, 'dispatch', iso(T0 + 24 * H)],
    [2, 'dispatch', iso(T0 + 24 * H)],
  ])
  h.clock.now += H
  const third = await h.sweep()
  assert.equal(third[0]?.kind, 'escalated')
  assert.equal(h.calls.redispatch.length, 2, 'attempts used up: no third re-dispatch')
  assert.equal(h.calls.p0.length, 1)
  assert.match(h.calls.said.join('\n'), /FLAKY_SWEEP_ESCALATED .*reason=attempts_exhausted/)
  await h.sweep()
  assert.equal(h.calls.p0.length, 1, 'filed P0 is never re-filed')
  assert.equal(h.calls.redispatch.length, 2)
})

test('a failed fix dispatch ledgers flaky_dispatch_failed once per dead owner and --status lines show it', async t => {
  const h = harness(t, { gens: [gen(T0 + 24 * H)], live: false })
  await h.sweep()
  const failed = readFlakyRows(h.stateDir).filter(r => r.kind === 'flaky_dispatch_failed')
  assert.equal(failed.length, 1)
  assert.deepEqual(
    failed.map(r => r.kind === 'flaky_dispatch_failed' && [r.pid, r.log]),
    [[4999, '/logs/first.log']],
  )
  assert.match(
    h.calls.said.join('\n'),
    /FLAKY_DISPATCH_FAILED .*pid=4999 reason=.*merge-failed.*log=\/logs\/first\.log/,
  )
  const status = flakyStatusLines(collectFlakyStatus(h.stateDir)).join('\n')
  assert.match(
    status,
    /dispatch_failed=pid 4999: \[kovo-dispatch\] DONE exit=1 merge-failed .* log=\/logs\/first\.log/,
  )
})

test('T-6h with no fix: exactly one P0 (bounded id) even with a live owner; earlier sweeps file none', async t => {
  const expires = T0 + 24 * H
  const h = harness(t, { gens: [gen(expires)], live: true })
  h.clock.now = expires - FLAKY_ESCALATE_LEAD_MS - 60_000
  assert.equal((await h.sweep())[0]?.kind, 'owned')
  assert.equal(h.calls.p0.length, 0)
  h.clock.now = expires - FLAKY_ESCALATE_LEAD_MS
  await h.sweep()
  h.clock.now += 3 * 60_000
  await h.sweep()
  assert.equal(h.calls.p0.length, 1)
  const id = flakyEscalationP0Id(T, iso(expires))
  assert.match(id, /^pmr-[0-9a-f]{12}$/)
  assert.deepEqual(
    h.findings().map(f => [f.id, f.severity, f.status, f.file]),
    [[id, 'P0', 'open', T]],
  )
  assert.equal(h.calls.redispatch.length, 0)
  assert.match(h.calls.said.join('\n'), /reason=deadline/)
})

test('a removed entry is fixed: nothing dispatched, the escalation P0 closes', async t => {
  const expires = T0 + 24 * H
  const removed = harness(t, { gens: [gen(expires)], live: false })
  removed.clock.now = expires - H
  await removed.sweep() // T-1h: escalates
  assert.equal(removed.calls.p0.length, 1)
  removed.world.gens = autoQuarantineGens({ version: 1, maxQuarantinedCases: 0, entries: [] })
  const after = await removed.sweep()
  assert.deepEqual(
    after.map(s => s.kind),
    ['fixed'],
  )
  assert.deepEqual(
    removed.findings().map(f => f.status),
    ['closed'],
  )
  assert.equal(removed.calls.redispatch.length, 0)
  assert.equal(removed.calls.p0.length, 1)
  assert.deepEqual(await removed.sweep(), [], 'a closed generation is no longer swept')
})

test('real process: --flaky-sweep re-dispatches a dead owner, --status shows dispatch_failed', t => {
  const s = flakyMergeBatchSandbox(t, { availGb: 32 })
  const dead = Number(
    spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
      encoding: 'utf8',
    }).stdout,
  )
  const now = Date.now()
  const entry = {
    file: T,
    testName: 'gate6 race',
    ownerStream: STREAM,
    reason: 'auto-quarantine: FLAKY 1/3',
    expires: iso(now + 20 * H).slice(0, 10),
    autoQuarantine: {
      kind: 'flaky',
      quarantinedAt: iso(now - 4 * H),
      expiresAt: iso(now + 20 * H),
      ledgerRef: 'flaky-tests.jsonl#x',
    },
  }
  mkdirSync(join(s.repo, 'tests'))
  writeFileSync(
    join(s.repo, 'tests', 'QUARANTINE.json'),
    `${JSON.stringify({ version: 1, maxQuarantinedCases: 0, entries: [entry] }, null, 2)}\n`,
  )
  s.git('add', '-A')
  s.commit('quarantine')
  appendFlakyRows(s.stateDir, [
    { ...flakyRow(), baseSha: s.git('rev-parse', 'HEAD'), ts: iso(now - 4 * H) },
    { kind: 'flaky_dispatched', test: T, stream: STREAM, pid: dead, log: '', ts: iso(now - 4 * H) },
  ])
  const r = s.script('merge-queue-daemon.mjs', ['--flaky-sweep'])
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stderr, new RegExp(`FLAKY_DISPATCH_FAILED test=${T} .*pid=${dead}`), r.stderr)
  assert.match(r.stderr, /FLAKY_SWEEP_REDISPATCH .*attempt=1\/2 outcome=dispatch/, r.stderr)
  assert.equal(s.dispatched().length, 1, 'one re-dispatch attempt beside the seeded dead owner')
  assert.match(
    s.status(),
    new RegExp(`${T} .*dispatch_failed=pid ${dead}: \\(no dispatch log recorded\\)`),
  )
})
