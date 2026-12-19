/**
 * scripts/lib/merge-train-orphan-sweep.mts routes a failed GATE_FAILED ticket through the dispatcher's bounded
 * gate-repair decision (kovo-dispatch-gate-repair.mts `unclassifiedBounceRepair`): 1 failing test file -> exactly one
 * Opus round with the rendered brief; a second failure, 3 failing files, a missing gate log or a red-locked main ->
 * escalated (typed reason on the ticket + --status ledger + one `pull` backlog row), zero dispatch, never re-dispatched.
 * The round count lives in the queue file: a fresh process (a restarted daemon) still escalates the second failure.
 * CONFLICT_DEFERRED keeps its orphan route. A ticket no repair can be built from (malformed / autofix-only lease) spends
 * its round and is surfaced ORPHAN_REPAIR_EXHAUSTED once, never retried every sweep. Real queue file and subsystem lock
 * dir; injected process table / claim / spawn seams. < 2s.
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { AUTOFIX_OWNED_LEASE_PATHS } from '../scripts/lib/dispatch-lease-rules.mts'
import { REAPED_PID } from './helpers/reaped-pid.ts'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const LIB = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'scripts', 'lib')
const SWEEP_URL = pathToFileURL(join(LIB, 'merge-train-orphan-sweep.mts')).href
const q = (await import(pathToFileURL(join(LIB, 'merge-train-queue.mjs')).href)) as Rec
const sweep = (await import(SWEEP_URL)) as Rec

const MINUTE = 60_000
const BRANCH = 'agents/bounded'
const LEASE = ['docs/guide.md', 'tests/**']
const sha = (i: number) => i.toString(16).padStart(40, 'e')
const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))

function harness() {
  const state = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-orphan-bounded-')))
  roots.push(state)
  const file = join(state, 'merge-train-queue.json')
  const env = { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state }
  const launched: { args: string[] }[] = []
  const says: string[] = []
  let clock = Date.now()
  const run = () => {
    clock += 2 * MINUTE
    return sweep.sweepOrphanRepairs({
      file,
      env,
      repo: state,
      intervalMs: MINUTE,
      now: () => clock,
      say: (l: string) => says.push(l),
      processTable: () => [],
      acquireClaim: () => ({ release() {} }),
      kernelDiff: () => [],
      spawnDispatch: (job: { args: string[] }) => (launched.push(job), REAPED_PID),
    }) as Rec[]
  }
  /** Fail BRANCH at `s` with `status`; `log` = the gate log text (null: no log recorded). */
  const fail = (s: string, log: string | null, status = 'GATE_FAILED') => {
    q.enqueueBranch({ branch: BRANCH, sha: s, lease: LEASE }, { file })
    q.markFailed(BRANCH, s, { file, status, reason: 'gate red', mainSha: sha(99) })
    if (log === null) return
    const logPath = join(state, `gate-${s.slice(0, 8)}.log`)
    writeFileSync(logPath, log)
    q.withQueue(file, (qq: Rec) => (qq.entries[0].logPath = logPath))
  }
  const ticket = () => q.readQueue(file).entries[0] as Rec
  const lines = (name: string) => {
    const f = join(state, name)
    return existsSync(f) ? readFileSync(f, 'utf8').trim().split('\n').filter(Boolean) : []
  }
  const ledger = () => lines('dispatch-rejections.jsonl').map(l => JSON.parse(l) as Rec)
  const backlog = () => lines('coord-backlog.jsonl').map(l => JSON.parse(l) as Rec)
  const job = (i = 0) => JSON.parse(readFileSync(launched[i]!.args[1]!, 'utf8')).jobs[0] as Rec
  return { state, file, env, run, fail, ticket, ledger, backlog, launched, says, job }
}

const failLog = (...files: string[]) => files.map(f => `FAIL ${f}`).join('\n') + '\n'

/** Asserts one escalation with `reason` at `at`: ticket ledger, --status record, one pull backlog row, no dispatch. */
function assertEscalated(h: ReturnType<typeof harness>, reason: string, at: string) {
  const e = h.ticket()
  assert.deepEqual([e.orphanRepairEscalation?.sha, e.orphanRepairEscalation?.reason], [at, reason])
  assert.equal(e.orphanRepairPendingSha, undefined, 'the pending marker is settled')
  const recs = h.ledger().filter(r => r.reason === `ORPHAN_REPAIR_ESCALATED:${reason}`)
  assert.equal(recs.length, 1, JSON.stringify(h.ledger()))
  assert.deepEqual([recs[0]!.branch, recs[0]!.sha], [BRANCH, at])
  const rows = h.backlog().filter(r => r.ref === `orphan-repair-escalation:${BRANCH}@${at}`)
  assert.equal(rows.length, 1)
  assert.deepEqual(
    [rows[0]!.urgency, rows[0]!.files, rows[0]!.id],
    ['pull', ['docs/guide.md'], recs[0]!.backlog],
  )
  assert.ok(
    h.says.some(l =>
      l.includes(
        `ORPHAN_REPAIR_ESCALATED branch=${BRANCH} sha=${at.slice(0, 12)} reason=${reason}`,
      ),
    ),
  )
}

describe('orphan sweep: bounded gate repair', () => {
  test('1 failing test file -> exactly one Opus round with the rendered brief', () => {
    const h = harness()
    h.fail(sha(1), failLog('tests/a.test.ts'))
    const out = h.run()
    assert.equal(out.length, 1)
    assert.equal(out[0]!.bounded, true)
    const { args } = h.launched[0]!
    assert.equal(args[args.indexOf('--auto-repair') + 1], '0', 'the round is the whole budget')
    assert.ok(!args.includes('--kernel-review'))
    const job = h.job()
    assert.deepEqual([job.model, job.allowKernel, job.lease], ['opus', undefined, LEASE])
    const brief = readFileSync(job.promptFile, 'utf8')
    assert.match(brief, /^# Bounded merge-gate repair: bounded \(round 1 of 1\)/)
    assert.ok(brief.includes('- `tests/a.test.ts`') && brief.includes('- `docs/guide.md`'))
    assert.equal(h.ticket().orphanRepairRounds, 1)
    assert.deepEqual([h.run().length, h.launched.length], [0, 1], 'never twice at one sha')
    assert.deepEqual(h.backlog(), [])
  })

  test('a kernel-fence failing test keeps the R3-05 lane on the bounded round', () => {
    const h = harness()
    h.fail(sha(1), failLog('tests/kernel-parity-pin.test.ts'))
    assert.equal(h.run().length, 1)
    const { args } = h.launched[0]!
    assert.ok(args.includes('--kernel-review'))
    assert.deepEqual([h.job().model, h.job().allowKernel], ['opus', true])
  })

  test('a second failure escalates round_budget_exhausted: zero dispatch, never re-dispatched', () => {
    const h = harness()
    h.fail(sha(1), failLog('tests/a.test.ts'))
    h.run()
    h.fail(sha(2), failLog('tests/a.test.ts'))
    assert.deepEqual(h.run(), [])
    assertEscalated(h, 'round_budget_exhausted', sha(2))
    h.run()
    h.run()
    assert.equal(h.launched.length, 1)
    assert.equal(h.ledger().length, 1, 'escalated once per sha, not per sweep')
    assert.equal(h.backlog().length, 1)
  })

  test('the round count is persisted: a fresh process (restarted daemon) still escalates', () => {
    const h = harness()
    h.fail(sha(1), failLog('tests/a.test.ts'))
    h.run()
    h.fail(sha(2), failLog('tests/a.test.ts'))
    assert.equal(h.ticket().orphanRepairRounds, 1, 'the new head keeps the spent round')
    const src = `
      const sweep = await import(${JSON.stringify(SWEEP_URL)})
      const out = sweep.sweepOrphanRepairs({
        file: ${JSON.stringify(h.file)}, env: ${JSON.stringify(h.env)}, repo: ${JSON.stringify(h.state)},
        intervalMs: 60000, now: () => Date.now() + 600000, say: l => console.log(l), processTable: () => [],
        acquireClaim: () => ({ release() {} }), kernelDiff: () => [],
        spawnDispatch: () => { throw new Error('restarted sweep dispatched') },
      })
      console.log('DISPATCHED=' + out.length)`
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stdout,
      /ORPHAN_REPAIR_ESCALATED branch=agents\/bounded .*reason=round_budget_exhausted/,
    )
    assert.match(r.stdout, /DISPATCHED=0/)
    assert.equal(h.ticket().orphanRepairEscalation.reason, 'round_budget_exhausted')
  })

  test('3 failing test files escalate too_many_failing_tests', () => {
    const h = harness()
    h.fail(sha(1), failLog('tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts'))
    assert.deepEqual([h.run(), h.launched], [[], []])
    assertEscalated(h, 'too_many_failing_tests', sha(1))
    assert.equal(h.ticket().orphanRepairRounds, undefined, 'an escalation spends no round')
  })

  test('no gate log and no recorded reason escalates unknown_gate_failure (no fallback to the old route)', () => {
    const h = harness()
    h.fail(sha(1), null)
    q.withQueue(h.file, (qq: Rec) => {
      delete qq.entries[0].reason
      delete qq.entries[0].failure
    })
    assert.deepEqual(h.run(), [])
    assertEscalated(h, 'unknown_gate_failure', sha(1))
  })

  test('no gate log but a recorded STALE_REVERT reason escalates pre_gate_block carrying that text', () => {
    const h = harness()
    const why =
      'STALE_REVERT docs/guide.md (reintroduces X content, superseded by Y); if intended, add Revert-of: Y'
    h.fail(sha(1), null)
    q.withQueue(h.file, (qq: Rec) => {
      qq.entries[0].reason = why
      delete qq.entries[0].failure
    })
    assert.deepEqual([h.run(), h.launched], [[], []])
    assertEscalated(h, 'pre_gate_block', sha(1))
    assert.equal(h.ticket().orphanRepairEscalation.detail, why)
    const row = h.backlog().find(r => r.ref === `orphan-repair-escalation:${BRANCH}@${sha(1)}`)!
    assert.ok(JSON.stringify(row).includes(why), JSON.stringify(row))
  })

  test('an unreadable gate log escalates unknown_gate_failure', () => {
    const h = harness()
    h.fail(sha(1), failLog('tests/a.test.ts'))
    q.withQueue(h.file, (qq: Rec) => (qq.entries[0].logPath = join(h.state, 'gone.log')))
    assert.deepEqual(h.run(), [])
    assertEscalated(h, 'unknown_gate_failure', sha(1))
  })

  test('a red-locked main dispatches nothing (red_main_lock)', () => {
    const h = harness()
    writeFileSync(join(h.state, 'main-red.lock'), 'red\n')
    h.fail(sha(1), failLog('tests/a.test.ts'))
    assert.deepEqual(h.run(), [])
    assertEscalated(h, 'red_main_lock', sha(1))
  })

  for (const [label, status, lease, why] of [
    ['a malformed lease', 'GATE_FAILED', { globs: 'docs/**' }, /malformed ticket lease/],
    [
      'an autofix-only lease',
      'CONFLICT_DEFERRED',
      { globs: [AUTOFIX_OWNED_LEASE_PATHS[0]], allowLedgers: false },
      /names only train-regenerated files/,
    ],
  ] as const) {
    test(`${label} (${status}) spends the round and is surfaced ORPHAN_REPAIR_EXHAUSTED once, never retried`, () => {
      const h = harness()
      h.fail(sha(1), failLog('tests/a.test.ts'), status)
      q.withQueue(h.file, (qq: Rec) => (qq.entries[0].lease = lease))
      for (let i = 0; i < 4; i++) assert.deepEqual(h.run(), [])
      assert.deepEqual(h.launched, [], 'never dispatched')
      const e = h.ticket()
      assert.deepEqual(
        [
          e.orphanRepairSha,
          e.orphanRepairExhaustedSha,
          e.orphanRepairRounds,
          e.orphanRepairPendingSha,
        ],
        [sha(1), sha(1), 1, undefined],
      )
      const recs = h.ledger()
      assert.deepEqual(
        recs.map(r => [r.reason, r.branch, r.sha]),
        [['ORPHAN_REPAIR_EXHAUSTED', BRANCH, sha(1)]],
      )
      assert.match(String(recs[0]!.message), why)
      const surfaced = h.says.filter(l => l.includes('ORPHAN_REPAIR_EXHAUSTED'))
      assert.equal(surfaced.length, 1, h.says.join('\n'))
      assert.ok(surfaced[0]!.includes(`branch=${BRANCH} sha=${sha(1).slice(0, 12)}`), surfaced[0])
      assert.ok(!h.says.some(l => l.includes('ORPHAN_REPAIR_FAILED')), h.says.join('\n'))
    })
  }

  test('clean twin: CONFLICT_DEFERRED keeps the orphan route (sol, --auto-repair 1, orphan brief)', () => {
    const h = harness()
    h.fail(sha(1), null, 'CONFLICT_DEFERRED')
    assert.equal(h.run().length, 1)
    const { args } = h.launched[0]!
    assert.equal(args[args.indexOf('--auto-repair') + 1], '1')
    assert.equal(h.job().model, 'sol')
    assert.match(readFileSync(h.job().promptFile, 'utf8'), /^# Orphan auto-repair: agents\/bounded/)
    assert.deepEqual([h.ledger(), h.backlog()], [[], []])
  })
})
