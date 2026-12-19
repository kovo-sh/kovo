/**
 * scripts/lib/merge-train-orphan-sweep.mts — the orphan auto-repair budget must bound unattended repair
 * dispatches per branch, not per (branch, sha). A repair dispatch (`--auto-merge --auto-repair 1`) always
 * re-enqueues new shas on the same branch; when those still fail GATE_FAILED for a reason the branch cannot fix,
 * the next sweep must not start yet another detached repair (that would loop opus/sol worker runs + train
 * gate cycles indefinitely): the bounded gate-repair decision escalates it `round_budget_exhausted` instead.
 * Drives the real queue (`enqueueBranch` / `markFailed`) and the real sweep with injected process table / claim /
 * spawn seams; every failure carries a gate log naming one failing test file (the bounded-repair shape).
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { REAPED_PID } from './helpers/reaped-pid.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib')
const q = await import(pathToFileURL(join(LIB, 'merge-train-queue.mjs')).href)
const sweep = await import(pathToFileURL(join(LIB, 'merge-train-orphan-sweep.mts')).href)

const MINUTE = 60_000
const sha = (i: number) => i.toString(16).padStart(40, 'c')
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

/** Temp queue + a sweep runner whose clock advances one interval per call. */
function harness() {
  const state = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-orphan-budget-')))
  roots.push(state)
  const file = join(state, 'merge-train-queue.json')
  const launched: string[][] = []
  const says: string[] = []
  let clock = Date.now()
  const run = () => {
    clock += 2 * MINUTE
    return sweep.sweepOrphanRepairs({
      file,
      env: { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
      repo: state,
      intervalMs: MINUTE,
      now: () => clock,
      say: (l: string) => says.push(l),
      processTable: () => [],
      acquireClaim: () => ({ release() {} }),
      kernelDiff: () => [],
      spawnDispatch: (job: { args: string[] }) => (launched.push([...job.args]), REAPED_PID),
    })
  }
  const logPath = join(state, 'gate.log')
  writeFileSync(logPath, 'FAIL tests/budget-fixture.test.ts\n')
  const fail = (branch: string, s: string) => {
    q.enqueueBranch({ branch, sha: s, lease: ['docs/guide.md'] }, { file })
    q.markFailed(branch, s, {
      file,
      status: 'GATE_FAILED',
      reason: 'main-wide red',
      mainSha: sha(99),
    })
    q.withQueue(file, ({ entries }: { entries: { branch: string; logPath: string }[] }) => {
      entries.find(e => e.branch === branch)!.logPath = logPath
    })
  }
  const ledger = () => {
    const f = join(state, 'dispatch-rejections.jsonl')
    if (!existsSync(f)) return []
    return readFileSync(f, 'utf8')
      .trim()
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l))
  }
  const backlog = () => {
    const f = join(state, 'coord-backlog.jsonl')
    return existsSync(f) ? readFileSync(f, 'utf8').trim().split('\n').filter(Boolean) : []
  }
  return { run, fail, launched, file, says, ledger, backlog }
}

describe('merge-train orphan repair budget spans shas on one branch', () => {
  test('clean twin: a fresh GATE_FAILED orphan gets its one repair dispatch', () => {
    const h = harness()
    h.fail('agents/fresh', sha(1))
    assert.equal(h.run().length, 1)
    assert.equal(h.launched.length, 1)
  })

  test('repair-pushed shas that still fail never trigger a second unattended repair', () => {
    const h = harness()
    const branch = 'agents/unfixable'
    h.fail(branch, sha(1))
    assert.equal(h.run().length, 1, 'first orphan repair dispatched at sha1')
    // The repair worker commits sha2 (auto-merge re-enqueue) -> GATE_FAILED; its own --auto-repair 1 makes sha3.
    h.fail(branch, sha(2))
    h.fail(branch, sha(3))
    const e = q.readQueue(h.file).entries.find((x: { branch: string }) => x.branch === branch)
    assert.equal(e.orphanRepairSha, sha(1), 're-enqueue keeps the sha1 repair marker')
    const again = h.run()
    assert.equal(
      again.length,
      0,
      `orphan sweep re-dispatched ${branch} at ${again[0]?.sha?.slice(-8)} after its repair already failed`,
    )
    assert.equal(h.launched.length, 1)
  })

  test('the spent branch escalates once per failing sha: --status ledger + one backlog row (no silent drop)', () => {
    const h = harness()
    const branch = 'agents/unfixable'
    const escalated = () =>
      h
        .ledger()
        .filter(
          (r: { reason: string }) => r.reason === 'ORPHAN_REPAIR_ESCALATED:round_budget_exhausted',
        )
    h.fail(branch, sha(1))
    h.run()
    h.fail(branch, sha(2))
    h.run()
    h.run()
    const recs = escalated()
    assert.equal(recs.length, 1, 'one record per failing sha, not per sweep')
    assert.equal(recs[0].branch, branch)
    assert.equal(recs[0].sha, sha(2))
    assert.ok(
      h.says.some(l =>
        /ORPHAN_REPAIR_ESCALATED branch=agents\/unfixable .*reason=round_budget_exhausted/.test(l),
      ),
    )
    const e = q.readQueue(h.file).entries.find((x: { branch: string }) => x.branch === branch)
    assert.deepEqual(
      [e.orphanRepairEscalation.sha, e.orphanRepairEscalation.reason],
      [sha(2), 'round_budget_exhausted'],
    )
    assert.equal(h.backlog().length, 1)
    h.fail(branch, sha(3))
    h.run()
    assert.equal(escalated().length, 2)
    assert.equal(h.backlog().length, 2)
    assert.equal(h.launched.length, 1)
    assert.ok(!h.ledger().some((r: { reason: string }) => r.reason === 'ORPHAN_REPAIR_EXHAUSTED'))
  })

  test('landing resets the budget: a later failure on the branch earns a fresh repair', () => {
    const h = harness()
    const branch = 'agents/relanded'
    h.fail(branch, sha(1))
    h.run()
    q.enqueueBranch({ branch, sha: sha(2) }, { file: h.file })
    q.markLanded(branch, sha(2), { file: h.file })
    assert.equal(h.run().length, 0)
    const e = q.readQueue(h.file).entries.find((x: { branch: string }) => x.branch === branch)
    assert.equal(e.orphanRepairSha, undefined, 'landed ticket markers cleared')
    h.fail(branch, sha(3))
    assert.equal(h.run().length, 1)
    assert.equal(h.launched.length, 2)
  })
})
