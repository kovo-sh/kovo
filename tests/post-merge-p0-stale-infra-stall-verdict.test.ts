/**
 * QA bug-hunt 10845539f: the P0 stall verdict reads only the dead claimant's own attempt slice of the append-only
 * per-id dispatch log (from its ledgered `p0_dispatched.logOffset`, through the owner fold). Before, `readP0Stall` took
 * the last `*FAILED` line of the whole log: one old `KERNEL_POST_REVIEW_INFRA_FAILED` line from an earlier attempt
 * excused every later stall (never a counted reclaim), so real review failures re-dispatched fix runs forever
 * (2026-12-17 duplicate fix runs).
 * Real git + the real dispatcher (`dispatchOpenP0s`); the dispatcher child spawn is a start-marker stub.
 */
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync, writeSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import { KERNEL_LANE_INFRA_FAULT_TOKEN } from '../scripts/lib/post-merge-p0-retry-schedule.mts'
import { p0AttemptSlice, readP0Stall } from '../scripts/lib/post-merge-p0-stall.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'

const ID = 'pmr-5a1e1nfra0ab'
const STREAM = p0.p0Stream(ID)
const OLD_INFRA =
  `[kovo-dispatch] ${KERNEL_LANE_INFRA_FAULT_TOKEN} job=${STREAM} detail=kernel-review-infra-fault retryable=1 ` +
  'scripts/check-kernel-review.ts: killed by unknown (retried once; first: killed by unknown)'
const REAL_FAILURE = `[kovo-dispatch] KERNEL_POST_REVIEW_FAILED job=${STREAM} range gate red: kernel file unreviewed`
const DONE = '[kovo-dispatch] DONE exit=1 jobs=1 ok=0 handoff=0 failed=1 merged=0'

const gitEnv = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')),
)
function git(repo: string, ...args: string[]): string {
  const cfg = [
    '-c',
    'user.name=t',
    '-c',
    'user.email=t@example.invalid',
    '-c',
    'commit.gpgsign=false',
  ]
  const r = spawnSync('git', [...cfg, ...args], { cwd: repo, encoding: 'utf8', env: gitEnv })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
/** A provably dead pid: a reaped child's. */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', ''], { stdio: 'ignore' })
  assert.ok(r.status === 0 && r.pid !== undefined && r.pid > 0)
  return r.pid
}

/** A dead claimant whose fix branch progressed outside the merge train; its log = an old attempt + its own. */
function setup(t: TestContext, current: string) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-stale-infra-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-stale-infra-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  git(repo, 'init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  git(repo, 'commit', '--allow-empty', '-q', '-m', 'finding lands')
  const head = git(repo, 'rev-parse', 'HEAD')
  git(repo, 'commit', '--allow-empty', '-q', '-m', 'later main')
  const fork = git(repo, 'rev-parse', 'HEAD')
  const tip = git(repo, 'commit-tree', `${fork}^{tree}`, '-p', fork, '-m', 'fix wip')
  git(repo, 'update-ref', `refs/heads/agents/${STREAM}`, tip)
  const finding: ledger.FindingRecord = {
    ...{
      kind: 'finding',
      id: ID,
      reviewId: 'r1',
      severity: 'P0',
      ruleId: 'R6',
      file: 'src/feature.ts',
    },
    ...{ line: 1, edge: null, proof: 'p', branch: null, blame: '', landed: [] },
    ...{
      base: git(repo, 'rev-parse', `${head}^`),
      head,
      status: 'open',
      ts: new Date().toISOString(),
    },
  }
  // The append-only per-id log: an EARLIER attempt ended on the lane's infra fault, then the dead claimant's own.
  const log = p0.p0DispatchLogPath(stateDir, ID)
  mkdirSync(dirname(log), { recursive: true })
  writeFileSync(log, `${p0.START_MARKER}jobs=1 pool=auto\n${OLD_INFRA}\n${DONE}\n`)
  const offset = statSync(log).size
  writeFileSync(log, `${p0.START_MARKER}jobs=1 pool=auto\n${current}\n${DONE}\n`, { flag: 'a' })
  const pid = deadPid()
  const ts = new Date().toISOString()
  ledger.appendLedger(ledger.ledgerPath(stateDir), [
    finding,
    { kind: 'p0_claimed', id: ID, stream: STREAM, pid, reclaim: false, ts },
    { kind: 'p0_dispatched', id: ID, stream: STREAM, pid, log, logOffset: offset, ts },
  ])
  const { stateDir: claimDir, pidFile } = p0.p0ClaimPaths(stateDir, ID)
  mkdirSync(claimDir, { recursive: true })
  writeFileSync(pidFile, `${pid}\n`)
  return { repo, stateDir, finding, log, offset }
}

const spawnWithMarker = ((
  _cmd: string,
  _argv: string[],
  opts: { stdio: [unknown, number, number] },
) => {
  writeSync(opts.stdio[2], `${p0.START_MARKER}jobs=1 pool=auto\n`)
  return Object.assign(new EventEmitter(), { pid: 900_002, unref() {} })
}) as unknown as typeof spawn

async function dispatchOnce(s: ReturnType<typeof setup>) {
  const env = { ...process.env, [p0.AUTODISPATCH_ENV]: '1' }
  Object.assign(env, { KOVO_STATE_DIR: s.stateDir, KOVO_GATE_STATE_DIR: s.stateDir })
  const deps = {
    ...{ env, spawn: spawnWithMarker, isAlive: () => false, startTimeoutMs: 1_000, pollMs: 5 },
    say: () => {},
  }
  return (
    await p0.dispatchOpenP0s({ repo: s.repo, stateDir: s.stateDir, findings: [s.finding] }, deps)
  )[0]!
}
const rows = (stateDir: string) => ledger.readLedger(ledger.ledgerPath(stateDir)).records

test('an old infra line never excuses a later attempt whose own verdict is a real failure', async t => {
  const s = setup(t, REAL_FAILURE)
  const out = await dispatchOnce(s)
  const verdict = `${REAL_FAILURE} | ${DONE}`
  assert.equal(out.status, 'dispatched')
  assert.equal(out.status === 'dispatched' && out.stalled, verdict)
  const stalled = rows(s.stateDir).filter(r => r.kind === 'p0_stalled')
  assert.deepEqual(
    stalled.map(r => r.kind === 'p0_stalled' && r.reason),
    [verdict],
  )
  // A counted reclaim: the stall spends the budget (the old code excused it as an uncounted infra fault).
  const claims = rows(s.stateDir).filter(r => r.kind === 'p0_claimed')
  assert.deepEqual(
    claims.map(r => r.kind === 'p0_claimed' && r.reclaim),
    [false, true],
  )
})

test('the attempt slice comes from the owner fold; only a bounded slice may excuse an infra stall', t => {
  const s = setup(t, OLD_INFRA)
  const owner = ledger.foldLedger(rows(s.stateDir)).owners.get(ID)
  const slice = p0AttemptSlice(owner, s.log)
  assert.deepEqual(slice, { kind: 'attempt', file: s.log, offset: s.offset })
  assert.equal(readP0Stall(slice, 4096).laneInfra, true, 'its own infra line: paced, not counted')
  // A legacy row (no logOffset) reads the whole log but can never excuse: an older attempt may be speaking.
  const whole = readP0Stall({ kind: 'whole_log', file: s.log }, 4096)
  assert.match(whole.verdict, new RegExp(KERNEL_LANE_INFRA_FAULT_TOKEN))
  assert.equal(whole.laneInfra, false)
  const legacy = ledger.readLedger(ledger.ledgerPath(s.stateDir))
  assert.ok(
    legacy.records.every(r => r.kind !== 'p0_dispatched' || typeof r.logOffset === 'number'),
  )
  assert.deepEqual(p0AttemptSlice({ ...owner!, logOffset: null }, s.log), {
    kind: 'whole_log',
    file: s.log,
  })
  assert.deepEqual(p0AttemptSlice({ ...owner!, log: null, logOffset: null }, s.log), {
    kind: 'undispatched',
  })
})
