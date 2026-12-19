/**
 * A dead claimant's fix branch counts as progress only for commits since the branch's OWN fork point off main
 * (`git merge-base agents/fix-p0-<id> main`), never since the finding's landed head: a fix branch cut from a later
 * main must not count the main commits landed in between, or the stale claim is never reclaimed.
 * TRAIN-P0-PROGRESSED-STALL: that progress means ownership only while the branch is live in the merge train. A
 * dead dispatcher that committed and exited (`DONE exit=1`) without enqueueing stalls the P0: `p0_stalled` +
 * `POST_MERGE_P0_STALLED` + a continuation re-dispatch quoting the failure tail; once the reclaim budget is
 * spent it is `POST_MERGE_P0_UNOWNED`, never a silent `progressed`.
 * Hermetic: temp git repo + state dir (+ its own merge-train queue); injected spawn or a repo-local stub dispatcher.
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { spawnSync, type spawn } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
  writeSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { test, type TestContext } from 'node:test'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import { KERNEL_LANE_INFRA_FAULT_TOKEN } from '../scripts/lib/post-merge-p0-retry-schedule.mts'

const ID = 'pmr-0123456789ab'
/** A pid that is provably dead: a reaped child's (spawnSync returns only after exit). Never a fixed literal. */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', ''], { stdio: 'ignore' })
  assert.equal(r.status, 0)
  assert.ok(r.pid !== undefined && r.pid > 0)
  return r.pid
}
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECK = join(ROOT, 'scripts', 'check-post-merge-review.mts')
const DAEMON = join(ROOT, 'scripts', 'merge-queue-daemon.mjs')
const FAILED_TAIL =
  '[kovo-dispatch] KERNEL_REVIEW_FAILED stream=fix-p0-x post-review fast guard failed (pre-enqueue)'
const DONE_TAIL = '[kovo-dispatch] DONE exit=1 jobs=1 ok=0 handoff=0 failed=1 merged=0'

const gitEnv: NodeJS.ProcessEnv = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')),
)
function git(repo: string, ...args: string[]): string {
  const r = spawnSync(
    'git',
    [
      '-c',
      'user.name=t',
      '-c',
      'user.email=t@example.invalid',
      '-c',
      'commit.gpgsign=false',
      ...args,
    ],
    { cwd: repo, encoding: 'utf8', env: gitEnv },
  )
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
const commitMain = (repo: string, msg: string) => {
  git(repo, 'commit', '--allow-empty', '-q', '-m', msg)
  return git(repo, 'rev-parse', 'HEAD')
}

/** main: finding head H, then two later main commits; the fix branch is cut from the later main tip. */
function setup(t: TestContext, { ownCommit }: { ownCommit: boolean }) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-progress-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-progress-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  git(repo, 'init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const head = commitMain(repo, 'finding lands')
  commitMain(repo, 'later main 1')
  const forkPoint = commitMain(repo, 'later main 2')
  const branch = `refs/heads/agents/${p0.p0Stream(ID)}`
  const tip = ownCommit
    ? git(repo, 'commit-tree', `${forkPoint}^{tree}`, '-p', forkPoint, '-m', 'fix wip')
    : forkPoint
  git(repo, 'update-ref', branch, tip)
  const finding: ledger.FindingRecord = {
    kind: 'finding',
    id: ID,
    reviewId: 'r1',
    severity: 'P0',
    ruleId: 'R6',
    file: 'src/feature.ts',
    line: 1,
    edge: null,
    proof: 'p',
    branch: null,
    blame: '',
    landed: [],
    base: git(repo, 'rev-parse', `${head}^`),
    head,
    status: 'open',
    ts: new Date().toISOString(),
  }
  ledger.appendLedger(ledger.ledgerPath(stateDir), [finding])
  const { stateDir: claimDir, pidFile } = p0.p0ClaimPaths(stateDir, ID)
  mkdirSync(claimDir, { recursive: true })
  const stalePid = deadPid()
  writeFileSync(pidFile, `${stalePid}\n`)
  return { repo, stateDir, finding, tip, stalePid }
}

/** The P0's queue (KOVO_STATE_DIR = the test state dir) holding one ticket for the fix branch. */
function enqueue(stateDir: string, sha: string, state: string) {
  const ticket = { branch: `agents/${p0.p0Stream(ID)}`, sha, state }
  const queue = { schema: 'kovo.merge-train-queue/v1', entries: [ticket] }
  writeFileSync(join(stateDir, 'merge-train-queue.json'), JSON.stringify(queue))
}
/** The dead dispatcher's log: it committed, then a pre-enqueue guard failed it. */
function deadDispatcherLog(stateDir: string, failed = FAILED_TAIL) {
  const log = p0.p0DispatchLogPath(stateDir, ID)
  mkdirSync(dirname(log), { recursive: true })
  writeFileSync(log, `${p0.START_MARKER}jobs=1 pool=auto\n${failed}\n${DONE_TAIL}\n`)
}
const stateEnv = (stateDir: string) => ({
  ...process.env,
  [p0.AUTODISPATCH_ENV]: '1',
  KOVO_STATE_DIR: stateDir,
  KOVO_GATE_STATE_DIR: stateDir,
})

const spawnWithMarker = ((
  _cmd: string,
  _argv: string[],
  opts: { stdio: [unknown, number, number] },
) => {
  writeSync(opts.stdio[2], `${p0.START_MARKER}jobs=1 pool=auto\n`)
  return Object.assign(new EventEmitter(), { pid: 900_001, unref() {} })
}) as unknown as typeof spawn

async function dispatch(
  t: TestContext,
  o: {
    ownCommit: boolean
    train: 'queued' | 'in_flight' | 'failed' | 'none'
    failed?: string
    now?: () => number
    /** Ledger the dead claimant's own claim + dispatch rows (its attempt slice starts at log offset 0). */
    ledgered?: boolean
  },
) {
  const env = setup(t, o)
  const { repo, stateDir, finding } = env
  if (o.train !== 'none') enqueue(stateDir, env.tip, o.train ?? 'queued')
  deadDispatcherLog(stateDir, o.failed)
  if (o.ledgered) {
    // A day old: the dead claimant's attempt is past any retry backoff (P0-UNOWNED-RETRY anchor).
    const ts = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString()
    const [stream, pid] = [p0.p0Stream(ID), env.stalePid]
    const log = p0.p0DispatchLogPath(stateDir, ID)
    ledger.appendLedger(ledger.ledgerPath(stateDir), [
      { kind: 'p0_claimed', id: ID, stream, pid, reclaim: false, ts },
      { kind: 'p0_dispatched', id: ID, stream, pid, log, logOffset: 0, ts },
    ])
  }
  const said: string[] = []
  const deps = {
    env: stateEnv(stateDir),
    spawn: spawnWithMarker,
    isAlive: () => false, // the claimant is gone
    startTimeoutMs: 1_000,
    pollMs: 5,
    say: (m: string) => said.push(m),
    ...(o.now ? { now: o.now } : {}),
  }
  const run = async () =>
    (await p0.dispatchOpenP0s({ repo, stateDir, findings: [finding] }, deps))[0]!
  return { out: await run(), run, said, stateDir, stalePid: env.stalePid }
}
const rows = (stateDir: string) => ledger.readLedger(ledger.ledgerPath(stateDir)).records
const p0Log = (stateDir: string) => readFileSync(ledger.p0LogPath(stateDir), 'utf8')

test('a dead claim on a fix branch with no commits past its fork point is reclaimed', async t => {
  const { out } = await dispatch(t, { ownCommit: false, train: 'none' })
  assert.equal(
    out.status,
    'dispatched',
    'main commits after the finding head are not fix-branch progress',
  )
})

test('a dead claim on a progressed fix branch queued in the merge train stays progressed', async t => {
  for (const train of ['queued', 'in_flight'] as const) {
    const { out, stateDir } = await dispatch(t, { ownCommit: true, train })
    assert.equal(out.status, 'progressed')
    assert.deepEqual(out.status === 'progressed' && out.train.kind, 'ticket')
    assert.ok(!rows(stateDir).some(r => r.kind === 'p0_stalled'), train)
  }
})

test('dead claimant + progressed branch outside the train + DONE exit=1 -> p0_stalled + continuation re-dispatch', async t => {
  const { out, said, stalePid, stateDir } = await dispatch(t, { ownCommit: true, train: 'failed' })
  const verdict = `${FAILED_TAIL} | ${DONE_TAIL}`
  assert.equal(out.status, 'dispatched')
  assert.equal(out.status === 'dispatched' && out.stalled, verdict)
  const stalled = rows(stateDir).filter(r => r.kind === 'p0_stalled')
  assert.deepEqual(
    stalled.map(r => r.kind === 'p0_stalled' && [r.id, r.stream, r.pid, r.reason]),
    [[ID, p0.p0Stream(ID), stalePid, verdict]],
  )
  const claims = rows(stateDir).filter(r => r.kind === 'p0_claimed')
  assert.deepEqual(
    claims.map(r => r.kind === 'p0_claimed' && r.reclaim),
    [true],
  )
  const line = `POST_MERGE_P0_STALLED id=${ID} stream=${p0.p0Stream(ID)} reason=${verdict}`
  assert.ok(p0Log(stateDir).includes(line), p0Log(stateDir))
  assert.ok(said.includes(line))
  const brief = readFileSync(join(stateDir, 'post-merge-p0', `${ID}.prompt.md`), 'utf8')
  assert.match(brief, /## Continuation on the existing branch/)
  assert.ok(brief.includes(`    ${DONE_TAIL}`), 'brief quotes the dispatcher failure tail')
  const [st] = p0.collectP0Status(stateDir, { isAlive: () => true })
  assert.deepEqual([st!.claim, st!.lastStall?.reason], ['live', verdict])
  assert.match(p0.p0StatusLines([st!])[0]!, / last_stall=\S+:.*DONE exit=1/)
})

test('a stalled P0 whose reclaim budget is spent is POST_MERGE_P0_UNOWNED, never a silent progressed', async t => {
  const { out, run, said, stateDir } = await dispatch(t, { ownCommit: true, train: 'none' })
  assert.equal(out.status, 'dispatched') // first stall: one continuation
  writeFileSync(p0.p0ClaimPaths(stateDir, ID).pidFile, `${deadPid()}\n`) // that dispatcher died too
  const again = await run()
  assert.equal(again.status, 'error')
  assert.match(again.status === 'error' ? again.reason : '', /reclaim budget already spent/)
  assert.ok(said.some(l => l.startsWith(`POST_MERGE_P0_UNOWNED id=${ID} `)))
  assert.equal(rows(stateDir).filter(r => r.kind === 'p0_stalled').length, 1)
  // Waiting out its retry backoff ledgers nothing (P0-UNOWNED-RETRY): the claim stays visibly dead, not parked.
  assert.match(
    again.status === 'error' ? again.reason : '',
    /P0_RETRY id=\S+ attempt=1 next_in=\d+s/,
  )
  const [st] = p0.collectP0Status(stateDir)
  assert.equal(st!.claim, 'dead')
})

test('a stall whose dispatcher verdict is a kernel-lane infra fault never spends the reclaim budget', async t => {
  const infra =
    `[kovo-dispatch] ${KERNEL_LANE_INFRA_FAULT_TOKEN} job=${p0.p0Stream(ID)} detail=kernel-review-infra-fault ` +
    'retryable=1 scripts/check-kernel-review.ts: killed by unknown (retried once; first: killed by unknown)'
  let nowMs = Date.now()
  const { out, run, stateDir } = await dispatch(t, {
    ownCommit: true,
    train: 'none',
    failed: infra,
    now: () => nowMs,
    ledgered: true,
  })
  assert.equal(out.status, 'dispatched', 'the continuation still runs')
  // That dispatcher hit the same fault: its OWN attempt slice (past its ledgered log offset) carries the infra line.
  appendFileSync(p0.p0DispatchLogPath(stateDir, ID), `${infra}\n${DONE_TAIL}\n`)
  writeFileSync(p0.p0ClaimPaths(stateDir, ID).pidFile, `${deadPid()}\n`)
  // Paced by the retry schedule (never a tight loop), but neither a spent reclaim nor a streak failure.
  const paced = await run()
  assert.equal(paced.status, 'error')
  const reason = paced.status === 'error' ? paced.reason : ''
  assert.match(
    reason,
    /kernel review lane infra fault, not counted; .*P0_RETRY id=\S+ attempt=1 next_in=\d+s/,
  )
  assert.doesNotMatch(reason, /reclaim budget already spent/)
  nowMs += 24 * 60 * 60 * 1000 // well past the backoff period
  const again = await run()
  assert.equal(again.status, 'dispatched', again.status === 'error' ? again.reason : '')
  // The dead claimant's own claim, then two continuations: neither is a counted reclaim.
  const claims = rows(stateDir).filter(r => r.kind === 'p0_claimed')
  assert.deepEqual(
    claims.map(r => r.kind === 'p0_claimed' && r.reclaim),
    [false, false, false],
  )
  assert.equal(rows(stateDir).filter(r => r.kind === 'p0_stalled').length, 2)
  assert.ok(
    !rows(stateDir).some(r => r.kind === 'p0_attempt_fault' || r.kind === 'p0_dispatch_error'),
  )
})

test('real processes: --dispatch-open re-dispatches a stalled P0; merge-queue-daemon --status shows the stall', t => {
  const env = setup(t, { ownCommit: true })
  deadDispatcherLog(env.stateDir)
  const argvLog = join(env.stateDir, 'dispatch-argv.jsonl')
  writeFileSync(
    join(env.repo, 'scripts', 'kovo-dispatch.mjs'),
    `import { appendFileSync } from 'node:fs'\n` +
      `appendFileSync(process.env.FAKE_ARGV_LOG, JSON.stringify(process.argv.slice(2)) + '\\n')\n` +
      `process.stderr.write(${JSON.stringify(p0.START_MARKER)} + 'jobs=1\\n')\n`,
  )
  appendFileSync(argvLog, '')
  const hermetic = { ...stateEnv(env.stateDir), FAKE_ARGV_LOG: argvLog }
  const args = ['--dispatch-open', '--state-dir', env.stateDir, '--root', env.repo]
  const cli = spawnSync(process.execPath, [CHECK, ...args], {
    cwd: env.repo,
    encoding: 'utf8',
    env: hermetic,
    timeout: 10_000,
  })
  assert.equal(cli.status, 0, cli.stderr)
  assert.match(
    cli.stdout,
    new RegExp(`^DISPATCHED ${ID} fix-p0-${ID} pid=\\d+ resumed_from=.*DONE exit=1`),
  )
  assert.match(cli.stderr, new RegExp(`POST_MERGE_P0_STALLED id=${ID} `))
  const argv = JSON.parse(readFileSync(argvLog, 'utf8').trim()) as string[]
  assert.equal(argv[0], '--dag')
  const [job] = JSON.parse(readFileSync(argv[1]!, 'utf8')) as Array<{ stream: string }>
  assert.equal(job!.stream, p0.p0Stream(ID))
  const status = spawnSync(process.execPath, [DAEMON, '--status', '--repo', env.repo], {
    cwd: env.repo,
    encoding: 'utf8',
    env: hermetic,
    timeout: 10_000,
  })
  assert.equal(status.status, 0, status.stderr)
  assert.match(status.stdout, new RegExp(`post_merge_p0: +${ID} .* last_stall=`))
})
