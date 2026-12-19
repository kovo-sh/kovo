/**
 * P0-LEASE-WIDEN: a post-merge P0 worker that stops without commits and asks for files beyond its finding-scoped
 * lease (`LEASE_WIDEN: <path>` lines in its final result) is re-dispatched exactly ONCE by its attempt supervisor
 * (scripts/lib/post-merge-p0-widen.mts) on `fix-p0-<id>-w` with the union lease and the same dispatcher flags. The
 * retry is single per P0, so a second no-commit exit escalates once (terminal `p0_needs_owner` + POST_MERGE_P0_UNOWNED)
 * instead of looping, and later dispatch passes never claim it again. Admission accepts literal repo paths only.
 * The request is read from the worker's untruncated final result (worker-exec's RESULT marker in the job log, local and
 * remote alike), never from the clipped `--- result ---` summary; every non-retry decision logs one P0-log line.
 * Hermetic: temp git repo + state dir; injected spawn, plus one real-process run against a repo-local stub dispatcher.
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  appendFileSync,
  closeSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, test, type TestContext } from 'node:test'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import {
  P0_KERNEL_LANE_LEASE,
  p0WidenLease,
  parseLeaseWidenRequest,
  writeP0DagManifest,
} from '../scripts/lib/post-merge-review-p0.mts'
import { superviseP0Attempts } from '../scripts/lib/post-merge-p0-widen.mts'
import {
  p0RetryBudgets,
  p0RetrySchedule,
  p0RetryStreaks,
} from '../scripts/lib/post-merge-p0-retry-schedule.mts'
import { p0IdOfBranch, p0WidenedStream } from '../scripts/lib/post-merge-p0-superseded.mts'

type JobResult = { kind: 'result'; text: string } | { kind: 'missing'; reason: string }
const { readJobResult, RESULT_MARKER } = (await import(
  new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
)) as { readJobResult(jobLog: string): JobResult; RESULT_MARKER: string }
const { runWorkerExec } = (await import(
  new URL('../scripts/kovo-dispatch.mjs', import.meta.url).href
)) as { runWorkerExec(argv: string[], deps: Record<string, unknown>): Promise<number> }

const ID = 'pmr-0a1b2c3d4e5f'
const SUPERVISOR_PID = 777_001
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SUPERVISOR = join(ROOT, 'scripts', 'lib', 'post-merge-p0-widen.mts')
const KERNEL_FILE = 'src/server/kernel/k.ts'
const FIRST_LEASE = ['src/feature.ts', 'tests/**/feature*.test.*']
const BASE_FLAGS = [
  '--pool',
  'auto',
  '--auto-merge',
  '--auto-repair',
  '1',
  '--merge-priority',
  'critical',
]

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

/** Repo + state dir with an open P0 whose first attempt (supervisor SUPERVISOR_PID) holds the claim. */
function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-widen-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-widen-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  git(repo, 'init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'scripts'))
  mkdirSync(join(repo, 'src', 'server', 'kernel'), { recursive: true })
  writeFileSync(
    join(repo, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ files: [KERNEL_FILE] }),
  )
  for (const f of ['src/feature.ts', 'src/other.ts', KERNEL_FILE]) writeFileSync(join(repo, f), '')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const head = git(repo, 'rev-parse', 'HEAD')
  const stream = p0.p0Stream(ID)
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
    base: head,
    head,
    status: 'open',
    ts: new Date().toISOString(),
  }
  const ts = new Date().toISOString()
  const log = p0.p0DispatchLogPath(stateDir, ID)
  ledger.appendLedger(ledger.ledgerPath(stateDir), [
    finding,
    { kind: 'p0_claimed', id: ID, stream, pid: SUPERVISOR_PID, reclaim: false, ts },
    { kind: 'p0_dispatched', logOffset: 0, id: ID, stream, pid: SUPERVISOR_PID, log, ts },
  ])
  const claim = p0.p0ClaimPaths(stateDir, ID)
  mkdirSync(claim.stateDir, { recursive: true })
  writeFileSync(claim.pidFile, `${SUPERVISOR_PID}\n`)
  mkdirSync(dirname(log), { recursive: true })
  writeFileSync(log, '')
  const promptFile = join(claim.stateDir, `${ID}.prompt.md`)
  writeFileSync(promptFile, '# Fix-forward for post-merge review P0\n\nFirst attempt brief.\n')
  const dagFile = join(claim.stateDir, `${ID}.dag.json`)
  writeP0DagManifest(dagFile, { stream, promptFile, lease: FIRST_LEASE, closesPostReviews: [] })
  return { repo, stateDir, log, dagFile }
}

/**
 * A run-batch job log as worker-exec leaves it: dispatch-worker's clipped `--- result ---` summary (first line only, as
 * a long message is cut before its trailing `LEASE_WIDEN:` lines), then the RESULT marker with the full text.
 */
function jobLogText(result: string, { marker = true } = {}): string {
  const head = result.split('\n')[0]
  const relay = marker ? [`${RESULT_MARKER}${Buffer.from(result, 'utf8').toString('base64')}`] : []
  return [
    '--- result ---',
    `${head}…(see log)`,
    ...relay,
    '[kovo-dispatch] DONE status=clean exit=0',
    '',
  ].join('\n')
}

/** Injected dispatcher: every attempt ends without commits, its result text carrying `results[i]`. */
function fakeDispatcher(log: string, results: readonly string[], opts = { marker: true }) {
  const calls: string[][] = []
  const fn = ((_cmd: string, argv: string[]) => {
    const i = calls.length
    calls.push(argv)
    const dag = argv[argv.indexOf('--dag') + 1]!
    const [node] = JSON.parse(readFileSync(dag, 'utf8')) as Array<{ stream: string }>
    const jobLog = `${dag}.job-${i}.log`
    writeFileSync(jobLog, jobLogText(results[i] ?? 'done', opts))
    appendFileSync(log, `${node!.stream} | implement | opus | local | 1 | no-commits | ${jobLog}\n`)
    appendFileSync(log, `${node!.stream} | job | failed | 1 | 0 | no-commits\n`) // DAG summary row (6 columns)
    const child = Object.assign(new EventEmitter(), { pid: 900 + i })
    setImmediate(() => {
      child.emit('spawn')
      child.emit('exit', 1, null)
    })
    return child
  }) as unknown as typeof spawn
  return { calls, fn }
}

const supervise = (env: ReturnType<typeof setup>, argv: string[], fn: typeof spawn) =>
  superviseP0Attempts(
    { repo: env.repo, stateDir: env.stateDir, id: ID, argv },
    {
      spawn: fn,
      env: process.env,
      pid: SUPERVISOR_PID,
      parentPid: SUPERVISOR_PID + 1,
      say: () => {},
    },
  )

const ownerRecords = (stateDir: string) =>
  ledger
    .readLedger(ledger.ledgerPath(stateDir))
    .records.filter(r => r.kind.startsWith('p0_')) as ledger.P0OwnerRecord[]

describe('post-merge P0 lease widening', () => {
  test('a no-commit widen request re-dispatches exactly once with the union lease; a second no-commit escalates', async t => {
    const env = setup(t)
    const firstArgv = ['scripts/kovo-dispatch.mjs', '--dag', env.dagFile, ...BASE_FLAGS]
    const sp = fakeDispatcher(env.log, [
      'Confirmed; the fix also needs `src/other.ts`.\nLEASE_WIDEN: src/other.ts\nLEASE_WIDEN: AGENTS.md ../x.ts',
      'Still blocked.\nLEASE_WIDEN: src/more.ts',
    ])
    const code = await supervise(env, firstArgv, sp.fn)
    assert.equal(code, 1)
    assert.equal(sp.calls.length, 2, 'one first attempt + exactly one widened retry, never a third')
    const widenedDag = join(dirname(env.dagFile), `${ID}-w.dag.json`)
    assert.deepEqual(sp.calls[1], ['scripts/kovo-dispatch.mjs', '--dag', widenedDag, ...BASE_FLAGS])
    const [node] = JSON.parse(readFileSync(widenedDag, 'utf8')) as Array<{
      stream: string
      lease: string[]
      promptFile: string
    }>
    assert.equal(node!.stream, p0WidenedStream(ID))
    assert.deepEqual(node!.lease, [...FIRST_LEASE, 'src/other.ts'])
    const brief = readFileSync(node!.promptFile, 'utf8')
    assert.match(brief, /First attempt brief\./)
    assert.match(brief, /Lease-widened retry/)

    const widened = p0WidenedStream(ID)
    const rows = ownerRecords(env.stateDir).slice(2)
    assert.deepEqual(
      rows.map(r => [r.kind, r.stream]),
      [
        ['p0_claimed', widened],
        ['p0_dispatched', widened],
        ['p0_needs_owner', widened],
      ],
    )
    const terminal = rows.at(-1)!
    assert.deepEqual(terminal.kind === 'p0_needs_owner' && terminal.files, ['src/more.ts'])
    const owner = ledger
      .foldLedger(ledger.readLedger(ledger.ledgerPath(env.stateDir)).records)
      .owners.get(ID)!
    assert.equal(owner.reclaims, p0.MAX_RECLAIMS, 'the widened retry spends the reclaim budget')
    const p0Log = readFileSync(ledger.p0LogPath(env.stateDir), 'utf8')
    assert.match(
      p0Log,
      new RegExp(
        `POST_MERGE_P0_LEASE_WIDENED id=${ID} from=fix-p0-${ID} stream=${widened} added=src/other.ts rejected=AGENTS.md:agent-docs,`,
      ),
    )
    assert.match(
      p0Log,
      new RegExp(
        `POST_MERGE_P0_UNOWNED id=${ID} stream=${widened} reason=lease-widened retry .* needs=src/more.ts`,
      ),
    )

    // --status shows both attempts; a later dispatch pass with the supervisor gone never re-dispatches.
    const status = p0.collectP0Status(env.stateDir, { isAlive: () => false })
    assert.match(
      p0.p0StatusLines(status)[0]!,
      new RegExp(`owner=${widened} claim=needs_owner attempts=fix-p0-${ID},${widened}`),
    )
    const pass = fakeDispatcher(env.log, [])
    const findings = ledger.foldLedger(
      ledger.readLedger(ledger.ledgerPath(env.stateDir)).records,
    ).findings
    const out = await p0.dispatchOpenP0s(
      { repo: env.repo, stateDir: env.stateDir, findings },
      {
        env: { ...process.env, [p0.AUTODISPATCH_ENV]: '1' },
        spawn: pass.fn,
        isAlive: () => false,
        say: () => {},
      },
    )
    assert.equal(pass.calls.length, 0)
    assert.deepEqual(
      out.map(o => o.status),
      ['error'],
    )
    assert.equal(
      p0IdOfBranch(`agents/${widened}`),
      ID,
      'the widened branch closes / supersedes its P0',
    )
  })

  test('a kernel file in the request adds the R3-05 lane and --allow-kernel --kernel-review', async t => {
    const env = setup(t)
    const sp = fakeDispatcher(env.log, [`LEASE_WIDEN: \`${KERNEL_FILE}\``, 'no'])
    await supervise(env, ['scripts/kovo-dispatch.mjs', '--dag', env.dagFile, ...BASE_FLAGS], sp.fn)
    assert.equal(sp.calls.length, 2)
    assert.deepEqual(sp.calls[1]!.slice(-3), [
      '--allow-kernel',
      '--kernel-review',
      '--sync-kernel-review',
    ])
    const [node] = JSON.parse(readFileSync(sp.calls[1]![2]!, 'utf8')) as Array<{ lease: string[] }>
    assert.deepEqual(node!.lease, [
      ...FIRST_LEASE,
      KERNEL_FILE,
      ...P0_KERNEL_LANE_LEASE,
      'tests/parity/corpus/*-0a1b2c3d4e5f-fp.json',
    ])
  })

  test('no request, an inadmissible request or a spent widened retry never re-dispatches: one terminal row', async t => {
    for (const [result, files] of [
      ['blocked, no request', []],
      [
        'LEASE_WIDEN: src/feature.ts /abs/x.ts .agents/rules/r.md',
        ['src/feature.ts', '/abs/x.ts', '.agents/rules/r.md'],
      ],
    ] as const) {
      const env = setup(t)
      const sp = fakeDispatcher(env.log, [result])
      await supervise(env, ['scripts/kovo-dispatch.mjs', '--dag', env.dagFile], sp.fn)
      assert.equal(sp.calls.length, 1, result)
      const rows = ownerRecords(env.stateDir)
      assert.deepEqual(
        rows.slice(2).map(r => [r.kind, r.stream]),
        [['p0_needs_owner', p0.p0Stream(ID)]],
        result,
      )
      const terminal = rows[2]!
      assert.deepEqual(terminal.kind === 'p0_needs_owner' && terminal.files, [...files], result)
    }
    const spent = setup(t)
    const ts = new Date().toISOString()
    const stream = p0.p0Stream(ID)
    ledger.appendLedger(ledger.ledgerPath(spent.stateDir), [
      { kind: 'p0_claimed', id: ID, stream: p0WidenedStream(ID), pid: 1, reclaim: true, ts },
      { kind: 'p0_claimed', id: ID, stream, pid: SUPERVISOR_PID, reclaim: true, ts },
    ])
    const sp = fakeDispatcher(spent.log, ['LEASE_WIDEN: src/other.ts'])
    await supervise(spent, ['scripts/kovo-dispatch.mjs', '--dag', spent.dagFile], sp.fn)
    assert.equal(sp.calls.length, 1)
    const p0Log = readFileSync(ledger.p0LogPath(spent.stateDir), 'utf8')
    assert.match(
      p0Log,
      new RegExp(
        `POST_MERGE_P0_LEASE_WIDEN_SKIPPED id=${ID} reason=ineligible: widened retry already spent`,
      ),
    )
    assert.match(
      p0Log,
      new RegExp(`POST_MERGE_P0_UNOWNED id=${ID} stream=${stream} .* needs=src/other.ts`),
    )
  })

  test('a first attempt that was itself a reclaim still gets its one widened retry', async t => {
    const env = setup(t)
    const ts = new Date().toISOString()
    ledger.appendLedger(ledger.ledgerPath(env.stateDir), [
      {
        kind: 'p0_claimed',
        id: ID,
        stream: p0.p0Stream(ID),
        pid: SUPERVISOR_PID,
        reclaim: true,
        ts,
      },
    ])
    const sp = fakeDispatcher(env.log, ['LEASE_WIDEN: src/other.ts', 'still blocked'])
    await supervise(env, ['scripts/kovo-dispatch.mjs', '--dag', env.dagFile], sp.fn)
    assert.equal(
      sp.calls.length,
      2,
      'the dead-claimant reclaim budget never spends the widened retry',
    )
  })

  test('exit check: two trailing LEASE_WIDEN lines past the clipped summary trigger exactly one widened retry', async t => {
    const env = setup(t)
    const sp = fakeDispatcher(env.log, [
      'Confirmed both findings; the fix needs files outside my lease.\n\n' +
        'Option 1 touches `src/elsewhere.ts` (prose: ignored).\n\n' +
        'LEASE_WIDEN: src/other.ts\nLEASE_WIDEN: src/third.ts',
      'Still blocked.',
    ])
    await supervise(env, ['scripts/kovo-dispatch.mjs', '--dag', env.dagFile, ...BASE_FLAGS], sp.fn)
    assert.equal(sp.calls.length, 2, 'exactly one widened re-dispatch')
    const [node] = JSON.parse(readFileSync(sp.calls[1]![2]!, 'utf8')) as Array<{ lease: string[] }>
    assert.deepEqual(node!.lease, [...FIRST_LEASE, 'src/other.ts', 'src/third.ts'])
    const p0Log = readFileSync(ledger.p0LogPath(env.stateDir), 'utf8')
    assert.match(p0Log, /POST_MERGE_P0_LEASE_WIDENED .*added=src\/other\.ts,src\/third\.ts/)
  })

  test('a RESULT with no commits and no widen request logs one skip line and is terminal needs-owner', async t => {
    const env = setup(t)
    const sp = fakeDispatcher(env.log, ['Needs src/other.ts and src/third.ts.'])
    await supervise(env, ['scripts/kovo-dispatch.mjs', '--dag', env.dagFile], sp.fn)
    assert.equal(sp.calls.length, 1)
    assert.equal(ownerRecords(env.stateDir).at(-1)!.kind, 'p0_needs_owner')
    const lines = readFileSync(ledger.p0LogPath(env.stateDir), 'utf8').trim().split('\n')
    assert.equal(lines.length, 2)
    assert.match(
      lines[0]!,
      new RegExp(`POST_MERGE_P0_LEASE_WIDEN_SKIPPED id=${ID} reason=no widen request found`),
    )
    assert.match(
      lines[1]!,
      new RegExp(`POST_MERGE_P0_UNOWNED id=${ID} .*first attempt ended without commits`),
    )
  })

  test('an attempt with no RESULT marker is a retryable infra fault (timer backoff), never needs-owner', async t => {
    const env = setup(t)
    const sp = fakeDispatcher(env.log, ['LEASE_WIDEN: src/other.ts'], { marker: false })
    await supervise(env, ['scripts/kovo-dispatch.mjs', '--dag', env.dagFile], sp.fn)
    assert.equal(sp.calls.length, 1, 'no widened retry without a result')
    const owners = ownerRecords(env.stateDir)
    assert.ok(!owners.some(r => r.kind === 'p0_needs_owner'), 'an infra fault is never terminal')
    const fault = owners.at(-1)!
    assert.equal(fault.kind, 'p0_attempt_fault')
    assert.deepEqual(fault.kind === 'p0_attempt_fault' && [fault.stream, fault.pid, fault.fault], [
      p0.p0Stream(ID),
      SUPERVISOR_PID,
      'no-result',
    ])
    const lines = readFileSync(ledger.p0LogPath(env.stateDir), 'utf8').trim().split('\n')
    assert.equal(lines.length, 2)
    assert.match(
      lines[0]!,
      new RegExp(
        `POST_MERGE_P0_LEASE_WIDEN_SKIPPED id=${ID} reason=no worker result: job log .* has no RESULT marker`,
      ),
    )
    assert.match(
      lines[1]!,
      new RegExp(
        `POST_MERGE_P0_ATTEMPT_FAULT id=${ID} stream=fix-p0-${ID} fault=no-result retry=backoff`,
      ),
    )

    // Handed to the unowned-retry path: the claim is retryable and the fault counts toward the backoff streak.
    const claim = () => p0.collectP0Status(env.stateDir, { isAlive: () => false })[0]!.claim
    const streak = () =>
      p0RetryStreaks(ledger.readLedger(ledger.ledgerPath(env.stateDir)).records).get(ID)!
    const budgets = p0RetryBudgets({})
    assert.equal(claim(), 'unowned')
    assert.equal(streak().failures, 1)
    assert.equal(p0RetrySchedule(streak(), Date.now(), budgets).kind, 'backoff')
    assert.deepEqual(p0RetrySchedule(streak(), Date.now() + budgets.periodMs + 1000, budgets), {
      kind: 'due',
      attempt: 2,
    })
    // The faulted attempt's own late start row (fast exit) neither re-owns the P0 nor resets the streak.
    const append = (...rows: ledger.P0OwnerRecord[]) =>
      ledger.appendLedger(ledger.ledgerPath(env.stateDir), rows)
    const ts = new Date().toISOString()
    append({
      kind: 'p0_dispatched',
      logOffset: 0,
      id: ID,
      stream: p0.p0Stream(ID),
      pid: SUPERVISOR_PID,
      log: env.log,
      ts,
    })
    assert.deepEqual([claim(), streak().failures], ['unowned', 1])
    // A retry that faults again extends the streak (bounded by the schedule's exhaustion, never a loop) ...
    const stream = p0.p0Stream(ID)
    append(
      { kind: 'p0_claimed', id: ID, stream, pid: 777_002, reclaim: true, ts },
      {
        kind: 'p0_attempt_fault',
        id: ID,
        stream,
        pid: 777_002,
        fault: 'no-result',
        reason: 'oom',
        ts,
      },
      { kind: 'p0_dispatched', logOffset: 0, id: ID, stream, pid: 777_002, log: env.log, ts },
    )
    assert.deepEqual([claim(), streak().failures], ['unowned', 2])
    // ... while an attempt that ran to a RESULT resets it.
    append({ kind: 'p0_dispatched', logOffset: 0, id: ID, stream, pid: 777_003, log: env.log, ts })
    assert.equal(streak().failures, 0)
  })

  test('a lease-widened retry with no RESULT marker is an infra fault too, not needs-owner', async t => {
    const env = setup(t)
    const sp = fakeDispatcher(env.log, ['LEASE_WIDEN: src/other.ts', 'LEASE_WIDEN: src/third.ts'])
    let i = 0
    const fn = ((cmd: string, argv: string[], o: unknown) => {
      const child = (sp.fn as unknown as (...a: unknown[]) => EventEmitter)(cmd, argv, o)
      if (i++ === 1) {
        // Strip the relayed RESULT from the retry's job log: the worker died before its final message.
        const jobLog = `${argv[argv.indexOf('--dag') + 1]!}.job-1.log`
        writeFileSync(
          jobLog,
          readFileSync(jobLog, 'utf8')
            .split('\n')
            .filter(l => !l.startsWith(RESULT_MARKER))
            .join('\n'),
        )
      }
      return child
    }) as unknown as typeof spawn
    await supervise(env, ['scripts/kovo-dispatch.mjs', '--dag', env.dagFile], fn)
    assert.equal(sp.calls.length, 2)
    const last = ownerRecords(env.stateDir).at(-1)!
    assert.equal(last.kind, 'p0_attempt_fault')
    assert.equal(last.stream, p0WidenedStream(ID))
    assert.ok(!ownerRecords(env.stateDir).some(r => r.kind === 'p0_needs_owner'))
  })

  test("worker-exec relays an implement worker's full final result, as readJobResult reads it back", async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-p0-widen-relay-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const result = `${'Long analysis. '.repeat(400)}\nLEASE_WIDEN: src/other.ts\nLEASE_WIDEN: src/third.ts`
    const sessionLog = join(dir, 'session.log')
    writeFileSync(sessionLog, `${JSON.stringify({ type: 'result', result })}\n`)
    let out = ''
    const exit = await runWorkerExec(
      [
        '--stream',
        'fix-p0-x',
        '--mode',
        'implement',
        '--model',
        'opus',
        '--base',
        'a'.repeat(40),
      ].concat([
        '--local-worktree',
        join(dir, 'wt'),
        '--prompt-b64',
        Buffer.from('p').toString('base64'),
      ]),
      {
        env: { KOVO_POOL_REMOTE: '1', KOVO_POOL_NODE: 'kovo-worker-1', KOVO_TMPDIR: dir },
        cwd: dir,
        stdout: { write: (c: string) => ((out += c), true) },
        stderr: { write: () => true },
        runDispatch: async () => ({ exitCode: 0, action: 'ok', logPath: sessionLog }),
        workerExecOxfmt: () => {},
        registerWorkerStart: () => null,
        registerWorkerExit: () => {},
      },
    )
    assert.equal(exit, 0)
    const jobLog = join(dir, 'batch.log')
    writeFileSync(jobLog, out)
    assert.deepEqual(readJobResult(jobLog), { kind: 'result', text: result })
    assert.equal(readJobResult(join(dir, 'gone.log')).kind, 'missing')
  })

  test('admission: literal repo paths only, never agent docs, .git, symlink escapes or already-leased files', t => {
    const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-widen-admit-'))
    t.after(() => rmSync(repo, { recursive: true, force: true }))
    symlinkSync(tmpdir(), join(repo, 'outside'))
    mkdirSync(join(repo, 'src'))
    assert.deepEqual(parseLeaseWidenRequest('x\n- `LEASE_WIDEN: a.ts, b.ts`\nLEASE_WIDEN: a.ts'), {
      kind: 'requested',
      paths: ['a.ts', 'b.ts'],
    })
    assert.deepEqual(parseLeaseWidenRequest('lease widen: a.ts'), { kind: 'none' })
    const plan = p0WidenLease(
      ['src/a.ts'],
      [
        'src/a.ts',
        'src/*.ts',
        '/etc/x',
        '../y.ts',
        '.git/config',
        'CLAUDE.md',
        'outside/z.ts',
        'path/to/file.ts',
        'src/b.ts',
      ],
      {
        repo,
        leadId: ID,
        isKernel: () => false,
        isAgentDoc: f => f === 'CLAUDE.md',
        inLease: (f, l) => l.includes(f),
      },
    )
    assert.equal(plan.kind, 'widened')
    if (plan.kind !== 'widened') return
    assert.deepEqual(plan.added, ['src/b.ts'])
    assert.deepEqual(plan.lease, ['src/a.ts', 'src/b.ts'])
    assert.deepEqual(
      plan.rejected.map(r => r.path),
      [
        'src/a.ts',
        'src/*.ts',
        '/etc/x',
        '../y.ts',
        '.git/config',
        'CLAUDE.md',
        'outside/z.ts',
        'path/to/file.ts',
      ],
    )
  })

  test('real process: the supervisor CLI re-dispatches a stub dispatcher once on the -w stream', t => {
    const env = setup(t)
    const callsFile = join(env.stateDir, 'calls.jsonl')
    writeFileSync(
      join(env.repo, 'scripts', 'kovo-dispatch.mjs'),
      [
        "import { appendFileSync, readFileSync, writeFileSync } from 'node:fs'",
        "const dag = process.argv[process.argv.indexOf('--dag') + 1]",
        "const [node] = JSON.parse(readFileSync(dag, 'utf8'))",
        '// dispatchOne transferred the claim to the supervisor: this stub is its child',
        "writeFileSync(process.env.FAKE_PIDFILE, process.ppid + '\\n')",
        "appendFileSync(process.env.FAKE_CALLS, JSON.stringify({ stream: node.stream, lease: node.lease }) + '\\n')",
        "const jobLog = dag + '.job.log'",
        `const relay = ${JSON.stringify(RESULT_MARKER)} + Buffer.from('LEASE_WIDEN: src/other.ts').toString('base64')`,
        "writeFileSync(jobLog, '--- result ---\\n' + relay + '\\n')",
        "process.stdout.write(node.stream + ' | implement | opus | local | 1 | no-commits | ' + jobLog + '\\n')",
        'process.exit(1)',
      ].join('\n'),
    )
    const fd = openSync(env.log, 'a')
    const argv = p0.p0SupervisorArgv(ID, env.stateDir, [
      'scripts/kovo-dispatch.mjs',
      '--dag',
      env.dagFile,
    ])
    const r = spawnSync(process.execPath, argv, {
      cwd: env.repo,
      env: {
        ...process.env,
        FAKE_CALLS: callsFile,
        FAKE_PIDFILE: p0.p0ClaimPaths(env.stateDir, ID).pidFile,
      },
      stdio: ['ignore', fd, fd],
      timeout: 20_000,
    })
    closeSync(fd)
    assert.equal(r.status, 1, readFileSync(env.log, 'utf8'))
    assert.equal(argv[0], SUPERVISOR)
    const calls = readFileSync(callsFile, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as { stream: string; lease: string[] })
    assert.deepEqual(calls, [
      { stream: p0.p0Stream(ID), lease: FIRST_LEASE },
      { stream: p0WidenedStream(ID), lease: [...FIRST_LEASE, 'src/other.ts'] },
    ])
    assert.match(readFileSync(ledger.p0LogPath(env.stateDir), 'utf8'), /POST_MERGE_P0_UNOWNED/)
  })
})
