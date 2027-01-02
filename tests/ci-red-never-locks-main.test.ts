/**
 * GitHub red never locks main (12-18 policy). A GitHub outage failed one verify.yml run, ci-auto-heal locked main,
 * every later run ended `cancelled`, and the merge train landed nothing for 45+ minutes although our own gate had
 * passed the same tests. Only our own gates (merge_batch_main_red, the post-landing sweep, red-revert, a manual
 * `--set-red-lock`) may lock main now. A red GitHub run is ONE `ci_red_no_lock` ledger row (reported by
 * `merge-queue-daemon.mjs --status`) plus the heal at normal priority and the escalation; a legacy CI-sourced lock
 * (`source=ci_check|ci_auto_heal`) still on disk is retired on the next --heal tick (`ci_lock_retired_policy`).
 * The same poll settles the owed post-merge full sweeps a completed run covers (ci-heal-sweep-settle.mts).
 * scripts/ci-auto-heal.mjs --heal runs against a sandbox git repo, a `gh` shim and a stub kovo-dispatch.mjs (records
 * its argv, exits 1), then scripts/merge-queue-daemon.mjs --status; no network. The first case starts both as real
 * processes; the others call the same `main` in-process, because ~50 CLI boots outgrew the file budget on a busy host.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  clearOwnedRedLock,
  clearRedLockById,
  readRedLock,
  stampRedLock,
} from '../scripts/lib/main-red-lock-ownership.mts'
import { MAIN_RED_LOCK_SOURCE } from '../scripts/lib/merge-batch-main-red.mts'
import {
  CI_HEAL_LOG_TAIL_BYTES,
  HEAL_STOPPED_RED_LOCK_EVENT,
  ciRedStatusLines,
  readCiRedStatus,
} from '../scripts/lib/ci-red-status.mts'
import { readConsultLatch } from '../scripts/lib/gate-unit-cache-latch.mts'
import { fastTestsReachedVerdict } from '../scripts/lib/ci-heal-sweep-settle.mts'
import { classifyFailedLogRead } from '../scripts/lib/ci-log-readability.mts'
import { formatTimingsSeed, TIMINGS_SEED_REL } from '../scripts/lib/fast-test-timings-refresh.mts'
import { fakeGh } from './helpers/fake-gh.ts'
import { PRIVATE_SOURCES } from './helpers/private-sources.ts'
import { COPYABLE, copyPrepared, gitScript } from './helpers/git-script.ts'

type Write = (text: string) => void
const { main: healMain } = (await import('../scripts/ci-auto-heal.mjs' as string)) as {
  main: (argv: readonly string[], deps: { stdout: Write; stderr: Write }) => number
}
const { main: daemonMain } = (await import('../scripts/merge-queue-daemon.mjs' as string)) as {
  main: (argv: readonly string[], stdout: Write) => Promise<number>
}

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CI_HEAL = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')
const DAEMON = join(REPO_ROOT, 'scripts', 'merge-queue-daemon.mjs')
const RUN_ID = 50377221445

/** The caller env without any inherited KOVO_* state-dir overrides (every path is the sandbox's). */
const baseEnv = () =>
  Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_')))

interface GhFixture {
  readonly jobs: object
  readonly log: string
  readonly logExit: number
}
const TYPECHECK_RED: GhFixture = {
  // A non-test job: no worker re-run, a red verdict straight away.
  jobs: {
    jobs: [
      {
        name: 'typecheck',
        conclusion: 'failure',
        steps: [{ name: 'Run tsc', conclusion: 'failure' }],
      },
    ],
  },
  log: 'typecheck\tRun tsc\t2026-12-18T20:09:00.000Z error TS2322: bad type\n',
  logExit: 0,
}

const GIT_ID = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
}
/** Prepared sandbox repositories by stub dispatcher body, each built once per test process. */
const prepared = new Map<string, { readonly root: string; readonly head: string }>()
after(() => {
  for (const { root } of prepared.values()) rmSync(dirname(root), { recursive: true, force: true })
})

/** The repository of `sandbox`: its stubs log and lock beside the repo, so every copy finds its own files. */
function prepare(dispatchBody: string) {
  const root = join(mkdtempSync(join(tmpdir(), 'ci-red-never-locks-base-')), 'repo')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'kovo-dispatch.mjs'),
    [
      "import { appendFileSync, writeFileSync } from 'node:fs'",
      "const LOCK = new URL('../../state/main-red.lock', import.meta.url)",
      "appendFileSync(new URL('../../dispatch.log', import.meta.url), process.argv.slice(2).join(' ') + '\\n')",
      dispatchBody,
    ].join('\n'),
  )
  writeFileSync(join(root, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  writeFileSync(
    join(root, 'scripts', 'merge-stream.sh'),
    [
      'echo "$*" >> "$(dirname "$0")/../../merge.log"',
      `echo '{"status":"BLOCKED_RED_MAIN","reason":"main became locked red while the gate ran"}'`,
      'exit 1',
    ].join('\n'),
  )
  const init = `git init -q -b main\n${COPYABLE}\ngit add -A; git commit -q -m base
git branch "$1"; git rev-parse HEAD`
  const at = { cwd: root, env: { ...process.env, ...GIT_ID } }
  const repo = { root, head: gitScript(at, init, `agents/ci-heal-${RUN_ID}`) }
  prepared.set(dispatchBody, repo)
  return repo
}

/**
 * `dispatchBody`: the stub kovo-dispatch.mjs body after it logs its argv (`LOCK` = the sandbox main-red.lock path,
 * `writeFileSync` in scope). The stub merge-stream.sh answers BLOCKED_RED_MAIN (exit 1) and logs its argv.
 */
function sandbox(
  t: TestContext,
  fixture: GhFixture = TYPECHECK_RED,
  dispatchBody = 'process.exit(1)',
  cli: 'in_process' | 'real_process' = 'in_process',
) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-red-never-locks-'))
  const callerEnv = { ...process.env }
  t.after(() => {
    process.env = callerEnv
    rmSync(dir, { recursive: true, force: true })
  })
  const root = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(state)
  const base = prepared.get(dispatchBody) ?? prepare(dispatchBody)
  copyPrepared(base.root, root)
  const { head } = base
  const dispatchLog = join(dir, 'dispatch.log')
  const mergeLog = join(dir, 'merge.log')
  const lockFile = join(state, 'main-red.lock')
  // Whatever the case put in process.env (`useConfigOnly`): the fixture's own commits bring their identity.
  const fixtureEnv = { ...process.env, ...GIT_ID }
  const git = (...args: string[]) =>
    gitScript({ cwd: root, env: fixtureEnv }, 'exec git "$@"', ...args)
  const run = {
    databaseId: RUN_ID,
    headSha: head,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-18T20:08:00Z',
    url: `https://example.invalid/runs/${RUN_ID}`,
    attempt: 1,
  }
  const replies = {
    list: JSON.stringify([run]),
    jobs: JSON.stringify(fixture.jobs),
    '--log-failed': fixture.log,
  }
  const gh = fakeGh(dir, { '--log-failed': fixture.logExit })
  /** Replace what `gh run list` / `gh run view --json jobs` answer from the next call on. */
  const github = (runs: readonly object[], jobs: object | string, log = '') =>
    gh.reply({
      ...replies,
      list: JSON.stringify(runs),
      jobs: typeof jobs === 'string' ? jobs : JSON.stringify(jobs),
      '--log': log,
    })
  github([run], fixture.jobs)
  const gitConfig = join(dir, 'gitconfig')
  writeFileSync(gitConfig, '[user]\n\tuseConfigOnly = true\n')
  const env = {
    ...baseEnv(),
    KOVO_GH_BIN: gh.bin,
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_PRIVATE_SOURCES: PRIVATE_SOURCES, // a heal that pushes checks for private content first
    KOVO_DATA_DIR: join(dir, 'data'),
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    // No operator git identity, and none guessed from the hostname: every commit must bring its own.
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: gitConfig,
  }
  // The in-process CLIs and the children they start read the sandbox's environment.
  process.env = { ...env }
  const runHeal = (argv: string[]) => {
    if (cli === 'real_process')
      return spawnSync(process.execPath, [CI_HEAL, ...argv], { env, encoding: 'utf8' })
    let stdout = ''
    let stderr = ''
    const status = healMain(argv, {
      stdout: (s: string) => (stdout += s),
      stderr: (s: string) => (stderr += s),
    })
    return { status, stdout, stderr }
  }
  const heal = (maxAttempts = 1) => {
    const r = runHeal(['--root', root, '--heal', '--max-attempts', String(maxAttempts), '--json'])
    return {
      code: r.status,
      stderr: r.stderr,
      json: JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}'),
    }
  }
  const events = (type: string) => {
    const log = join(state, 'ci-heal-log.jsonl')
    if (!existsSync(log)) return []
    return readFileSync(log, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as Record<string, unknown>)
      .filter(e => e.type === type)
  }
  const dispatches = () =>
    existsSync(dispatchLog) ? readFileSync(dispatchLog, 'utf8').trim().split('\n') : []
  const merges = () =>
    existsSync(mergeLog) ? readFileSync(mergeLog, 'utf8').trim().split('\n') : []
  const status = async (json: boolean) => {
    const argv = ['--status', ...(json ? ['--json'] : [])]
    if (cli === 'in_process') {
      let stdout = ''
      const cwd = process.cwd()
      process.chdir(root)
      try {
        assert.equal(await daemonMain(argv, (s: string) => (stdout += s)), 0)
      } finally {
        process.chdir(cwd)
      }
      return stdout
    }
    const r = spawnSync(process.execPath, [DAEMON, ...argv], { cwd: root, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    return r.stdout
  }
  const lock = (source: string | null) =>
    stampRedLock(
      lockFile,
      `locked_at=2026-12-18T20:10:00Z\nbase=main\nsha=${head}\n` +
        `reason=CI verify.yml run #${RUN_ID} concluded failure on main\n` +
        (source === null ? '' : `source=${source}\n`),
      'create',
    )
  const ghCalls = () =>
    existsSync(gh.callsLog) ? readFileSync(gh.callsLog, 'utf8').trim().split('\n') : []
  const healState = () =>
    JSON.parse(readFileSync(join(state, 'ci-heal-state.json'), 'utf8')) as {
      consecutive: number
      runs: Record<string, Record<string, unknown>>
    }
  const ledgerFile = join(state, 'post-merge-full-sweep.jsonl')
  const land = (name: string, ageMs: number) => {
    const commit = 'git commit -q --allow-empty -m "$1"; git rev-parse HEAD'
    const sha = gitScript({ cwd: root, env: fixtureEnv }, commit, name)
    const at = new Date(Date.now() - ageMs).toISOString()
    const row = { at, sha, event: 'scheduled', base: 'main' }
    writeFileSync(ledgerFile, `${JSON.stringify(row)}\n`, { flag: 'a' })
    return sha
  }
  const ledger = () =>
    readFileSync(ledgerFile, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as Record<string, unknown>)
  const latch = () => readConsultLatch(env)
  const runOf = (headSha: string, conclusion: string, over: object = {}) => ({
    ...run,
    headSha,
    conclusion,
    ...over,
  })
  return {
    root,
    git,
    head,
    lockFile,
    heal,
    events,
    dispatches,
    merges,
    status,
    lock,
    ghCalls,
    healState,
    github,
    land,
    ledger,
    latch,
    runOf,
  }
}

const priorityOf = (argv: string) => /--merge-priority (\S+)/.exec(argv)?.[1]

describe('GitHub CI red never locks main', () => {
  it('a red GitHub run writes no lock, ledgers one ci_red_no_lock row, dispatches at normal priority, then escalates', async t => {
    const sb = sandbox(t, TYPECHECK_RED, undefined, 'real_process')
    const r = sb.heal()
    assert.equal(r.code, 2, r.stderr)
    assert.equal(r.json.status, 'COORDINATOR_ESCALATE', JSON.stringify(r.json))
    assert.equal(existsSync(sb.lockFile), false, 'GitHub red never locks main')
    assert.match(r.stderr, new RegExp(`^CI_RED_NO_LOCK run=${RUN_ID} reason=`, 'm'))
    const rows = sb.events('ci_red_no_lock')
    assert.deepEqual(
      rows.map(e => [e.runId, e.headSha, e.runAttempt]),
      [[String(RUN_ID), sb.head, 1]],
    )
    assert.deepEqual(
      sb.dispatches().map(priorityOf),
      ['normal', 'critical'],
      'the bounded heal attempt rides the normal lane; only the owned fix (escalation) is critical',
    )
    assert.equal(sb.events('escalate').length, 1)

    // The next tick keeps escalating without a second ledger row for the same run attempt, and still no lock.
    assert.equal(sb.heal().code, 2)
    assert.equal(sb.events('ci_red_no_lock').length, 1)
    assert.equal(existsSync(sb.lockFile), false)

    // merge-queue-daemon --status reports the row (JSON and human forms).
    const json = JSON.parse(await sb.status(true)) as {
      redLock: boolean
      ciRed: { lastRedNoLock: { runId: string; headSha: string } | null }
    }
    assert.equal(json.redLock, false)
    assert.deepEqual(
      [json.ciRed.lastRedNoLock?.runId, json.ciRed.lastRedNoLock?.headSha],
      [String(RUN_ID), sb.head],
    )
    assert.match(await sb.status(false), new RegExp(`^  ci_red_no_lock: +run=${RUN_ID} sha=`, 'm'))
  })

  for (const source of ['ci_auto_heal', 'ci_check'])
    it(`an existing ${source} lock is retired (ci_lock_retired_policy) and never re-written`, async t => {
      const sb = sandbox(t)
      const stamped = sb.lock(source)
      assert.equal(stamped.outcome, 'created')
      const r = sb.heal()
      assert.equal(r.json.status, 'COORDINATOR_ESCALATE', JSON.stringify(r.json))
      assert.equal(existsSync(sb.lockFile), false)
      assert.match(
        r.stderr,
        new RegExp(`^CI_LOCK_RETIRED_POLICY lock=${stamped.lockId} source=${source}$`, 'm'),
      )
      assert.deepEqual(
        sb.events('ci_lock_retired_policy').map(e => [e.lockToken, e.lockSource]),
        [[stamped.lockId, source]],
      )
      assert.equal(sb.dispatches().length, 2, 'the heal still runs')
      const status = JSON.parse(await sb.status(true)) as {
        ciRed: { lastLockRetired: { lockToken: string } | null }
      }
      assert.equal(status.ciRed.lastLockRetired?.lockToken, stamped.lockId)
    })

  it('a manual lock is kept byte-identical (the heal is blocked, the red still ledgered)', t => {
    const sb = sandbox(t)
    sb.lock(null)
    const before = readFileSync(sb.lockFile, 'utf8')
    const r = sb.heal()
    assert.equal(r.code, 3, r.stderr)
    assert.equal(r.json.status, 'HEAL_BLOCKED_OPERATOR_LOCK')
    assert.equal(readFileSync(sb.lockFile, 'utf8'), before)
    assert.deepEqual(sb.events('ci_lock_retired_policy'), [])
    assert.equal(sb.events('ci_red_no_lock').length, 1)
    assert.deepEqual(sb.dispatches(), [])
  })

  it('a merge_batch_main_red lock is kept byte-identical (our own gate owns it)', t => {
    const sb = sandbox(t)
    const stamped = sb.lock(MAIN_RED_LOCK_SOURCE)
    const before = readFileSync(sb.lockFile, 'utf8')
    const r = sb.heal()
    assert.equal(r.json.status, 'COORDINATOR_ESCALATE', JSON.stringify(r.json))
    assert.equal(readFileSync(sb.lockFile, 'utf8'), before)
    assert.equal(
      readRedLock(sb.lockFile)?.token,
      stamped.outcome === 'created' ? stamped.lockId : '',
    )
    assert.deepEqual(sb.events('ci_lock_retired_policy'), [])
    assert.deepEqual(sb.dispatches().map(priorityOf), ['normal', 'critical'])
  })
})

const HOUR_MS = 60 * 60_000
/** The five fast-test shards as `gh run view --json jobs` reports them; `over` replaces shards by number. */
const fastJobs = (over: Record<number, { conclusion: string; suite: string } | null> = {}) => ({
  jobs: [1, 2, 3, 4, 5].flatMap(k => {
    const o = over[k] === undefined ? { conclusion: 'success', suite: 'success' } : over[k]
    if (!o) return []
    const name = `Run fast hermetic unit suites (shard ${k}/5, quarantine & orphan enforced)`
    const steps = [
      { name: 'Run npm ci', conclusion: 'success' },
      { name, conclusion: o.suite },
    ]
    return [{ name: `fast-tests (${k})`, conclusion: o.conclusion, steps }]
  }),
})
const RED_SHARD = fastJobs({ 2: { conclusion: 'failure', suite: 'failure' } })
const latchReason = (l: ReturnType<typeof readConsultLatch>) =>
  l.kind === 'latched' ? l.reason : 'open'

describe('a completed GitHub Verify run settles the owed full sweep', () => {
  it('green settles the landings it contains, not a later one, and closes the overdue latch', async t => {
    const sb = sandbox(t)
    sb.land('one', 3 * HOUR_MS)
    const swept = sb.land('two', 2 * HOUR_MS)
    const later = sb.land('later', 60_000)
    assert.match(await sb.status(false), /FULL_SWEEP_OVERDUE /)
    assert.equal(latchReason(sb.latch()), 'full_sweep_overdue')

    sb.github([sb.runOf(swept, 'success')], fastJobs())
    const r = sb.heal()
    assert.equal(r.json.status, 'GREEN', r.stderr)
    const rows = sb.ledger()
    assert.deepEqual(
      rows.map(x => [x.event, x.sha]),
      [
        ['scheduled', later],
        ['github_verify', swept],
      ],
    )
    assert.deepEqual([rows[1]?.runId, rows[1]?.verdict], [String(RUN_ID), 'green'])
    assert.doesNotMatch(await sb.status(false), /FULL_SWEEP_/)
    assert.equal(latchReason(sb.latch()), 'open')

    // The same run is recorded, and its jobs read, once.
    const calls = sb.ghCalls().length
    sb.heal()
    assert.equal(sb.ledger().length, 2)
    assert.equal(sb.ghCalls().length, calls + 1, 'only the run list')
  })

  it('red settles them, writes no lock and keeps the consult latched until a green run', async t => {
    const sb = sandbox(t)
    const tip = sb.land('one', 2 * HOUR_MS)
    await sb.status(false)
    assert.equal(latchReason(sb.latch()), 'full_sweep_overdue')
    sb.github([sb.runOf(tip, 'failure')], RED_SHARD)
    sb.heal()
    assert.deepEqual(
      sb.ledger().map(x => [x.event, x.sha, x.verdict]),
      [['github_verify', tip, 'red']],
    )
    assert.equal(existsSync(sb.lockFile), false, 'GitHub red never locks main')
    assert.equal(sb.events('ci_red_no_lock').length, 1, 'the CI heal path still owns the red')
    assert.doesNotMatch(await sb.status(false), /FULL_SWEEP_/, 'settled: nothing overdue')
    assert.equal(latchReason(sb.latch()), 'full_sweep_overdue')

    // The failed jobs re-run green: the same run's new verdict replaces the red one.
    sb.github([sb.runOf(tip, 'success', { attempt: 2 })], fastJobs())
    sb.heal()
    assert.deepEqual(
      sb.ledger().map(x => [x.event, x.verdict]),
      [['github_verify', 'green']],
    )
    await sb.status(false)
    assert.equal(latchReason(sb.latch()), 'open')
  })

  it('a red run latches an open consult off', async t => {
    const sb = sandbox(t)
    const tip = sb.land('one', 60_000)
    sb.github([sb.runOf(tip, 'failure')], RED_SHARD)
    sb.heal()
    await sb.status(false)
    assert.equal(latchReason(sb.latch()), 'full_sweep_github_red')
  })

  const unsettled: { name: string; conclusion: string; jobs: object | string; fault: boolean }[] = [
    { name: 'a cancelled run', conclusion: 'cancelled', jobs: fastJobs(), fault: false },
    {
      name: 'a run with a cancelled shard',
      conclusion: 'failure',
      jobs: fastJobs({ 3: { conclusion: 'cancelled', suite: 'cancelled' } }),
      fault: false,
    },
    {
      name: 'a run whose shard failed before its suite step',
      conclusion: 'failure',
      jobs: fastJobs({ 3: { conclusion: 'failure', suite: 'skipped' } }),
      fault: false,
    },
    {
      name: 'a run missing a shard',
      conclusion: 'success',
      jobs: fastJobs({ 5: null }),
      fault: false,
    },
    { name: 'an unreadable jobs answer', conclusion: 'success', jobs: 'not json', fault: true },
  ]
  for (const c of unsettled)
    it(`${c.name} settles nothing; the landing goes overdue naming GitHub Verify`, async t => {
      const sb = sandbox(t)
      const tip = sb.land('one', 2 * HOUR_MS)
      sb.github([sb.runOf(tip, c.conclusion)], c.jobs)
      const r = sb.heal()
      assert.deepEqual(
        sb.ledger().map(x => [x.event, x.sha]),
        [['scheduled', tip]],
      )
      const faults = r.stderr.split('\n').filter(l => l.startsWith('GITHUB_SWEEP_SETTLE_FAULT '))
      assert.equal(faults.length, c.fault ? 1 : 0, r.stderr)
      assert.match(await sb.status(false), /FULL_SWEEP_OVERDUE .*no completed GitHub Verify run/)
      assert.equal(latchReason(sb.latch()), 'full_sweep_overdue')
    })

  it('a run on a commit this checkout does not hold is a fault, never a ledger row', t => {
    const sb = sandbox(t)
    const tip = sb.land('one', 60_000)
    sb.github([sb.runOf('ab'.repeat(20), 'success')], fastJobs())
    assert.match(sb.heal().stderr, /^GITHUB_SWEEP_SETTLE_FAULT /m)
    assert.deepEqual(
      sb.ledger().map(x => [x.event, x.sha]),
      [['scheduled', tip]],
    )
  })

  it('verify.yml still names its fast-test shards the way the settle reads them', () => {
    const yml = readFileSync(join(REPO_ROOT, '.github', 'workflows', 'verify.yml'), 'utf8')
    const job = /^  fast-tests:\n([\s\S]*?)^  \S/m.exec(yml)?.[1] ?? ''
    const shards = (/shard: \[([\d, ]+)\]/.exec(job)?.[1] ?? '').split(',').map(Number)
    const step = /- name: (.*\(shard .*)/.exec(job)?.[1] ?? ''
    const jobs = shards.map(k => ({
      name: `fast-tests (${k})`,
      steps: [{ name: step.replace('${{ matrix.shard }}', String(k)), conclusion: 'success' }],
    }))
    assert.ok(shards.length > 1)
    assert.equal(fastTestsReachedVerdict(jobs), true, step)
    assert.equal(fastTestsReachedVerdict(jobs.slice(1)), false)
  })
})

/** One green shard's `gh run view --log` lines. */
const shardLog = (k: number, ms: Record<string, number>) =>
  [
    'Fast-test summary (9.0s): 2/2 files passed, 0 failed (2/2 cases passed)',
    `GATE_FILE_MS ${JSON.stringify(ms)}`,
  ]
    .map(l => `fast-tests (${k})\tRun suites (shard ${k}/2)\t2026-12-18T20:09:00.0000000Z ${l}\n`)
    .join('')

describe('a green GitHub Verify run refreshes a stale timing seed through the merge train', () => {
  const FRESH = { 'tests/a.test.ts': 1200, 'tests/b.test.ts': 300 }
  /** A sandbox whose origin/main holds `files` as the seed beside tests a and b, and a merge-train CLI stub. */
  function seeded(t: TestContext, files: Record<string, number>) {
    const sb = sandbox(t)
    const write = (rel: string, text: string) => {
      mkdirSync(dirname(join(sb.root, rel)), { recursive: true })
      writeFileSync(join(sb.root, rel), text)
    }
    write(TIMINGS_SEED_REL, formatTimingsSeed(files))
    write('tests/a.test.ts', '')
    write('tests/b.test.ts', '')
    const queue = join(sb.root, '.git', 'queue.json')
    const refusal = join(sb.root, '.git', 'enqueue-refused')
    writeFileSync(queue, '[]')
    write(
      'scripts/lib/merge-train-queue.mjs',
      `import { existsSync, readFileSync, writeFileSync } from 'node:fs'
const [cmd, , branch, , sha, , priority] = process.argv.slice(2)
if (cmd === 'enqueue' && existsSync(${JSON.stringify(refusal)})) process.exit(1)
const entries = JSON.parse(readFileSync(${JSON.stringify(queue)}, 'utf8'))
if (cmd === 'enqueue') {
  entries.push({ branch, sha, priority, lane: process.env.KOVO_JOB_PRIORITY, state: 'queued' })
  writeFileSync(${JSON.stringify(queue)}, JSON.stringify(entries))
}
console.log(JSON.stringify({ entries }))
`,
    )
    sb.git('add', '-A')
    sb.git('commit', '-q', '-m', 'seed')
    const tip = sb.git('rev-parse', 'HEAD')
    sb.git('update-ref', 'refs/remotes/origin/main', tip)
    const log = shardLog(1, { 'tests/a.test.ts': 1234 }) + shardLog(2, { 'tests/b.test.ts': 321 })
    const green = (over: object = {}) =>
      sb.github([sb.runOf(tip, 'success', over)], fastJobs(), log)
    green()
    const tickets = () =>
      JSON.parse(readFileSync(queue, 'utf8')) as Record<
        'branch' | 'sha' | 'priority' | 'lane' | 'state',
        string
      >[]
    const settle = (state: string, status?: string) =>
      writeFileSync(queue, JSON.stringify(tickets().map(e => ({ ...e, state, status }))))
    /** The pre-enqueue check refuses every enqueue (exit 1, the queue untouched) while `on`. */
    const refuseEnqueue = (on: boolean) =>
      on ? writeFileSync(refusal, '') : rmSync(refusal, { force: true })
    const logReads = () => sb.ghCalls().filter(c => c.endsWith('--log')).length
    return { ...sb, tip, green, tickets, settle, logReads, write, refuseEnqueue }
  }

  it('a stale seed becomes one commit on main, enqueued once until a newer green run', t => {
    const sb = seeded(t, { 'tests/b.test.ts': 5000, 'tests/gone.test.ts': 900 })
    const r = sb.heal()
    assert.equal(r.json.status, 'GREEN', r.stderr)
    assert.match(r.stderr, /^TIMINGS_SEED_REFRESH_ENQUEUED .* 2 measured, 0 kept, 1 pruned/m)
    const [ticket, ...rest] = sb.tickets()
    assert.deepEqual(rest, [])
    assert.deepEqual(
      [ticket?.branch, ticket?.priority, ticket?.lane],
      ['agents/timings-seed-refresh', 'low', 'low'],
    )
    const sha = ticket!.sha
    assert.equal(sb.git('rev-parse', `${sha}^`), sb.tip)
    assert.equal(sb.git('diff', '--name-only', sb.tip, sha), TIMINGS_SEED_REL)
    assert.equal(`${sb.git('show', `${sha}:${TIMINGS_SEED_REL}`)}\n`, formatTimingsSeed(FRESH))
    assert.equal(sb.git('rev-parse', 'HEAD'), sb.tip, 'the checkout itself is untouched')

    // In the train, then rejected: the same green run is never tried again, a newer one is.
    sb.heal()
    sb.settle('failed')
    sb.heal()
    assert.deepEqual([sb.tickets().length, sb.logReads()], [1, 1])
    sb.green({ databaseId: RUN_ID + 1 })
    sb.heal()
    assert.deepEqual([sb.tickets().length, sb.logReads()], [2, 2])
  })

  it('a refused refresh after one that landed is rebuilt on the next newer green run', t => {
    const sb = seeded(t, { 'tests/b.test.ts': 5000, 'tests/gone.test.ts': 900 })
    sb.heal()
    const landed = sb.tickets()[0]!.sha
    sb.settle('landed', 'MERGED')
    // The seed goes stale again on top of the landed refresh.
    sb.git('merge', '-q', '--ff-only', landed)
    sb.write('tests/c.test.ts', '')
    sb.git('add', '-A')
    sb.git('commit', '-q', '-m', 'a new test')
    const tip = sb.git('rev-parse', 'HEAD')
    sb.git('update-ref', 'refs/remotes/origin/main', tip)
    const log = shardLog(1, { ...FRESH, 'tests/c.test.ts': 700 })
    const green = (databaseId: number) =>
      sb.github([sb.runOf(tip, 'success', { databaseId })], fastJobs(), log)

    green(RUN_ID + 1)
    sb.refuseEnqueue(true)
    assert.match(sb.heal().stderr, /^TIMINGS_SEED_REFRESH_FAULT .*enqueue exit 1/m)
    const refused = sb.git('rev-parse', 'agents/timings-seed-refresh')
    assert.notEqual(refused, landed)
    assert.deepEqual(
      sb.tickets().map(e => [e.sha, e.state]),
      [[landed, 'landed']],
      'premise: the landed ticket is the only one the train holds',
    )

    sb.refuseEnqueue(false)
    assert.doesNotMatch(sb.heal().stderr, /TIMINGS_SEED_REFRESH/, 'the same run is not tried twice')
    green(RUN_ID + 2)
    const r = sb.heal()
    assert.match(r.stderr, /^TIMINGS_SEED_REFRESH_ENQUEUED /m)
    assert.deepEqual(
      sb.tickets().map(e => e.state),
      ['landed', 'queued'],
    )
  })

  it('a fresh seed is left byte-identical: no log read, no branch, no ticket', t => {
    const sb = seeded(t, { 'tests/a.test.ts': 9000, 'tests/b.test.ts': 100 })
    const r = sb.heal()
    assert.equal(r.json.status, 'GREEN', r.stderr)
    assert.doesNotMatch(r.stderr, /TIMINGS_SEED_REFRESH/)
    assert.deepEqual([sb.tickets(), sb.logReads()], [[], 0])
    assert.equal(sb.git('branch', '--list', 'agents/timings-seed-refresh'), '')
    assert.equal(sb.git('status', '--porcelain'), '')
  })

  it('logs that do not cover the tree are a fault, never a branch', t => {
    const sb = seeded(t, {})
    sb.github([sb.runOf(sb.tip, 'success')], fastJobs(), shardLog(1, { 'tests/a.test.ts': 1234 }))
    assert.match(sb.heal().stderr, /^TIMINGS_SEED_REFRESH_FAULT .*leave the seed stale/m)
    assert.deepEqual(sb.tickets(), [])
  })
})

// Two test jobs failed; job A's log is a pure node:test timeout. Read alone, that log is a pure-timeout flake.
const TIMEOUT_A_LOG =
  'test-a\tRun tests\t2026-12-18T20:09:00.000Z not ok 1 - tests/slow.test.ts\n' +
  'test-a\tRun tests\t2026-12-18T20:09:00.000Z # test timed out after 25000ms\n'
const TWO_TEST_JOBS = {
  jobs: ['test-a', 'test-b'].map(name => ({
    name,
    conclusion: 'failure',
    steps: [{ name: 'Run tests', conclusion: 'failure' }],
  })),
}

describe('an unreadable --log-failed read is an alert, never a flake verdict', () => {
  const cases: { name: string; fixture: GhFixture; reason: string; missing: string[] }[] = [
    {
      name: 'a log read that exits non-zero',
      fixture: { jobs: TWO_TEST_JOBS, log: TIMEOUT_A_LOG, logExit: 1 },
      reason: 'exit',
      missing: ['test-a', 'test-b'],
    },
    {
      name: "a log naming only job A's timeout while job B also failed",
      fixture: { jobs: TWO_TEST_JOBS, log: TIMEOUT_A_LOG, logExit: 0 },
      reason: 'job_missing',
      missing: ['test-b'],
    },
  ]
  for (const c of cases)
    it(`${c.name}: one ci_log_unreadable row, the real-failure path, no lock`, async t => {
      const sb = sandbox(t, c.fixture)
      const r = sb.heal()
      assert.equal(r.code, 2, r.stderr)
      assert.equal(r.json.status, 'COORDINATOR_ESCALATE', JSON.stringify(r.json))
      assert.equal(existsSync(sb.lockFile), false, 'GitHub red never locks main')
      assert.match(
        r.stderr,
        new RegExp(
          `^CI_LOG_UNREADABLE run=${RUN_ID} attempt=1 reason=${c.reason} missing=${c.missing.join(',')}$`,
          'm',
        ),
      )
      assert.deepEqual(
        sb.events('ci_log_unreadable').map(e => [e.runId, e.runAttempt, e.reason, e.missingJobs]),
        [[String(RUN_ID), 1, c.reason, c.missing]],
      )
      // No pure-timeout verdict: no failed-jobs rerun, no local timeout re-run, the red ledgered and healed.
      assert.equal(
        sb.ghCalls().filter(a => a.startsWith('run rerun')).length,
        0,
        sb.ghCalls().join('\n'),
      )
      assert.equal(sb.events('rerun_transient').length, 0)
      assert.equal(sb.events('local_green_ci_timeout').length, 0)
      const rs = sb.healState().runs[String(RUN_ID)]
      assert.equal(rs?.localVerify, undefined)
      assert.equal(rs?.workerVerify, undefined)
      assert.equal(sb.events('ci_red_no_lock').length, 1)
      assert.deepEqual(sb.dispatches().map(priorityOf), ['normal', 'critical'])

      // The next tick on the same run attempt adds no second row; --status reports it.
      sb.heal()
      assert.equal(sb.events('ci_log_unreadable').length, 1)
      assert.equal(existsSync(sb.lockFile), false)
      const status = JSON.parse(await sb.status(true)) as {
        ciRed: { lastLogUnreadable: { runId: string; reason: string } | null }
      }
      assert.deepEqual(
        [status.ciRed.lastLogUnreadable?.runId, status.ciRed.lastLogUnreadable?.reason],
        [String(RUN_ID), c.reason],
      )
      assert.match(
        await sb.status(false),
        new RegExp(`^  ci_log_unreadable: +run=${RUN_ID} attempt=1 `, 'm'),
      )
    })
})

describe('classifyFailedLogRead', () => {
  it('names exit / empty / truncated / job_missing and passes only a complete read', () => {
    const read = (stdout: string, code = 0, bufferExceeded = false, maxBytes = 1 << 20) =>
      classifyFailedLogRead({
        logRes: { code, stdout, bufferExceeded },
        jobsJson: TWO_TEST_JOBS,
        maxBytes,
      })
    const both = 'test-a\tRun tests\tx\ntest-b\tRun tests\ty\n'
    assert.deepEqual(read(both), { kind: 'readable' })
    assert.deepEqual(read(both, 1), {
      kind: 'unreadable',
      reason: 'exit',
      missingJobs: ['test-a', 'test-b'],
    })
    assert.deepEqual(read(' \n'), {
      kind: 'unreadable',
      reason: 'empty',
      missingJobs: ['test-a', 'test-b'],
    })
    const all = ['test-a', 'test-b']
    assert.deepEqual(read(both, 1, true), {
      kind: 'unreadable',
      reason: 'truncated',
      missingJobs: all,
    })
    assert.deepEqual(read(both, 0, false, both.length), {
      kind: 'unreadable',
      reason: 'truncated',
      missingJobs: all,
    })
    assert.deepEqual(read(TIMEOUT_A_LOG), {
      kind: 'unreadable',
      reason: 'job_missing',
      missingJobs: ['test-b'],
    })
  })
})

/** A manual operator hold (no `source=`), as `--set-red-lock` writes it. */
const WRITE_MANUAL_LOCK =
  "writeFileSync(LOCK, 'locked_at=2026-12-20T10:02:00Z\\nbase=main\\nsha=0\\nreason=operator freeze\\n')"

const attemptsOf = (st: { runs: Record<string, Record<string, unknown>> }) =>
  (st.runs[String(RUN_ID)].attempts as { n: number; outcome: string }[]).map(a => [a.n, a.outcome])

/**
 * The red lock is re-read before EVERY heal dispatch. It used to be read once before the attempt loop: a lock written
 * mid-run let the loop spend its remaining attempts and the critical owned fix during an operator freeze (each landing
 * refused as BLOCKED_RED_MAIN and counted merge_rejected), then end in COORDINATOR_ESCALATE.
 */
describe('ci-auto-heal re-reads the red lock on every attempt', () => {
  it('a red lock written during attempt 1 stops the loop before attempt 2 and before the owned fix', async t => {
    // Attempt 1's worker fails (dispatch_failed) after an operator froze main meanwhile.
    const sb = sandbox(t, TYPECHECK_RED, `${WRITE_MANUAL_LOCK}\nprocess.exit(1)`)
    const r = sb.heal(3)
    assert.equal(r.code, 3, r.stderr)
    assert.equal(r.json.status, 'HEAL_BLOCKED_OPERATOR_LOCK', JSON.stringify(r.json))
    assert.deepEqual([r.json.attempt, r.json.stage], [2, 'lock_gate'])
    assert.equal(sb.dispatches().length, 1, 'no attempt 2, no owned fix')
    const st = sb.healState()
    assert.equal(st.consecutive, 1, 'only the dispatched attempt is spent')
    assert.deepEqual(attemptsOf(st), [[1, 'dispatch_failed']])
    assert.equal(st.runs[String(RUN_ID)].ownedFix, undefined)
    assert.deepEqual(sb.events('escalate'), [])
    const lock = readRedLock(sb.lockFile)
    assert.ok(lock, 'the operator lock is kept')
    assert.deepEqual(
      sb
        .events(HEAL_STOPPED_RED_LOCK_EVENT)
        .map(e => [e.attempt, e.stage, e.lockToken, e.lockSource]),
      [[2, 'lock_gate', lock.token, 'manual']],
    )
    assert.match(
      r.stderr,
      new RegExp(`^HEAL_BLOCKED_OPERATOR_LOCK run=${RUN_ID} attempt=2 stage=lock_gate`, 'm'),
    )
    const status = JSON.parse(await sb.status(true)) as {
      ciRed: { lastHealStoppedRedLock: { runId: string; attempt: number; stage: string } | null }
    }
    const stop = status.ciRed.lastHealStoppedRedLock
    assert.deepEqual([stop?.runId, stop?.attempt, stop?.stage], [String(RUN_ID), 2, 'lock_gate'])
    assert.match(
      await sb.status(false),
      new RegExp(`^  heal_stopped_red_lock: run=${RUN_ID} attempt=2 stage=lock_gate`, 'm'),
    )
  })

  it('a BLOCKED_RED_MAIN landing stops the loop at once: no further attempt, no owned fix, no escalation', t => {
    // The heal worker succeeds; merge-stream (the landing over a waivable lock) refuses it with BLOCKED_RED_MAIN.
    const sb = sandbox(t, TYPECHECK_RED, 'process.exit(0)')
    const stamped = sb.lock(MAIN_RED_LOCK_SOURCE)
    assert.equal(stamped.outcome, 'created')
    const r = sb.heal(3)
    assert.equal(r.code, 3, r.stderr)
    assert.equal(r.json.status, 'HEAL_STOPPED_RED_MAIN', JSON.stringify(r.json))
    assert.deepEqual([r.json.attempt, r.json.stage], [1, 'merge_blocked_red_main'])
    assert.equal(sb.dispatches().length, 1)
    assert.equal(sb.merges().length, 1)
    assert.match(
      sb.merges()[0],
      new RegExp(`--clear-red-lock-if ${readRedLock(sb.lockFile)?.token} `),
      'merge-stream waives the lock attempt 1 observed',
    )
    const st = sb.healState()
    assert.deepEqual(
      attemptsOf(st),
      [[1, 'merge_blocked_red_main']],
      'never counted as merge_rejected',
    )
    assert.equal(st.runs[String(RUN_ID)].ownedFix, undefined)
    assert.deepEqual(sb.events('escalate'), [])
    assert.deepEqual(
      sb.events(HEAL_STOPPED_RED_LOCK_EVENT).map(e => [e.attempt, e.stage]),
      [[1, 'merge_blocked_red_main']],
    )
  })
})

describe('readCiRedStatus: the --status view of the ci-heal ledger', () => {
  it('reads the newest rows from a bounded tail, reporting truncation and unparsable rows', t => {
    const dir = mkdtempSync(join(tmpdir(), 'ci-red-status-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const log = join(dir, 'ci-heal-log.jsonl')
    assert.deepEqual(readCiRedStatus(log), {
      lastRedNoLock: null,
      lastHealStoppedRedLock: null,
      lastLogUnreadable: null,
      lastLockRetired: null,
      truncated: false,
      unparsable: 0,
    })
    const row = (o: object) => `${JSON.stringify(o)}\n`
    const old = row({
      at: 't0',
      type: 'ci_red_no_lock',
      runId: '1',
      headSha: 'a'.repeat(40),
      reason: 'old',
    })
    const filler = row({ at: 't1', type: 'heal_attempt', pad: 'x'.repeat(CI_HEAL_LOG_TAIL_BYTES) })
    writeFileSync(
      log,
      old +
        filler +
        'not json\n' +
        row({
          at: 't2',
          type: 'ci_red_no_lock',
          runId: '2',
          headSha: 'b'.repeat(40),
          reason: 'typecheck',
        }) +
        row({
          at: 't3',
          type: 'ci_lock_retired_policy',
          lockToken: 'rl-x',
          lockSource: 'ci_check',
        }),
    )
    const s = readCiRedStatus(log)
    assert.equal(s.truncated, true)
    assert.equal(s.unparsable, 1)
    assert.deepEqual(s.lastRedNoLock, {
      at: 't2',
      runId: '2',
      headSha: 'b'.repeat(40),
      reason: 'typecheck',
    })
    assert.deepEqual(s.lastLockRetired, { at: 't3', lockToken: 'rl-x', lockSource: 'ci_check' })
    assert.deepEqual(ciRedStatusLines(s), [
      `  ci_red_no_lock:      run=2 sha=${'b'.repeat(12)} at=t2 reason=typecheck (main not locked)`,
      '  ci_lock_retired:     rl-x source=ci_check at=t3',
      '  ci_heal_log:         truncated=true unparsable=1',
    ])
  })
})

describe('a red lock is judged in place', () => {
  const held = (t: TestContext) => {
    const dir = mkdtempSync(join(tmpdir(), 'red-lock-in-place-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const file = join(dir, 'main-red.lock')
    stampRedLock(file, `source=${MAIN_RED_LOCK_SOURCE}\nsha=${'a'.repeat(40)}\n`, 'create')
    return { file, lock: readRedLock(file)! }
  }

  it('a clear that does not own the lock never takes it away, not even while judging it', t => {
    const { file, lock } = held(t)
    let whileJudged: unknown
    const refused = clearOwnedRedLock(file, () => {
      whileJudged = readRedLock(file)
      return false
    })
    assert.equal(refused, false)
    assert.deepEqual(whileJudged, lock, 'main stays visibly red during the ownership check')
    assert.deepEqual(readRedLock(file), lock, 'the same file: never moved and put back')
    assert.equal(clearRedLockById(file, `rl-${'0'.repeat(24)}`), false)
    assert.deepEqual(readRedLock(file), lock)
    assert.equal(clearRedLockById(file, lock.token), true)
    assert.equal(existsSync(file), false)
  })

  it('a clear that dies while judging leaves the lock', t => {
    const { file, lock } = held(t)
    assert.throws(() =>
      clearOwnedRedLock(file, () => {
        throw new Error('died mid-judgment')
      }),
    )
    assert.deepEqual(readRedLock(file), lock)
  })

  it('a rewrite keeps the id, an operator hold replaces it, and neither overwrites a newcomer', t => {
    const { file, lock } = held(t)
    const again = stampRedLock(
      file,
      `source=${MAIN_RED_LOCK_SOURCE}\nreason=again\n`,
      'refresh-own',
    )
    assert.deepEqual(again, { outcome: 'rewritten', lockId: lock.token })
    const hold = stampRedLock(file, 'reason=operator\n', 'replace')
    assert.equal(hold.outcome, 'replaced')
    assert.notEqual(readRedLock(file)?.token, lock.token)
    assert.equal(
      clearRedLockById(file, lock.token),
      false,
      'the hold is not the old writer’s to clear',
    )
    assert.equal(stampRedLock(file, 'source=other\n', 'refresh-own').outcome, 'kept')
  })
})
