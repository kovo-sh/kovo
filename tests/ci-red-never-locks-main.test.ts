/**
 * GitHub red never locks main (12-18 policy). A GitHub outage failed one verify.yml run, ci-auto-heal locked main,
 * every later run ended `cancelled`, and the merge train landed nothing for 45+ minutes although our own gate had
 * passed the same tests. Only our own gates (merge_batch_main_red, the post-landing sweep, red-revert, a manual
 * `--set-red-lock`) may lock main now. A red GitHub run is ONE `ci_red_no_lock` ledger row (reported by
 * `merge-queue-daemon.mjs --status`) plus the heal at normal priority and the escalation; a legacy CI-sourced lock
 * (`source=ci_check|ci_auto_heal`) still on disk is retired on the next --heal tick (`ci_lock_retired_policy`).
 * Real processes: scripts/ci-auto-heal.mjs --heal against a sandbox git repo, a `gh` shim and a stub
 * kovo-dispatch.mjs (records its argv, exits 1); scripts/merge-queue-daemon.mjs --status; no network.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { readRedLock, stampRedLock } from '../scripts/lib/main-red-lock-ownership.mts'
import { MAIN_RED_LOCK_SOURCE } from '../scripts/lib/merge-batch-main-red.mts'
import {
  CI_HEAL_LOG_TAIL_BYTES,
  ciRedStatusLines,
  readCiRedStatus,
} from '../scripts/lib/ci-red-status.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CI_HEAL = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')
const DAEMON = join(REPO_ROOT, 'scripts', 'merge-queue-daemon.mjs')
const RUN_ID = 50377221445

/** The caller env without any inherited KOVO_* state-dir overrides (every path is the sandbox's). */
const baseEnv = () =>
  Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_')))

function sandbox(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-red-never-locks-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  mkdirSync(state)
  const dispatchLog = join(dir, 'dispatch.log')
  writeFileSync(
    join(root, 'scripts', 'kovo-dispatch.mjs'),
    [
      "import { appendFileSync } from 'node:fs'",
      `appendFileSync(${JSON.stringify(dispatchLog)}, process.argv.slice(2).join(' ') + '\\n')`,
      'process.exit(1)',
    ].join('\n'),
  )
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-C', root, ...args], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const head = git('rev-parse', 'HEAD')
  const run = {
    databaseId: RUN_ID,
    headSha: head,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-18T20:08:00Z',
    url: `https://example.invalid/runs/${RUN_ID}`,
    attempt: 1,
  }
  // A non-test job: no worker re-run, a red verdict straight away.
  const jobs = {
    jobs: [
      {
        name: 'typecheck',
        conclusion: 'failure',
        steps: [{ name: 'Run tsc', conclusion: 'failure' }],
      },
    ],
  }
  const replies = {
    list: JSON.stringify([run]),
    jobs: JSON.stringify(jobs),
    '--log-failed': 'typecheck\tRun tsc\t2026-12-18T20:09:00.000Z error TS2322: bad type\n',
  }
  const gh = join(dir, 'fake-gh')
  writeFileSync(
    gh,
    [
      `#!${process.execPath}`,
      `const replies = ${JSON.stringify(replies)}`,
      "const key = process.argv[3] === 'list' ? 'list' : process.argv.at(-1)",
      'if (!(key in replies)) process.exit(1)',
      'process.stdout.write(replies[key])',
    ].join('\n'),
    { mode: 0o755 },
  )
  const env = {
    ...baseEnv(),
    KOVO_GH_BIN: gh,
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
  }
  const lockFile = join(state, 'main-red.lock')
  const heal = () => {
    const r = spawnSync(
      process.execPath,
      [CI_HEAL, '--root', root, '--heal', '--max-attempts', '1', '--json'],
      {
        env,
        encoding: 'utf8',
        timeout: 15_000,
      },
    )
    assert.equal(r.error, undefined)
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
  const status = (json: boolean) => {
    const r = spawnSync(process.execPath, [DAEMON, '--status', ...(json ? ['--json'] : [])], {
      cwd: root,
      env: { ...env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
      encoding: 'utf8',
      timeout: 20_000,
    })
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
  return { head, lockFile, heal, events, dispatches, status, lock }
}

const priorityOf = (argv: string) => /--merge-priority (\S+)/.exec(argv)?.[1]

describe('GitHub CI red never locks main', () => {
  it('a red GitHub run writes no lock, ledgers one ci_red_no_lock row, dispatches at normal priority, then escalates', t => {
    const sb = sandbox(t)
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
    const json = JSON.parse(sb.status(true)) as {
      redLock: boolean
      ciRed: { lastRedNoLock: { runId: string; headSha: string } | null }
    }
    assert.equal(json.redLock, false)
    assert.deepEqual(
      [json.ciRed.lastRedNoLock?.runId, json.ciRed.lastRedNoLock?.headSha],
      [String(RUN_ID), sb.head],
    )
    assert.match(sb.status(false), new RegExp(`^  ci_red_no_lock: +run=${RUN_ID} sha=`, 'm'))
  })

  for (const source of ['ci_auto_heal', 'ci_check'])
    it(`an existing ${source} lock is retired (ci_lock_retired_policy) and never re-written`, t => {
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
      const status = JSON.parse(sb.status(true)) as {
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

describe('readCiRedStatus: the --status view of the ci-heal ledger', () => {
  it('reads the newest rows from a bounded tail, reporting truncation and unparsable rows', t => {
    const dir = mkdtempSync(join(tmpdir(), 'ci-red-status-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const log = join(dir, 'ci-heal-log.jsonl')
    assert.deepEqual(readCiRedStatus(log), {
      lastRedNoLock: null,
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
