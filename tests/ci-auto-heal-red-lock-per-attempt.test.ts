/**
 * ci-auto-heal re-reads the red lock before EVERY dispatch. Before this fix the operator-lock gate and the
 * `--clear-red-lock-if` token were read once, before the attempt loop: a red lock written mid-run let the loop spend
 * its remaining Opus attempts and the critical owned fix during an operator freeze (each landing refused with
 * BLOCKED_RED_MAIN and counted as merge_rejected), then end in COORDINATOR_ESCALATE.
 * Real processes: scripts/ci-auto-heal.mjs --heal against a sandbox git repo, a `gh` shim, a stub kovo-dispatch.mjs and
 * a stub merge-stream.sh; scripts/merge-queue-daemon.mjs --status reads the stop row. No network.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { readRedLock } from '../scripts/lib/main-red-lock-ownership.mts'
import { HEAL_STOPPED_RED_LOCK_EVENT } from '../scripts/lib/ci-red-status.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CI_HEAL = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')
const DAEMON = join(REPO_ROOT, 'scripts', 'merge-queue-daemon.mjs')
const RUN_ID = 61177221445

const baseEnv = () =>
  Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_')))

/**
 * `dispatchScript`: body of the stub scripts/kovo-dispatch.mjs (`LOCK` = the sandbox main-red.lock path, `LOG` = the
 * dispatch argv log). The stub merge-stream.sh reports BLOCKED_RED_MAIN (exit 1) and records each call.
 */
function sandbox(t: TestContext, dispatchScript: string) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-red-lock-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  mkdirSync(state)
  const lockFile = join(state, 'main-red.lock')
  const dispatchLog = join(dir, 'dispatch.log')
  const mergeLog = join(dir, 'merge.log')
  writeFileSync(join(root, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  writeFileSync(
    join(root, 'scripts', 'kovo-dispatch.mjs'),
    [
      "import { appendFileSync, writeFileSync } from 'node:fs'",
      `const LOCK = ${JSON.stringify(lockFile)}`,
      `const LOG = ${JSON.stringify(dispatchLog)}`,
      "appendFileSync(LOG, process.argv.slice(2).join(' ') + '\\n')",
      dispatchScript,
    ].join('\n'),
  )
  writeFileSync(
    join(root, 'scripts', 'merge-stream.sh'),
    [
      `echo "$*" >> ${JSON.stringify(mergeLog)}`,
      `echo '{"status":"BLOCKED_RED_MAIN","reason":"main became locked red while the gate ran"}'`,
      'exit 1',
    ].join('\n'),
  )
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-C', root, ...args], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('branch', `agents/ci-heal-${RUN_ID}`)
  git('branch', `agents/ci-heal-${RUN_ID}-owned`)
  const head = git('rev-parse', 'HEAD')
  const run = {
    databaseId: RUN_ID,
    headSha: head,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-20T10:00:00Z',
    url: `https://example.invalid/runs/${RUN_ID}`,
    attempt: 1,
  }
  const replies = {
    list: JSON.stringify([run]),
    jobs: JSON.stringify({
      jobs: [
        { name: 'typecheck', conclusion: 'failure', steps: [{ name: 'Run tsc', conclusion: 'failure' }] },
      ],
    }),
    '--log-failed': 'typecheck\tRun tsc\t2026-12-20T10:01:00.000Z error TS2322: bad type\n',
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
  const heal = (maxAttempts: number) => {
    const r = spawnSync(
      process.execPath,
      [CI_HEAL, '--root', root, '--heal', '--max-attempts', String(maxAttempts), '--json'],
      { env, encoding: 'utf8', timeout: 15_000 },
    )
    assert.equal(r.error, undefined)
    return { code: r.status, stderr: r.stderr, json: JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') }
  }
  const lines = (f: string) => (existsSync(f) ? readFileSync(f, 'utf8').trim().split('\n') : [])
  const events = (type: string) =>
    lines(join(state, 'ci-heal-log.jsonl'))
      .map(l => JSON.parse(l) as Record<string, unknown>)
      .filter(e => e.type === type)
  const healState = () =>
    JSON.parse(readFileSync(join(state, 'ci-heal-state.json'), 'utf8')) as {
      consecutive: number
      runs: Record<string, { attempts: { n: number; outcome: string }[]; ownedFix?: unknown }>
    }
  const status = () => {
    const r = spawnSync(process.execPath, [DAEMON, '--status', '--json'], {
      cwd: root,
      env: { ...env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    return JSON.parse(r.stdout) as {
      ciRed: { lastHealStoppedRedLock: { runId: string; attempt: number; stage: string } | null }
    }
  }
  return {
    lockFile,
    heal,
    events,
    healState,
    status,
    dispatches: () => lines(dispatchLog),
    merges: () => lines(mergeLog),
  }
}

/** A manual operator hold (no `source=`), as `--set-red-lock` writes it. */
const MANUAL_LOCK = "writeFileSync(LOCK, 'locked_at=2026-12-20T10:02:00Z\\nbase=main\\nsha=0\\nreason=operator freeze\\n')"

describe('ci-auto-heal re-reads the red lock on every attempt', () => {
  it('a red lock written during attempt 1 stops the loop before attempt 2 and before the owned fix', t => {
    // Attempt 1's worker fails (exit 1, a dispatch_failed attempt) after an operator froze main meanwhile.
    const sb = sandbox(t, `${MANUAL_LOCK}\nprocess.exit(1)`)
    const r = sb.heal(3)
    assert.equal(r.code, 3, r.stderr)
    assert.equal(r.json.status, 'HEAL_BLOCKED_OPERATOR_LOCK', JSON.stringify(r.json))
    assert.equal(r.json.attempt, 2)
    assert.equal(r.json.stage, 'lock_gate')
    assert.equal(sb.dispatches().length, 1, 'no attempt 2, no owned fix')
    const st = sb.healState()
    assert.equal(st.consecutive, 1, 'only the dispatched attempt is spent')
    assert.deepEqual(
      st.runs[String(RUN_ID)].attempts.map(a => [a.n, a.outcome]),
      [[1, 'dispatch_failed']],
    )
    assert.equal(st.runs[String(RUN_ID)].ownedFix, undefined)
    assert.equal(sb.events('escalate').length, 0)
    const lock = readRedLock(sb.lockFile)
    assert.ok(lock, 'the operator lock is kept')
    assert.deepEqual(
      sb.events(HEAL_STOPPED_RED_LOCK_EVENT).map(e => [e.attempt, e.stage, e.lockToken, e.lockSource]),
      [[2, 'lock_gate', lock.token, 'manual']],
    )
    assert.match(r.stderr, new RegExp(`^HEAL_BLOCKED_OPERATOR_LOCK run=${RUN_ID} attempt=2 stage=lock_gate`, 'm'))
    const stop = sb.status().ciRed.lastHealStoppedRedLock
    assert.deepEqual([stop?.runId, stop?.attempt, stop?.stage], [String(RUN_ID), 2, 'lock_gate'])
  })

  it('a BLOCKED_RED_MAIN landing stops the loop at once: no further attempt, no owned fix, no escalation', t => {
    // Every heal worker succeeds; merge-stream refuses each landing with BLOCKED_RED_MAIN.
    const sb = sandbox(t, 'process.exit(0)')
    const r = sb.heal(3)
    assert.equal(r.code, 3, r.stderr)
    assert.equal(r.json.status, 'HEAL_STOPPED_RED_MAIN', JSON.stringify(r.json))
    assert.equal(r.json.attempt, 1)
    assert.equal(sb.dispatches().length, 1)
    assert.equal(sb.merges().length, 1)
    assert.match(sb.merges()[0], /--clear-red-lock-if none /, 'no lock on disk when attempt 1 was gated')
    const st = sb.healState()
    assert.deepEqual(
      st.runs[String(RUN_ID)].attempts.map(a => [a.n, a.outcome]),
      [[1, 'merge_blocked_red_main']],
      'never counted as merge_rejected',
    )
    assert.equal(st.runs[String(RUN_ID)].ownedFix, undefined)
    assert.equal(sb.events('escalate').length, 0)
    assert.deepEqual(
      sb.events(HEAL_STOPPED_RED_LOCK_EVENT).map(e => [e.attempt, e.stage]),
      [[1, 'merge_blocked_red_main']],
    )
    const stop = sb.status().ciRed.lastHealStoppedRedLock
    assert.deepEqual([stop?.attempt, stop?.stage], [1, 'merge_blocked_red_main'])
  })
})
