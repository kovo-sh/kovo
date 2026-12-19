// ci-auto-heal main-red.lock lifecycle, end to end: when a failed CI run stamps the lock, when it must not (stale
// ancestor / awaited newer run), when unreadable failed steps fail closed, and when a GREEN pass may retire it.
// Real process: every case spawns scripts/ci-auto-heal.mjs against a real local git origin and a PATH-free `gh` shim.
// Consolidates the former:
//   tests/ci-auto-heal-green-during-verify-relock.test.ts
//   tests/ci-auto-heal-green-restamped-lock.test.ts
//   tests/ci-auto-heal-stale-relock.test.ts
//   tests/ci-auto-heal-unreadable-jobs-timeout-locks.test.ts
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import type { SpawnSyncReturns } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')
const STAMP_CLI = join(REPO_ROOT, 'scripts', 'lib', 'main-red-lock-ownership.mts')

type TestCtx = { after: (fn: () => void) => void }

// ---------------------------------------------------------------------------------------------------------------
// Shared fixture: temp dir + real git origin, `gh` shim, ci-auto-heal spawn.
// ---------------------------------------------------------------------------------------------------------------

const JOBS = {
  jobs: [
    {
      name: 'fast-tests (1)',
      conclusion: 'failure',
      steps: [{ name: 'Run fast hermetic unit suites', conclusion: 'failure' }],
    },
  ],
}
const LOG =
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-10T22:30:00.000Z   ' +
  'FAIL tests/widget.test.ts (1 unlisted / 4 cases, 120ms) — exit 1\n' +
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-10T22:30:00.000Z       ' +
  'AssertionError: expected 1 to equal 2'

const failed = (id: number, headSha: string, createdAt: string) => ({
  databaseId: id,
  headSha,
  status: 'completed',
  conclusion: 'failure',
  createdAt,
  url: `https://example.invalid/runs/${id}`,
  attempt: 1,
})

/** A node shebang script at `path` (mode 755) with the given body lines. */
function writeShim(path: string, body: readonly string[]): void {
  writeFileSync(path, [`#!${process.execPath}`, ...body].join('\n'), { mode: 0o755 })
}

/** JS source printing `text` verbatim on stdout (for shim bodies). */
const printSrc = (text: string) => `process.stdout.write(${JSON.stringify(text)})`

/**
 * `gh` shim: `run list` writes `listExpr` (a JS expression); `--log-failed` runs `onLogFailed` statements;
 * `--json jobs` prints `jobsStdout`; anything else (including an omitted branch) exits 1.
 */
function writeGhShim(
  path: string,
  spec: { listExpr: string; onLogFailed?: readonly string[]; jobsStdout?: string },
): void {
  const body = [
    "const fs = require('node:fs')",
    'const a = process.argv.slice(2)',
    `if (a[1] === 'list') process.stdout.write(${spec.listExpr})`,
  ]
  if (spec.onLogFailed !== undefined)
    body.push("else if (a.includes('--log-failed')) {", ...spec.onLogFailed.map(l => `  ${l}`), '}')
  if (spec.jobsStdout !== undefined)
    body.push(`else if (a.includes('jobs')) ${printSrc(spec.jobsStdout)}`)
  body.push('else process.exit(1)')
  writeShim(path, body)
}

/** The last stdout line of a `--json` run, parsed. */
const lastJson = (res: SpawnSyncReturns<string>) =>
  JSON.parse(res.stdout.trim().split('\n').at(-1) ?? '{}')

/** Temp dir (removed after the test), a `repo` clone with an `origin.git` bare remote, and the heal spawner. */
function healFixture(t: TestCtx, prefix: string) {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  const origin = join(dir, 'origin.git')
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
      cwd: root,
      encoding: 'utf8',
      input: '',
    }).trim()
  execFileSync('git', ['init', '-q', '--bare', '-b', 'main', origin])
  execFileSync('git', ['init', '-q', '-b', 'main', root])
  git('remote', 'add', 'origin', origin)
  /** An empty commit on the local `main`; returns its sha. */
  const commit = (message: string) => {
    git('commit', '-q', '--allow-empty', '-m', message)
    return git('rev-parse', 'HEAD')
  }
  const stateDir = join(dir, 'state')
  const gh = join(dir, 'fake-gh')
  /** One real `ci-auto-heal.mjs <mode> --json` process against this fixture. */
  const spawnHeal = (mode: '--check' | '--heal', extraEnv: Record<string, string> = {}) =>
    spawnSync(process.execPath, [SCRIPT, '--root', root, mode, '--json'], {
      env: {
        ...process.env,
        ...extraEnv,
        KOVO_GH_BIN: gh,
        KOVO_CI_HEAL_STATE_DIR: stateDir,
        KOVO_GATE_STATE_DIR: stateDir,
        KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
      },
      encoding: 'utf8',
      timeout: 30_000,
    })
  return { dir, git, commit, stateDir, lockFile: join(stateDir, 'main-red.lock'), gh, spawnHeal }
}

// ---------------------------------------------------------------------------------------------------------------
// Former tests/ci-auto-heal-green-during-verify-relock.test.ts
// ci-auto-heal judges a failed run fresh (not superseded) before its slow dossier/verification steps, then stamps
// main-red.lock. A concurrent GREEN pass for a descendant head can record lastGreen and clear the lock in between;
// the later stamp would then lock main on a verdict the green run already covers. ensureLock re-judges after
// stamping and retires only its own stamp; a green that does not cover the failed head leaves the lock.
// The `gh` shim's `--log-failed` call (mid-verification) records the concurrent green in the heal state.
// ---------------------------------------------------------------------------------------------------------------

function runGreenMidVerify(t: TestCtx, greenOn: 'descendant' | 'unrelated') {
  const f = healFixture(t, 'ci-heal-green-mid-verify-')
  const base = f.commit('base')
  const broken = f.commit('broken')
  const fix = f.commit('fix')
  f.git('push', '-q', 'origin', `${broken}:refs/heads/main`)
  const stateFile = join(f.stateDir, 'ci-heal-state.json')
  const greenSha = greenOn === 'descendant' ? fix : base
  const greenState = {
    version: 1,
    consecutive: 0,
    runs: {},
    lastGreen: { runId: '901', sha: greenSha, at: 't1' },
  }
  const runs = [failed(900, broken, '2026-12-13T10:00:00Z')]
  writeGhShim(f.gh, {
    listExpr: JSON.stringify(JSON.stringify(runs)),
    onLogFailed: [
      // The concurrent GREEN pass lands mid-verification: lastGreen recorded, its clear found no lock yet.
      `fs.mkdirSync(${JSON.stringify(f.stateDir)}, { recursive: true })`,
      `fs.writeFileSync(${JSON.stringify(stateFile)}, ${JSON.stringify(JSON.stringify(greenState))})`,
      printSrc(LOG),
    ],
    jobsStdout: JSON.stringify(JOBS),
  })
  const res = f.spawnHeal('--check')
  assert.equal(res.error, undefined)
  const json = lastJson(res)
  const logFile = join(f.stateDir, 'ci-heal-log.jsonl')
  const events = existsSync(logFile) ? readFileSync(logFile, 'utf8') : ''
  return { json, lockFile: f.lockFile, events }
}

describe('ci-auto-heal ensureLock re-judges a green recorded mid-verification', () => {
  it('a green covering the failed head recorded meanwhile retires the just-stamped lock', t => {
    const { json, lockFile, events } = runGreenMidVerify(t, 'descendant')
    assert.equal(json.status, 'FAILED')
    assert.equal(
      existsSync(lockFile),
      false,
      'main is not locked on a verdict the green run covers',
    )
    assert.match(events, /"type":"red_lock_retired_by_green"/)
  })

  it('a green on an older (non-covering) head leaves the lock in place', t => {
    const { json, lockFile, events } = runGreenMidVerify(t, 'unrelated')
    assert.equal(json.status, 'FAILED')
    assert.equal(existsSync(lockFile), true)
    assert.doesNotMatch(events, /red_lock_retired_by_green/)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Former tests/ci-auto-heal-green-restamped-lock.test.ts
// ci-auto-heal GREEN retires a stale CI main-red.lock only while the lock on disk is still covered by the green run.
// merge-stream.sh step 0 re-stamps ci_check locks with `--mode replace` (same source: the lockId is kept), so a newer
// failing run can rewrite the lock between ci-auto-heal's read and its compare-and-clear. The clear must re-judge
// that rewrite with the coverage claim, not a snapshot verdict, or main is unlocked while red (pmr-573c9a270bb8).
// Spawns --heal with a `git` PATH shim that re-stamps the lock through the real stamp CLI on the first coverage
// check, then execs the real git.
// ---------------------------------------------------------------------------------------------------------------

const ciCheckLock = (sha: string, at: string) =>
  `locked_at=${at}\nbase=main\nsha=${sha}\nreason=CI verify.yml failed on main\nsource=ci_check\n`

function setupRestamp(t: TestCtx) {
  const f = healFixture(t, 'ci-heal-green-restamp-')
  const oldRed = f.commit('old red')
  const green = f.commit('green')
  const newerRed = f.commit('newer red')
  f.git('push', '-q', 'origin', `${green}:refs/heads/main`)

  const { lockFile } = f
  const bin = join(f.dir, 'bin')
  mkdirSync(bin)
  const realGit = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
  const marker = join(f.dir, 'restamped')
  // On the first `merge-base --is-ancestor <oldRed> …`: merge-stream step 0 re-stamps the ci_check lock for the
  // newer red (same source → same lockId) through the real stamp CLI, then the real git answers.
  writeShim(join(bin, 'git'), [
    "const { spawnSync } = require('node:child_process')",
    "const fs = require('node:fs')",
    'const a = process.argv.slice(2)',
    `if (a.includes('merge-base') && a.includes(${JSON.stringify(oldRed)}) && !fs.existsSync(${JSON.stringify(marker)})) {`,
    `  fs.writeFileSync(${JSON.stringify(marker)}, '')`,
    `  const s = spawnSync(process.execPath, [${JSON.stringify(STAMP_CLI)}, 'stamp', '--file', ` +
      `${JSON.stringify(lockFile)}, '--mode', 'replace'],`,
    `    { input: ${JSON.stringify(ciCheckLock(newerRed, 't1'))}, encoding: 'utf8' })`,
    "  if (s.status !== 0 || !s.stdout.startsWith('rewritten ')) { " +
      'process.stderr.write(`restamp: ${s.stdout}${s.stderr}`); process.exit(97) }',
    '}',
    `const r = spawnSync(${JSON.stringify(realGit)}, a, { stdio: 'inherit' })`,
    'process.exit(r.status ?? 1)',
  ])
  const greenRun = { ...failed(900, green, '2026-12-13T10:00:00Z'), conclusion: 'success' }
  writeGhShim(f.gh, { listExpr: JSON.stringify(JSON.stringify([greenRun])) })
  const runHeal = () => {
    const res = f.spawnHeal('--heal', { PATH: `${bin}:${process.env.PATH ?? ''}` })
    assert.equal(res.error, undefined)
    assert.equal(res.status, 0, res.stderr)
    return lastJson(res)
  }
  const stamp = (body: string) =>
    execFileSync(process.execPath, [STAMP_CLI, 'stamp', '--file', lockFile, '--mode', 'replace'], {
      input: body,
      encoding: 'utf8',
    }).trim()
  return { oldRed, green, newerRed, lockFile, marker, runHeal, stamp }
}

describe('ci-auto-heal GREEN --heal re-judges a re-stamped ci_check lock before clearing it', () => {
  it('GREEN --heal keeps a same-id ci_check lock re-stamped for a sha the green run does not cover', t => {
    const { oldRed, newerRed, lockFile, marker, runHeal, stamp } = setupRestamp(t)
    mkdirSync(dirname(lockFile), { recursive: true })
    const [outcome, token] = stamp(ciCheckLock(oldRed, 't0')).split(' ')
    assert.equal(outcome, 'created')

    const res = runHeal()
    assert.equal(res.status, 'GREEN')
    assert.equal(existsSync(marker), true, 'the re-stamp ran between the read and the clear')
    assert.equal(res.staleLock, true, 'the snapshot lock was covered by the green run')
    assert.equal(res.lockCleared, false, 'the re-stamped live red lock is not cleared')
    assert.equal(existsSync(lockFile), true, 'main stays locked while the newer run is red')
    const live = readFileSync(lockFile, 'utf8')
    assert.match(live, new RegExp(`^sha=${newerRed}$`, 'm'))
    assert.match(
      live,
      new RegExp(`^lockId=${token}$`, 'm'),
      'same id: only the claim tells them apart',
    )
  })

  it('GREEN --heal still retires a covered ci_check lock that was not rewritten', t => {
    const { green, lockFile, marker, runHeal, stamp } = setupRestamp(t)
    mkdirSync(dirname(lockFile), { recursive: true })
    writeFileSync(marker, '') // no re-stamp
    stamp(ciCheckLock(green, 't0'))
    const res = runHeal()
    assert.equal(res.status, 'GREEN')
    assert.deepEqual([res.staleLock, res.lockCleared], [true, true])
    assert.equal(existsSync(lockFile), false)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Former tests/ci-auto-heal-stale-relock.test.ts
// ci-auto-heal must never (re-)write main-red.lock for a failed run on an ancestor of the origin tip
// whose newer CI run is not yet listed, nor while a newer run on a descendant sha is in_progress (it may hold
// the fix). It must still lock when the origin tip itself concluded red, and when the awaited run fails too
// (once per red streak: the merge train keeps one run pending almost always, so waiting never starves the lock).
// ---------------------------------------------------------------------------------------------------------------

function setupStale(t: TestCtx) {
  const f = healFixture(t, 'ci-heal-relock-')
  const ancestorSha = f.commit('broken')
  const fixSha = f.commit('ci fix')
  const nextSha = f.commit('next landing')
  const listFile = join(f.dir, 'runs.json')
  writeGhShim(f.gh, {
    listExpr: `fs.readFileSync(${JSON.stringify(listFile)}, 'utf8')`,
    onLogFailed: [printSrc(LOG)],
    jobsStdout: JSON.stringify(JOBS),
  })
  const runCheck = (originTip: string, runs: unknown[]) => {
    f.git('push', '-q', '--force', 'origin', `${originTip}:refs/heads/main`)
    writeFileSync(listFile, JSON.stringify(runs))
    const res = f.spawnHeal('--check')
    assert.equal(res.error, undefined)
    return { status: res.status, json: lastJson(res) }
  }
  return { ancestorSha, fixSha, nextSha, lockFile: f.lockFile, runCheck }
}

describe('ci-auto-heal stale ancestor re-lock', () => {
  it('origin tip ahead of the failed ancestor (newer run unlisted): no main-red.lock', t => {
    const { ancestorSha, fixSha, lockFile, runCheck } = setupStale(t)
    const oldRed = failed(48659994131, ancestorSha, '2026-12-10T22:00:00Z')
    // Newer run on the fix commit not yet listed by `gh run list` (the observed 3s race).
    const unlisted = runCheck(fixSha, [oldRed])
    assert.equal(unlisted.status, 0)
    assert.equal(unlisted.json.status, 'NOOP_SUPERSEDED')
    assert.equal(unlisted.json.supersededBy.headSha, fixSha)
    assert.equal(existsSync(lockFile), false, 'never re-lock main for an ancestor failure')
  })

  it('a stale failure with a newer descendant run in_progress records and waits: no lock, no heal', t => {
    const { ancestorSha, fixSha, lockFile, runCheck } = setupStale(t)
    const oldRed = failed(49068468246, ancestorSha, '2026-12-13T04:40:00Z')
    const running = {
      ...oldRed,
      databaseId: 49069278352,
      headSha: fixSha,
      status: 'in_progress',
      conclusion: null,
      createdAt: '2026-12-13T04:55:00Z',
    }
    const waiting = runCheck(fixSha, [running, oldRed])
    assert.equal(waiting.status, 1, 'the newest completed run is red: --check never reads green')
    assert.equal(waiting.json.status, 'NOOP_AWAITING_NEWER_RUN')
    assert.equal(waiting.json.runId, '49068468246')
    assert.deepEqual(waiting.json.awaitingNewerRun, { runId: '49069278352', headSha: fixSha })
    assert.equal(
      existsSync(lockFile),
      false,
      'never lock main behind a newer run that may hold the fix',
    )
    // The newer descendant run goes green: main was never locked.
    const green = runCheck(fixSha, [
      { ...running, status: 'completed', conclusion: 'success' },
      oldRed,
    ])
    assert.equal(green.json.status, 'GREEN')
    assert.equal(existsSync(lockFile), false)
  })

  it('the awaited run fails too: it locks even behind a newer in_progress run (no starvation)', t => {
    const { ancestorSha, fixSha, nextSha, lockFile, runCheck } = setupStale(t)
    const oldRed = failed(48659994131, ancestorSha, '2026-12-10T22:00:00Z')
    const running = { ...oldRed, databaseId: 48664285646, headSha: fixSha, status: 'in_progress' }
    const pending = { ...running, conclusion: null, createdAt: '2026-12-10T22:37:40Z' }
    assert.equal(runCheck(fixSha, [pending, oldRed]).json.status, 'NOOP_AWAITING_NEWER_RUN')
    assert.equal(existsSync(lockFile), false)
    const awaitedRed = failed(48664285646, fixSha, '2026-12-10T22:37:40Z')
    const next = {
      ...pending,
      databaseId: 48670000000,
      headSha: nextSha,
      createdAt: '2026-12-10T22:50:00Z',
    }
    const res = runCheck(nextSha, [next, awaitedRed, oldRed])
    assert.equal(res.status, 1)
    assert.equal(res.json.status, 'FAILED')
    assert.equal(res.json.runId, '48664285646')
    assert.deepEqual(res.json.newerInProgress, {
      runId: '48670000000',
      headSha: nextSha,
      status: 'in_progress',
    })
    assert.ok(readFileSync(lockFile, 'utf8').split('\n').includes(`sha=${fixSha}`))
  })

  it('a queued (not yet running) newer run is no reason to wait: the completed failure locks', t => {
    const { ancestorSha, fixSha, lockFile, runCheck } = setupStale(t)
    const oldRed = failed(48659994131, ancestorSha, '2026-12-10T22:00:00Z')
    const queued = {
      ...oldRed,
      databaseId: 48664285646,
      headSha: fixSha,
      status: 'queued',
      conclusion: null,
    }
    const res = runCheck(fixSha, [{ ...queued, createdAt: '2026-12-10T22:37:40Z' }, oldRed])
    assert.equal(res.json.status, 'FAILED')
    assert.ok(readFileSync(lockFile, 'utf8').split('\n').includes(`sha=${ancestorSha}`))
  })

  it('origin tip itself concluded red: fails closed and writes main-red.lock', t => {
    const { fixSha, lockFile, runCheck } = setupStale(t)
    const res = runCheck(fixSha, [failed(48700000001, fixSha, '2026-12-10T22:50:00Z')])
    assert.equal(res.status, 1)
    assert.equal(res.json.status, 'FAILED')
    const lock = readFileSync(lockFile, 'utf8')
    assert.ok(lock.split('\n').includes(`sha=${fixSha}`), lock)
    assert.match(lock, /^source=ci_auto_heal$/m)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Former tests/ci-auto-heal-unreadable-jobs-timeout-locks.test.ts
// ci-auto-heal: a pure node:test timeout log on runAttempt 1 is only a timeout flake when the run's failed steps
// are readable and every one is a test step. When `gh run view --json jobs` returns unreadable JSON, or a jobs list
// with no failed step, `failedSteps` is empty and the every-step test used to pass vacuously. The run was then
// classed a flake (rerun / local-green) and skipped main-red.lock. No readable failed step is ambiguous: lock.
// ---------------------------------------------------------------------------------------------------------------

// A pure timeout: only `TIMEOUT (>55s)` file-kill evidence, zero assertion / compile / lint lines.
const TIMEOUT_LOG =
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-15T10:00:00.000Z   ' +
  'FAIL tests/widget.test.ts (1 unlisted / 0 cases, 55002ms) — <timeout> — TIMEOUT (>55s)\n'

function checkUnreadableJobs(t: TestCtx, jobsStdout: string) {
  const f = healFixture(t, 'ci-heal-unreadable-jobs-')
  const headSha = f.commit('red')
  f.git('push', '-q', 'origin', 'main')
  const run = failed(51000000001, headSha, '2026-12-15T10:00:00Z')
  writeGhShim(f.gh, {
    listExpr: JSON.stringify(JSON.stringify([run])),
    onLogFailed: [printSrc(TIMEOUT_LOG)],
    jobsStdout,
  })
  const res = f.spawnHeal('--check')
  assert.equal(res.error, undefined)
  const json = lastJson(res)
  return { status: res.status, json, locked: existsSync(f.lockFile) }
}

describe('ci-auto-heal: unreadable failed steps never read as a pure timeout flake', () => {
  const cases = {
    'unparseable jobs JSON': 'gh: HTTP 502 Bad Gateway (not JSON)',
    'a jobs list with no failed step': JSON.stringify({
      jobs: [{ name: 'fast-tests (1)', conclusion: 'failure', steps: [] }],
    }),
  }
  for (const [label, jobsStdout] of Object.entries(cases)) {
    it(`${label}: the timeout-only log takes main-red.lock`, t => {
      const r = checkUnreadableJobs(t, jobsStdout)
      assert.equal(r.json.status, 'FAILED', JSON.stringify(r.json))
      assert.equal(r.status, 1)
      assert.equal(r.locked, true, 'fail closed: no readable failed step means lock')
    })
  }
})
