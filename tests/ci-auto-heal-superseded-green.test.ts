// A CI red on an old main commit must not lock main once a newer main run on a descendant sha concluded green.
// Replays lock rl-00923c42 (2026-12-15): run 49422473291 failed at the broken head, the heal exhausted its
// attempts and stamped main-red.lock, the descendant run 49425382263 went green, yet every later tick read
// NOOP_IN_PROGRESS (the newest run, 52cf0aac's, was always in flight) and never cleared the lock.
// Real process: spawns scripts/ci-auto-heal.mjs against a real local git origin and a PATH-free `gh` shim that
// replays the `gh run list` sequence (one listing per call, the last one repeating).
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { readRedLock, stampRedLock } from '../scripts/lib/main-red-lock-ownership.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')

const RED_RUN = 49422473291
const GREEN_RUN = 49425382263
const PENDING_RUN = 49426000001
// A non-test job (typecheck): no local CI_ONLY re-run, no timeout ladder; a real red that locks and heals.
const JOBS = {
  jobs: [
    {
      name: 'typecheck',
      conclusion: 'failure',
      steps: [{ name: 'Run tsc', conclusion: 'failure' }],
    },
  ],
}
const LOG =
  "typecheck\tRun tsc\t2026-12-15T00:05:00.000Z src/x.ts(1,1): error TS2322: Type 'string' is not assignable."

function setup(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-superseded-green-'))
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
  git('commit', '-q', '--allow-empty', '-m', 'base')
  const baseSha = git('rev-parse', 'HEAD')
  git('commit', '-q', '--allow-empty', '-m', 'broken (2b3d24cd)')
  const redSha = git('rev-parse', 'HEAD')
  git('commit', '-q', '--allow-empty', '-m', 'memcap fix (585f29f)')
  const greenSha = git('rev-parse', 'HEAD')
  git('commit', '-q', '--allow-empty', '-m', 'next landing (52cf0aac)')
  const pendingSha = git('rev-parse', 'HEAD')
  git('remote', 'add', 'origin', origin)
  const stateDir = join(dir, 'state')
  const gh = join(dir, 'fake-gh')
  const seqFile = join(dir, 'list-seq.json')
  const counterFile = join(dir, 'list-count')
  writeFileSync(
    gh,
    [
      `#!${process.execPath}`,
      "const fs = require('node:fs')",
      'const a = process.argv.slice(2)',
      "if (a[1] === 'list') {",
      `  const seq = JSON.parse(fs.readFileSync(${JSON.stringify(seqFile)}, 'utf8'))`,
      `  const n = fs.existsSync(${JSON.stringify(counterFile)}) ? Number(fs.readFileSync(${JSON.stringify(counterFile)}, 'utf8')) : 0`,
      `  fs.writeFileSync(${JSON.stringify(counterFile)}, String(n + 1))`,
      '  process.stdout.write(JSON.stringify(seq[Math.min(n, seq.length - 1)]))',
      `} else if (a.includes('--log-failed')) process.stdout.write(${JSON.stringify(LOG)})`,
      `else if (a.includes('jobs')) process.stdout.write(${JSON.stringify(JSON.stringify(JOBS))})`,
      'else process.exit(1)',
    ].join('\n'),
    { mode: 0o755 },
  )
  const lockFile = join(stateDir, 'main-red.lock')
  const tick = (mode: '--check' | '--heal', originTip: string, listings: unknown[][]) => {
    git('push', '-q', '--force', 'origin', `${originTip}:refs/heads/main`)
    writeFileSync(seqFile, JSON.stringify(listings))
    rmSync(counterFile, { force: true })
    const env = {
      ...process.env,
      KOVO_GH_BIN: gh,
      KOVO_CI_HEAL_STATE_DIR: stateDir,
      KOVO_GATE_STATE_DIR: stateDir,
      KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    }
    const res = spawnSync(process.execPath, [SCRIPT, '--root', root, mode, '--json'], {
      env,
      encoding: 'utf8',
      timeout: 4_000,
    })
    assert.equal(res.error, undefined)
    const json = JSON.parse(res.stdout.trim().split('\n').at(-1) ?? '{}')
    const listCalls = Number(readFileSync(counterFile, 'utf8'))
    return { status: res.status, json, listCalls }
  }
  const events = () =>
    readFileSync(join(stateDir, 'ci-heal-log.jsonl'), 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
  return { baseSha, redSha, greenSha, pendingSha, lockFile, tick, events }
}

const runRow = (id: number, headSha: string, createdAt: string, conclusion: string | null) => ({
  databaseId: id,
  headSha,
  status: conclusion === null ? 'in_progress' : 'completed',
  conclusion,
  createdAt,
  url: `https://example.invalid/runs/${id}`,
  attempt: 1,
})

const ciLockBody = (sha: string, runId: number) =>
  [
    'locked_at=2026-12-15T00:11:00Z',
    'base=main',
    `sha=${sha}`,
    `reason=CI verify.yml run #${runId} concluded failure on main`,
    'source=ci_auto_heal',
    'failed_jobs=typecheck',
    '',
  ].join('\n')

describe('ci-auto-heal: a completed green descendant supersedes a stale red', () => {
  it('replays rl-00923c42: newest run in progress, a green descendant run clears the covered CI lock', t => {
    const { redSha, greenSha, pendingSha, lockFile, tick } = setup(t)
    const stamped = stampRedLock(lockFile, ciLockBody(redSha, RED_RUN), 'create')
    assert.equal(stamped.outcome, 'created')
    const listing = [
      runRow(PENDING_RUN, pendingSha, '2026-12-15T00:40:00Z', null),
      runRow(GREEN_RUN, greenSha, '2026-12-15T00:20:00Z', 'success'),
      runRow(RED_RUN, redSha, '2026-12-15T00:00:00Z', 'failure'),
    ]
    // --check only inspects: it reports the stale lock and leaves it in place.
    const check = tick('--check', pendingSha, [listing])
    assert.equal(check.status, 0)
    assert.equal(check.json.status, 'NOOP_IN_PROGRESS')
    assert.equal(check.json.greenRunId, String(GREEN_RUN))
    assert.equal(check.json.staleLock, true)
    assert.equal(check.json.lockCleared, false)
    assert.equal(readRedLock(lockFile)?.token, stamped.lockId)
    // --heal retires it although the newest run is still in flight.
    const heal = tick('--heal', pendingSha, [listing])
    assert.equal(heal.status, 0)
    assert.equal(heal.json.status, 'NOOP_IN_PROGRESS')
    assert.equal(heal.json.lockCleared, true)
    assert.equal(existsSync(lockFile), false, 'the green descendant run unlocks main')
  })

  it('negative control: a green run that does not descend from the locked sha leaves the lock', t => {
    const { baseSha, redSha, pendingSha, lockFile, tick } = setup(t)
    const stamped = stampRedLock(lockFile, ciLockBody(redSha, RED_RUN), 'create')
    assert.equal(stamped.outcome, 'created')
    const listing = [
      runRow(PENDING_RUN, pendingSha, '2026-12-15T00:40:00Z', null),
      runRow(GREEN_RUN, baseSha, '2026-12-15T00:20:00Z', 'success'), // an ancestor of the red head
    ]
    const heal = tick('--heal', pendingSha, [listing])
    assert.equal(heal.json.status, 'NOOP_IN_PROGRESS')
    assert.equal(heal.json.staleLock, false)
    assert.equal(heal.json.lockCleared, false)
    assert.equal(
      readRedLock(lockFile)?.token,
      stamped.lockId,
      'an uncovering green never clears a red lock',
    )
  })

  it('negative control: a covered manual operator lock stays (only CI-sourced locks clear)', t => {
    const { redSha, greenSha, pendingSha, lockFile, tick } = setup(t)
    stampRedLock(
      lockFile,
      `locked_at=2026-12-15T00:11:00Z\nbase=main\nsha=${redSha}\nreason=operator hold\n`,
      'replace',
    )
    const listing = [
      runRow(PENDING_RUN, pendingSha, '2026-12-15T00:40:00Z', null),
      runRow(GREEN_RUN, greenSha, '2026-12-15T00:20:00Z', 'success'),
    ]
    const heal = tick('--heal', pendingSha, [listing])
    assert.equal(heal.json.lockCleared, false)
    assert.ok(existsSync(lockFile))
  })

  it('a green descendant listed before locking: NOOP_SUPERSEDED, no lock, no heal', t => {
    const { redSha, greenSha, lockFile, tick, events } = setup(t)
    const red = runRow(RED_RUN, redSha, '2026-12-15T00:00:00Z', 'failure')
    // Tick listing still shows the red as main's newest verdict; the fresh pre-lock listing shows the green.
    const res = tick('--heal', redSha, [
      [red],
      [runRow(GREEN_RUN, greenSha, '2026-12-15T00:20:00Z', 'success'), red],
    ])
    assert.equal(res.status, 0)
    assert.equal(res.json.status, 'NOOP_SUPERSEDED')
    assert.deepEqual(res.json.supersededBy, {
      runId: String(GREEN_RUN),
      headSha: greenSha,
      conclusion: 'success',
    })
    assert.equal(res.listCalls, 2)
    assert.equal(existsSync(lockFile), false, 'never lock main for a red a green descendant covers')
    assert.equal(
      events().some(e => e.type === 'heal_dispatch'),
      false,
      'no heal dispatched',
    )
  })

  it('the green descendant lands while the heal exhausts its attempts: no escalation, the lock clears', t => {
    const { redSha, greenSha, lockFile, tick, events } = setup(t)
    const red = runRow(RED_RUN, redSha, '2026-12-15T00:00:00Z', 'failure')
    const green = runRow(GREEN_RUN, greenSha, '2026-12-15T00:20:00Z', 'success')
    // Listings: tick start, pre-lock re-list (still red: lock), post-lock re-list (still red: 2 heal attempts),
    // pre-escalate re-list (green). The heal dispatcher is absent from the scratch repo, so both attempts fail.
    const res = tick('--heal', redSha, [[red], [red], [red], [green, red]])
    assert.equal(
      res.status,
      0,
      'never COORDINATOR_ESCALATE (exit 2) a red a green descendant covers',
    )
    assert.equal(res.json.status, 'NOOP_SUPERSEDED')
    assert.equal(res.json.supersededBy.runId, String(GREEN_RUN))
    assert.equal(res.json.lockCleared, true)
    assert.equal(res.listCalls, 4)
    assert.equal(
      existsSync(lockFile),
      false,
      'the lock this heal stamped is retired by the green descendant',
    )
    const log = events()
    assert.equal(log.filter(e => e.type === 'heal_dispatch').length, 2)
    assert.equal(
      log.some(e => e.type === 'escalate'),
      false,
    )
    assert.ok(log.some(e => e.type === 'superseded_by_green'))
    const state = JSON.parse(readFileSync(join(dirname(lockFile), 'ci-heal-state.json'), 'utf8'))
    assert.equal(state.consecutive, 0, 'the green verdict resets the heal streak')
    assert.equal(state.lastGreen.runId, String(GREEN_RUN))
  })
})
