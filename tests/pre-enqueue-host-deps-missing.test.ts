/**
 * A host dependency gap is a loud host fault, never a red main (2026-12-15 coordinator host: worker/node_modules was
 * never installed, tsc failed TS2307 on a worker/package.json dependency, main failed the same local check, and every
 * auto-repair was deferred as AUTO_REPAIR_MAIN_RED_PROBE with a "main-red.lock held" line and no lock).
 *
 * - The real `pre-enqueue-check.mts tree` CLI on a fixture checkout without worker/node_modules fails typed
 *   (`host-deps`, PRE_ENQUEUE_HOST_DEPS_MISSING dir=worker) before tsc; its installed clean twin never does.
 * - The real main-alone probe (kovo-dispatch-dag.mjs repairMergeFailedRow, real git + scratch worktree) reads that
 *   failure as a host fault: no red-main deferral, and exactly one HOST_DEPS_MISSING ledger line that the
 *   `merge-queue-daemon.mjs --status` reader reports.
 * - The deferral names its real trigger: the lock, or the local probe.
 * Hermetic: temp git repos, stubbed rebase / dispatch, zero LLM / network (<5s).
 */
import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { HOST_DEPS_MISSING } from '../scripts/lib/kovo-dispatch-red-main.mts'
import {
  DISPATCH_REJECTIONS_FILE,
  readDispatchRejections,
  silentFailureLines,
} from '../scripts/lib/merge-queue-silent-failures.mts'
import { PRE_ENQUEUE_HOST_DEPS_MISSING } from '../scripts/lib/pre-enqueue-host-deps.mts'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECK_CLI = join(REPO_ROOT, 'scripts', 'lib', 'pre-enqueue-check.mts')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: r.stdout ?? '', stderr: r.stderr ?? '' }
}

/** A committed checkout whose worker/package.json declares a dependency; `installed` adds its node_modules. */
function fixtureRepo(installed: boolean): { repo: string; dir: string; main: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-host-deps-'))
  roots.push(dir)
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'worker'), { recursive: true })
  writeFileSync(join(repo, 'package.json'), '{"type":"module"}\n')
  writeFileSync(
    join(repo, 'worker', 'package.json'),
    JSON.stringify({ type: 'module', dependencies: { 'just-bash': '3.6.1' } }),
  )
  writeFileSync(join(repo, '.gitignore'), 'node_modules/\n')
  if (installed) {
    const pkg = join(repo, 'worker', 'node_modules', 'just-bash')
    mkdirSync(pkg, { recursive: true })
    writeFileSync(join(pkg, 'package.json'), '{"name":"just-bash"}\n')
  }
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['add', '-A'],
    ['-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'fixture'],
  ])
    assert.equal(git(repo, args).code, 0, args.join(' '))
  return { repo, dir, main: git(repo, ['rev-parse', 'HEAD']).stdout.trim() }
}

/** The real tree CLI in `repo` (cwd = the checkout), parsed PRE_ENQUEUE_RESULT line + exit. */
function runTreeCli(repo: string, dir: string, main: string) {
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  const r = spawnSync(process.execPath, [CHECK_CLI, 'tree', '--main', main, '--tip', main], {
    cwd: repo,
    env: { ...env, KOVO_TMPDIR: join(dir, 'kt'), KOVO_GATE_STATE_DIR: join(dir, 'state') },
    encoding: 'utf8',
    timeout: 30_000,
  })
  const line = `${r.stdout}`.split('\n').find(l => l.startsWith('PRE_ENQUEUE_RESULT '))
  return {
    status: r.status,
    out: `${r.stdout}${r.stderr}`,
    result: line ? JSON.parse(line.slice(19)) : null,
  }
}

test('the real tree CLI fails a missing worker/node_modules as typed host-deps, naming the directory', () => {
  const { repo, dir, main } = fixtureRepo(false)
  const r = runTreeCli(repo, dir, main)
  assert.equal(r.status, 1, r.out)
  assert.equal(r.result?.reason, 'host-deps', r.out)
  assert.match(
    r.result.firstError,
    new RegExp(`^${PRE_ENQUEUE_HOST_DEPS_MISSING} dir=worker missing=1/1 \\(just-bash\\)`),
  )
  assert.deepEqual(r.result.failedFiles, ['worker/package.json'])
})

test('clean twin: the installed worker/node_modules never reads as a host-deps gap', () => {
  const { repo, dir, main } = fixtureRepo(true)
  const r = runTreeCli(repo, dir, main)
  assert.ok(r.result, r.out) // a conclusive verdict past the preflight (the fixture has no tsc: pass or tsc fail)
  assert.notEqual(r.result.reason, 'host-deps', r.out)
  assert.ok(!r.out.includes(PRE_ENQUEUE_HOST_DEPS_MISSING), r.out)
})

const bounce = (preEnqueueReason: string, summary = 'error TS2307: Cannot find module') => ({
  stream: 's',
  branch: 'agents/s',
  model: 'claude-opus-5-5',
  mode: 'implement',
  exit: 1,
  detail: results.MERGE_FAILED,
  merge: {
    exit: 1,
    line: `pre-enqueue: FAIL reason=${preEnqueueReason} elapsed_ms=10`,
    summary,
    preEnqueueReason,
  },
})

/** repairMergeFailedRow on `repo` with real git; `probe` overrides the real main-alone probe. */
async function repair(repo: string, dir: string, row: Rec, extra: Rec = {}) {
  const stateDir = join(dir, 'state')
  mkdirSync(stateDir, { recursive: true })
  const said: string[] = []
  const calls: string[] = []
  const out = await dag.repairMergeFailedRow(row, {
    plan: {
      repoRoot: repo,
      baseSha: 'a'.repeat(40),
      mergeLock: join(dir, 'lock'),
      timeoutSec: null,
      pool: 'local',
      jobs: [{ stream: 's', local: { worktree: join(dir, 'wt') } }],
    },
    attempts: 2,
    env: { KOVO_TMPDIR: join(dir, 'kt'), KOVO_GATE_STATE_DIR: stateDir },
    say: (l: string) => said.push(l),
    git: (cwd: string, args: string[]) => git(cwd, args),
    rebaseStream: () => (calls.push('rebase'), { ok: true, conflict: false, note: 'rebased' }),
    landingGate: { touchedFiles: () => [] },
    mergeDeps: {},
    dispatchRepair: async () => (
      calls.push('dispatch'),
      { rows: [{ stream: 's', exit: 1, detail: results.MERGE_FAILED, merge: row.merge }] }
    ),
    ...extra,
  })
  const ledger = readDispatchRejections(stateDir, Date.now())
  return { out, said, calls, ledger, stateDir }
}

const hostDepsRows = (ledger: ReturnType<typeof readDispatchRejections>) =>
  ledger.list.filter(r => r.record.reason === HOST_DEPS_MISSING)

test('the real main-alone probe reads a host-deps gap as a host fault: no deferral, no LLM repair, one ledger line', async () => {
  const { repo, dir } = fixtureRepo(false)
  const r = await repair(repo, dir, bounce('tsc'))
  const log = r.said.join('\n')
  assert.ok(!log.includes('AUTO_REPAIR_DEFERRED_RED_MAIN'), log)
  assert.ok(!log.includes('AUTO_REPAIR_MAIN_RED_PROBE'), log)
  // The probe never checked main (its host deps are missing): a tsc bounce here is the host fault's TS2307, never
  // a branch defect to hand an LLM worker (pmr-5c7d32b12dd9).
  assert.deepEqual(r.calls, [], log)
  assert.ok(log.includes('AUTO_REPAIR_STOP job=s reason=host-deps'), log)
  assert.equal(
    r.out.detail,
    results.MERGE_FAILED,
    'the row stays merge-failed: repairable once the host is fixed',
  )
  const rows = hostDepsRows(r.ledger)
  assert.equal(rows.length, 1, 'one HOST_DEPS_MISSING ledger line')
  assert.match(String(rows[0]?.record.message), /PRE_ENQUEUE_HOST_DEPS_MISSING dir=worker/)
  assert.equal(
    readFileSync(join(r.stateDir, DISPATCH_REJECTIONS_FILE), 'utf8').trim().split('\n').length,
    1,
  )
  const status = silentFailureLines({
    dispatchRejections: r.ledger.list,
    dispatchRejectionsMalformed: r.ledger.malformed,
    unownedFailed: [],
    unpushedMain: [],
    postMergeReviewGaps: [],
    postMergeLedgerMalformed: 0,
    postMergeReviewBlind: null,
    strayConsumers: [],
    jobDoneHookFailures: [],
    jobDoneHookFailuresMalformed: 0,
    silentFailureCount: r.ledger.list.length,
  })
  assert.ok(
    status.some(l => l.includes(`s:${HOST_DEPS_MISSING}@`)),
    status.join('\n'),
  )
})

test('clean twin: an installed main that fails tsc on its own stays a red-main deferral by the probe', async () => {
  const { repo, dir } = fixtureRepo(true)
  const r = await repair(repo, dir, bounce('tsc'), {
    mainHealth: async () => ({
      kind: 'red',
      main: 'f'.repeat(40),
      why: 'tsc: error TS2304',
      failedTests: [],
    }),
  })
  assert.deepEqual(r.calls, [])
  assert.equal(hostDepsRows(r.ledger).length, 0)
  assert.ok(
    r.said.some(l =>
      /AUTO_REPAIR_DEFERRED_RED_MAIN job=s attempt=1 trigger=probe \(no main-red\.lock; the local probe/.test(
        l,
      ),
    ),
    r.said.join('\n'),
  )
})

test('a branch bounce typed host-deps never probes main and never defers; it ledgers once and stops', async () => {
  const { repo, dir } = fixtureRepo(false)
  const probes: string[] = []
  const summary = `${PRE_ENQUEUE_HOST_DEPS_MISSING} dir=worker missing=1/1 (just-bash)`
  const r = await repair(repo, dir, bounce('host-deps', summary), {
    mainHealth: async () => (
      probes.push('probe'),
      { kind: 'red', main: '', why: 'unexpected', failedTests: [] }
    ),
  })
  const log = r.said.join('\n')
  assert.deepEqual(probes, [])
  assert.deepEqual(r.calls, [], 'a host fault is never an LLM repair')
  assert.ok(!log.includes('AUTO_REPAIR_DEFERRED_RED_MAIN'), log)
  assert.equal(hostDepsRows(r.ledger).length, 1)
  assert.equal(r.out.detail, results.MERGE_FAILED)
})

// A lock naming no failing tests cannot attribute a fast-test bounce: it holds (kovo-dispatch-red-main.mts redMainHold).
test('a held main-red.lock defers naming the lock as its trigger', async () => {
  const { repo, dir } = fixtureRepo(true)
  mkdirSync(join(dir, 'state'), { recursive: true })
  writeFileSync(join(dir, 'state', 'main-red.lock'), 'red\n')
  const r = await repair(repo, dir, bounce('fast-test', 'not ok 1 - a'), {
    mainHealth: async () => {
      throw new Error('the lock wins: no probe')
    },
  })
  assert.deepEqual(r.calls, [])
  assert.ok(
    r.said.some(l =>
      /AUTO_REPAIR_DEFERRED_RED_MAIN job=s attempt=1 trigger=lock \(main-red\.lock held;/.test(l),
    ),
    r.said.join('\n'),
  )
})
