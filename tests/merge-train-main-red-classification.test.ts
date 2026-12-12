/**
 * merge-batch MAIN_RED classification: a batch gate whose failing tests also fail on the batch base SHA is
 * main-wide red (status MAIN_RED, no attempt spent, main-red.lock written) instead of GATE_FAILED branch blame.
 * Hermetic: real temp git repos + queue file, injected gate / base re-run; one real-process CLI run with a
 * committed stub scoped runner on base.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseMergeBatchResultV1 } from '../scripts/lib/harness-contracts.mts'
import {
  failingTestFilesFromGateLog,
  reproducedFailures,
} from '../scripts/lib/merge-batch-main-red.mts'
import { MERGE_STATUS, NEUTRAL_STATUSES } from '../scripts/lib/merge-status.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts', 'merge-batch.mjs')
const mb = await import(pathToFileURL(SCRIPT).href)
const queue = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const X = 'tests/main-wide.test.ts'
const Y = 'tests/branch-break.test.ts'

function setup(t: TestContext, base: Record<string, string> = {}) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-mainred-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-mainred-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit({ 'README.md': 'base\n', ...base }, 'base')
  const branch = (name: string) => {
    git('checkout', '-q', '-b', name, 'main')
    commit({ [`${name}.txt`]: name }, `work on ${name}`)
    git('checkout', '-q', 'main')
    return git('rev-parse', name)
  }
  const gateLog = (name: string, files: string[]) => {
    const p = join(stateDir, `${name}.log`)
    writeFileSync(
      p,
      `${files.map(f => `  FAIL ${f} (1 unlisted / 3 cases, 12ms) — boom`).join('\n')}\nFAILED: fast suites\n`,
    )
    return p
  }
  return { repo, stateDir, git, branch, gateLog, lockFile: join(stateDir, 'main-red.lock') }
}

type Env = ReturnType<typeof setup>
type Rerun = (req: {
  baseSha: string
  files: string[]
}) => Promise<{ ok: boolean; failedCases: Record<string, readonly string[]>; error: string }>

async function runQueued(env: Env, names: string[], gate: unknown, rerunOnBase: Rerun) {
  const file = join(env.stateDir, 'merge-train-queue.json')
  for (const n of names) queue.enqueueBranch({ branch: n, sha: env.git('rev-parse', n) }, { file })
  const s = await mb.runQueuedBatch(
    { repo: env.repo, base: 'main', remoteGate: 'off', stateDir: env.stateDir, opusReview: false },
    { gate, rerunOnBase, kernelReview: () => ({ ok: true }), skipSync: true },
    { file },
  )
  const entries = queue.readQueue(file).entries as {
    branch: string
    state: string
    attempts: number
    status: string
  }[]
  return {
    s,
    entries,
    status: (n: string) => s.results.find((r: { branch: string }) => r.branch === n)?.status,
  }
}

test('gate-log and scoped-runner parsers name only failing test files', () => {
  const log = [
    `  FAIL ${X} (1 unlisted / 4 cases, 120ms) — assertion`,
    `  FAIL [worker-1] ${Y} (2 unlisted / 2 cases, 9ms) — x`,
    'FLAKE_RETRY_FAIL: tests/c.test.ts — failed again in isolation (hard FAIL)',
    'TEST_TIMEOUT tests/d.test.mjs: suite still running',
    '\x1b[31m  FAIL tests/e.test.ts (1 unlisted / 1 cases, 1ms) — red\x1b[0m',
    'PASS tests/ok.test.ts: fine',
    '  FAIL tests/../etc.test.ts (1 unlisted / 1 cases, 1ms) — traversal',
  ].join('\n')
  assert.deepEqual(
    failingTestFilesFromGateLog(log),
    [Y, 'tests/c.test.ts', 'tests/d.test.mjs', 'tests/e.test.ts', X].sort(),
  )
  const scoped =
    `PASS ${Y}: ok\nTEST_FAIL ${X}: 2 of 3 test(s) failed: a; b\n` +
    'TEST_FAIL tests/c.test.ts: exit=1 finished=false cancelled=0\nTEST_TIMEOUT tests/t.test.ts: killed\n'
  assert.deepEqual(reproducedFailures(scoped), { [X]: ['a', 'b'], 'tests/c.test.ts': [] })
  assert.ok(NEUTRAL_STATUSES.includes(MERGE_STATUS.MAIN_RED))
})

test('(i) batch fails on T and base fails T: MAIN_RED, no attempt spent, red lock names T', async t => {
  const env = setup(t)
  env.branch('b1')
  env.branch('b2')
  const base = env.git('rev-parse', 'main')
  const reruns: { baseSha: string; files: string[] }[] = []
  let gates = 0
  const gate = async () => {
    gates += 1
    return { ok: false, host: 'stub', logPath: env.gateLog('tip', [X]) }
  }
  const r = await runQueued(env, ['b1', 'b2'], gate, async req => {
    reruns.push({ baseSha: req.baseSha, files: [...req.files] })
    return { ok: true, failedCases: { [X]: [] }, error: '' }
  })
  assert.equal(r.status('b1'), 'MAIN_RED')
  assert.equal(r.status('b2'), 'MAIN_RED')
  assert.equal(gates, 1, 'no bisect when every failing test is main-red')
  assert.deepEqual(reruns, Array(3).fill({ baseSha: base, files: [X] }), '3 base confirmation runs')
  assert.deepEqual(r.s.failed, [])
  for (const e of r.entries) assert.deepEqual([e.state, e.attempts], ['queued', 0], e.branch)
  assert.deepEqual(r.s.queue.settled.requeued.sort(), ['b1', 'b2'])
  const lock = readFileSync(env.lockFile, 'utf8')
  assert.match(lock, new RegExp(`^sha=${base}$`, 'm'))
  assert.match(lock, /^source=merge_batch_main_red$/m)
  assert.match(lock, new RegExp(`^failed_tests=${X}$`, 'm'))
  assert.equal(env.git('rev-parse', 'main'), base, 'main not moved')
})

test('(ii) base passes T: normal GATE_FAILED blame, attempt spent, no lock', async t => {
  const env = setup(t)
  env.branch('b1')
  const gate = async () => ({ ok: false, host: 'stub', logPath: env.gateLog('tip', [X]) })
  const r = await runQueued(env, ['b1'], gate, async () => ({
    ok: true,
    failedCases: {},
    error: '',
  }))
  assert.equal(r.status('b1'), 'GATE_FAILED')
  assert.deepEqual(r.s.failed, ['b1'])
  assert.equal(r.entries[0].attempts, 1)
  assert.equal(existsSync(env.lockFile), false)
})

test('(iii) base re-run errors: blame unknown -> GATE_UNAVAILABLE (retried), never GATE_FAILED', async t => {
  const env = setup(t)
  env.branch('b1')
  const gate = async () => ({ ok: false, host: 'stub', logPath: env.gateLog('tip', [X]) })
  const r = await runQueued(env, ['b1'], gate, async () => ({
    ok: false,
    failedCases: { [X]: [] },
    error: 'killed by SIGKILL',
  }))
  assert.equal(r.status('b1'), 'GATE_UNAVAILABLE')
  assert.deepEqual(r.s.failed, [])
  assert.equal(existsSync(env.lockFile), false)
})

test('(iv) partial: base-red T is noise during bisect, the branch breaking U is still blamed', async t => {
  const env = setup(t)
  env.branch('b1')
  env.branch('b2')
  const hasB1 = (sha: string) =>
    spawnSync('git', ['cat-file', '-e', `${sha}:b1.txt`], { cwd: env.repo }).status === 0
  const gate = async ({ tipSha, label }: { tipSha: string; label: string }) => ({
    ok: false,
    host: 'stub',
    logPath: env.gateLog(label, hasB1(tipSha) ? [X, Y] : [X]),
  })
  let rerunFiles: string[] = []
  const r = await runQueued(env, ['b1', 'b2'], gate, async req => {
    rerunFiles = [...rerunFiles, ...req.files]
    return {
      ok: true,
      failedCases: Object.fromEntries(req.files.filter(f => f === X).map(f => [f, []])),
      error: '',
    }
  })
  assert.equal(r.status('b1'), 'GATE_FAILED')
  assert.equal(r.status('b2'), 'MAIN_RED')
  assert.deepEqual(
    rerunFiles.sort(),
    [Y, Y, Y, X, X, X].sort(),
    'each file confirmed on base 3x once (memoized across bisect)',
  )
  assert.match(readFileSync(env.lockFile, 'utf8'), new RegExp(`^failed_tests=${X}$`, 'm'))
})

test('CLI: real gate + base scoped runner reproduce the failure -> MAIN_RED row, log line, and lock', t => {
  // The base's own scoped runner (stub) reports the same file failing on base.
  const runner =
    '#!/usr/bin/env bash\nfor f in ${2//,/ }; do echo "TEST_FAIL $f: 1 of 1 test(s) failed: base"; done\nexit 1\n'
  const env = setup(t, { 'scripts/run-fast-tests.sh': runner, [X]: '// main-wide red\n' })
  env.branch('b1')
  const base = env.git('rev-parse', 'main')
  const r = spawnSync(process.execPath, [SCRIPT, 'b1', '--remote-gate', 'off', '--json'], {
    cwd: env.repo,
    encoding: 'utf8',
    timeout: 20_000,
    env: {
      ...GIT_ENV,
      KOVO_TMPDIR: env.stateDir,
      KOVO_GATE_STATE_DIR: env.stateDir,
      KOVO_GATE_CACHE_BYPASS: '1',
      KOVO_MERGE_BATCH_GATE_CMD: `echo "  FAIL ${X} (1 unlisted / 1 cases, 5ms) — boom"; exit 1`,
      KOVO_NO_OPUS_REVIEW: '1',
      KOVO_MERGE_LOCK_WAIT_SEC: '0',
    },
  })
  assert.equal(r.status, 1, r.stderr)
  const parsed = parseMergeBatchResultV1(r.stdout)
  assert.ok(parsed.ok, parsed.ok ? '' : parsed.reason)
  assert.deepEqual(
    parsed.value.results.map(row => [row.branch, row.status]),
    [['b1', 'MAIN_RED']],
  )
  assert.match(r.stderr, new RegExp(`^MAIN_RED base=${base} tests=${X}$`, 'm'))
  assert.match(readFileSync(env.lockFile, 'utf8'), new RegExp(`^failed_tests=${X}$`, 'm'))
  assert.equal(env.git('worktree', 'list').split('\n').length, 1, 'base re-run worktree removed')
})
