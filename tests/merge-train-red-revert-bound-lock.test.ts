/**
 * Red-revert clears only the main-red.lock it validated: attemptRedRevert hands the stable id of the lock it bisected
 * to the real merge-batch.mjs child (`--clear-red-lock-if <lockId>`). A lock another writer (here a CI
 * `source=ci_auto_heal` lock) stamps during the bisect is neither waived nor cleared: the revert does not land
 * (BLOCKED_RED_MAIN -> land_failed), the lock bytes stay, the culprit's ticket stays landed. An unchanged lock is
 * cleared by the landing; the operator's plain `--clear-red-lock` keeps its semantics. Real git fixture whose
 * `scripts/run-fast-tests.sh` fails a test iff `broken/<test basename>` exists (no Docker / LLM / network).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { readRedLock } from '../scripts/lib/main-red-lock-ownership.mts'
import { writeMainRedLock } from '../scripts/lib/merge-batch-main-red.mts'
import { parseArgs } from '../scripts/lib/merge-batch-cli.mts'
import {
  attemptRedRevert,
  defaultRedRevertDeps,
  type RedRevertRecord,
} from '../scripts/lib/merge-train-red-revert.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MERGE_BATCH = join(ROOT, 'scripts/merge-batch.mjs')
const { acquireQueueLock } = (await import(
  pathToFileURL(join(ROOT, 'scripts/lib/merge-train-queue.mjs')).href
)) as { acquireQueueLock: (path: string, wait: number) => { release(): void } | null }
const A = 'tests/a.test.ts'
const RUNNER = [
  '#!/usr/bin/env bash',
  'rc=0',
  'for f in ${2//,/ }; do',
  '  if [ -f "broken/$(basename "$f")" ]; then echo "TEST_FAIL $f: 1 of 1 test(s) failed: boom"; rc=1',
  '  else echo "PASS $f:"; fi',
  'done',
  'exit $rc',
  '',
].join('\n')

function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-red-revert-bound-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(join(state, 'tmp'), { recursive: true })
  mkdirSync(repo)
  const env: Record<string, string | undefined> = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(state, 'tmp'),
    KOVO_GATE_STATE_DIR: state,
    KOVO_STATE_DIR: state,
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_POOL_OFF: '1',
    KOVO_MERGE_BATCH_GATE_CMD: `bash scripts/run-fast-tests.sh --files ${A}`,
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_NO_OPUS_REVIEW: '1',
    KOVO_MERGE_LOCK_WAIT_SEC: '0',
    KOVO_MERGE_AUTO_PUSH: '0',
  }
  delete env.NODE_TEST_CONTEXT
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  git('init', '-q', '-b', 'main')
  write('scripts/run-fast-tests.sh', RUNNER)
  write(A, '// a\n')
  write('.gitignore', '/build/\n/.kovo/\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const green = git('rev-parse', 'main')
  const queueFile = join(state, 'merge-train-queue.json')
  const lockFile = join(state, 'main-red.lock')
  /** One culprit landing (`Merge agents/bad (merge batch)`) with its landed ticket; main is then red on A. */
  const landCulprit = () => {
    git('checkout', '-q', '-b', 'agents/bad', 'main')
    write('broken/a.test.ts', 'x\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'agents/bad #1')
    const head = git('rev-parse', 'HEAD')
    git('checkout', '-q', 'main')
    git('merge', '-q', '--no-ff', '-m', 'Merge agents/bad (merge batch)', 'agents/bad')
    const red = git('rev-parse', 'main')
    const ticket = {
      branch: 'agents/bad',
      sha: head,
      state: 'landed',
      status: 'MERGED',
      landedSha: red,
    }
    writeFileSync(
      queueFile,
      JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries: [ticket] }),
    )
    writeMainRedLock(lockFile, {
      base: 'main',
      baseSha: red,
      tests: [A],
      at: '2026-12-13T00:00:00.000Z',
    })
    const heal = {
      version: 1,
      consecutive: 1,
      runs: {},
      lastGreen: { runId: '1', sha: green, at: '' },
    }
    writeFileSync(join(state, 'ci-heal-state.json'), JSON.stringify(heal))
    return red
  }
  const lines: string[] = []
  /** attemptRedRevert with production deps; `midBisect` runs once, at the first base re-run probe. */
  const attempt = async (midBisect: () => void = () => {}) => {
    const prev = { ...process.env }
    Object.assign(process.env, env)
    try {
      const deps = await defaultRedRevertDeps(
        { repo, base: 'main', remoteGate: 'local', push: false },
        {
          lockFile,
          stateDir: state,
          queueFile,
          env,
          acquireLock: () => acquireQueueLock(join(state, 'merge-queue.lock'), 0),
          log: line => lines.push(line),
          abortSignal: new AbortController().signal,
        },
      )
      let fired = false
      const rerunOnBase: typeof deps.rerunOnBase = req => {
        if (!fired) midBisect()
        fired = true
        return deps.rerunOnBase(req)
      }
      return await attemptRedRevert({ ...deps, rerunOnBase })
    } finally {
      for (const k of Object.keys(process.env)) if (!(k in prev)) delete process.env[k]
      Object.assign(process.env, prev)
    }
  }
  const ticketState = () =>
    (JSON.parse(readFileSync(queueFile, 'utf8')).entries as { state: string }[])[0]?.state
  /** The real merge-batch.mjs CLI on `branch` (local gate, --json). */
  const mergeBatch = (branch: string, ...flags: string[]) => {
    const r = spawnSync(
      process.execPath,
      [MERGE_BATCH, branch, '--base', 'main', '--remote-gate', 'off', ...flags, '--json'],
      { cwd: repo, env, encoding: 'utf8', timeout: 20_000 },
    )
    const row = (
      JSON.parse(r.stdout).results as { branch: string; status: string; note: string }[]
    ).find(x => x.branch === branch)
    assert.ok(row, `${r.stdout}\n${r.stderr}`)
    return row
  }
  return { git, write, landCulprit, attempt, ticketState, mergeBatch, lockFile, lines }
}

test('a ci_auto_heal lock stamped mid-bisect is not cleared: revert does not land, lock bytes and ticket kept', async t => {
  const f = setup(t)
  const red = f.landCulprit()
  const ciLock =
    `locked_at=2026-12-13T00:01:00Z\nbase=main\nsha=${red}\n` +
    `reason=CI verify.yml run #9 concluded failure on main\nsource=ci_auto_heal\nfailed_tests=tests/b.test.ts\n`
  const rec = (await f.attempt(() => writeFileSync(f.lockFile, ciLock))) as RedRevertRecord
  assert.ok(rec && rec.outcome === 'FAIL_CLOSED', `${JSON.stringify(rec)}\n${f.lines.join('\n')}`)
  assert.equal(rec.reason, 'land_failed')
  assert.ok(rec.detail.includes('BLOCKED_RED_MAIN'), rec.detail)
  assert.ok(
    rec.detail.includes(`foreign main-red.lock id=${readRedLock(f.lockFile)?.token.slice(0, 12)}`),
    rec.detail,
  )
  assert.equal(readFileSync(f.lockFile, 'utf8'), ciLock, 'the foreign lock is byte-identical')
  assert.equal(f.git('rev-parse', 'main'), red, 'main not moved')
  assert.equal(f.ticketState(), 'landed', 'culprit ticket untouched')
  assert.equal(f.git('branch', '--list', 'agents/revert-*'), '', 'own revert ref removed')
})

test('the validated lock unchanged: the revert lands and clears exactly that lock', async t => {
  const f = setup(t)
  const red = f.landCulprit()
  const rec = await f.attempt()
  assert.ok(rec && rec.outcome === 'REVERTED', `${JSON.stringify(rec)}\n${f.lines.join('\n')}`)
  assert.equal(rec.culprit, red)
  assert.ok(!existsSync(f.lockFile), 'the PASS landing cleared the validated lock')
  assert.throws(() => f.git('cat-file', '-e', 'main:broken/a.test.ts'), 'culprit reverted')
  assert.equal(f.ticketState(), 'failed', 'culprit ticket re-opened')
})

test('merge-batch CLI: --clear-red-lock-if refuses another lock digest; plain --clear-red-lock still waives it', t => {
  const f = setup(t)
  const operator = 'locked_at=2026-12-13T00:00:00Z\nsha=0000000\nreason=operator hold\n'
  f.git('checkout', '-q', '-b', 'agents/x', 'main')
  f.write('docs/x.md', 'x\n')
  f.git('add', '-A')
  f.git('commit', '-q', '-m', 'agents/x')
  f.git('checkout', '-q', 'main')
  writeFileSync(f.lockFile, operator)
  const other = 'rl-000000000000000000000000'
  const blocked = f.mergeBatch('agents/x', '--clear-red-lock-if', other)
  assert.equal(blocked.status, 'BLOCKED_RED_MAIN')
  assert.ok(blocked.note.includes('is not the validated lock'), blocked.note)
  assert.equal(readFileSync(f.lockFile, 'utf8'), operator, 'mismatched digest keeps the lock')
  const plain = f.mergeBatch('agents/x', '--clear-red-lock')
  assert.equal(plain.status, 'MERGED', plain.note)
  assert.ok(!existsSync(f.lockFile), 'operator --clear-red-lock clears the lock it observed')
  assert.throws(
    () => parseArgs(['b', '--clear-red-lock', '--clear-red-lock-if', other]),
    /mutually exclusive/,
  )
  assert.throws(() => parseArgs(['b', '--clear-red-lock-if', 'nothex']), /lock id/)
})
