/**
 * Red-revert retry after a same-red CI re-lock: merge-stream.sh step 0 (the verify.yml check) runs before it takes the
 * merge-queue flock, so while attemptRedRevert bisects it can rewrite `main-red.lock` with a fresh `locked_at=` but
 * the same source / red sha / failing tests. The digest-bound landing (`--clear-red-lock-if`) then refuses
 * (BLOCKED_RED_MAIN -> land_failed), which is correct for that attempt. The NEXT wake must re-attempt the now-stable
 * lock (its exact text was never validated) instead of treating it as "already attempted" via the
 * source+sha+tests lockKey, else the train idles on red main forever. Clean twin: the unchanged ci_check lock lands.
 * Real git fixture + real merge-batch.mjs child; `scripts/run-fast-tests.sh` fails a test iff `broken/<basename>`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { readRedLock, stampRedLock } from '../scripts/lib/main-red-lock-ownership.mts'
import { attemptRedRevert, defaultRedRevertDeps } from '../scripts/lib/merge-train-red-revert.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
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
/** The exact lock shape merge-stream.sh step 0 writes (printf + red-lock-fields), with a given `locked_at=`. */
const ciCheckLock = (lockedAt: string, red: string) =>
  `locked_at=${lockedAt}\nbase=main\nsha=${red}\n` +
  `reason=CI verify.yml run #9 concluded failure on main\nsource=ci_check\nfailed_tests=${A}\n`

function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-red-revert-relock-'))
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
  writeFileSync(lockFile, ciCheckLock('2026-12-13T00:00:00Z', red))
  const heal = {
    version: 1,
    consecutive: 1,
    runs: {},
    lastGreen: { runId: '1', sha: green, at: '' },
  }
  writeFileSync(join(state, 'ci-heal-state.json'), JSON.stringify(heal))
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
  return { git, red, attempt, ticketState, lockFile, lines }
}

test('a same-red ci_check re-lock mid-bisect blocks that landing, but the next wake re-attempts and reverts', async t => {
  const f = setup(t)
  const relocked = ciCheckLock('2026-12-13T00:05:00Z', f.red)
  const first = await f.attempt(() => writeFileSync(f.lockFile, relocked))
  assert.ok(
    first && first.outcome === 'FAIL_CLOSED',
    `${JSON.stringify(first)}\n${f.lines.join('\n')}`,
  )
  assert.equal(first.reason, 'land_failed')
  assert.ok(first.detail.includes('BLOCKED_RED_MAIN'), first.detail)
  assert.equal(readFileSync(f.lockFile, 'utf8'), relocked, 'the rewritten lock is kept')
  assert.equal(f.git('rev-parse', 'main'), f.red, 'main still red')

  // Next wake: the lock is stable now and its exact text was never validated, so the revert must be retried.
  const second = await f.attempt()
  assert.ok(
    second !== null,
    'attemptRedRevert returned null: the re-stamped lock (same source/sha/tests, new locked_at) is treated as ' +
      'already attempted, so the red is never retried and the train idles on red main',
  )
  assert.equal(second.outcome, 'REVERTED', `${JSON.stringify(second)}\n${f.lines.join('\n')}`)
  assert.ok(!existsSync(f.lockFile), 'the retried landing cleared the validated lock')
  assert.equal(f.ticketState(), 'failed', 'culprit ticket re-opened')
})

test('clean twin: the unchanged ci_check lock is reverted and cleared on the first wake', async t => {
  const f = setup(t)
  const rec = await f.attempt()
  assert.ok(rec && rec.outcome === 'REVERTED', `${JSON.stringify(rec)}\n${f.lines.join('\n')}`)
  assert.equal(rec.culprit, f.red)
  assert.ok(!existsSync(f.lockFile), 'the PASS landing cleared the validated lock')
  assert.throws(() => f.git('cat-file', '-e', 'main:broken/a.test.ts'), 'culprit reverted')
  assert.equal(f.ticketState(), 'failed', 'culprit ticket re-opened')
})

test('a stamped ci_check lock re-stamped through the primitive mid-bisect keeps its id: the first wake reverts', async t => {
  const f = setup(t)
  rmSync(f.lockFile)
  assert.equal(
    stampRedLock(f.lockFile, ciCheckLock('2026-12-13T00:00:00Z', f.red), 'replace').outcome,
    'created',
  )
  const id = readRedLock(f.lockFile)?.token
  const rec = await f.attempt(() => {
    const r = stampRedLock(f.lockFile, ciCheckLock('2026-12-13T00:05:00Z', f.red), 'replace')
    assert.equal(r.outcome === 'rewritten' && r.lockId, id, 'same-source re-stamp keeps the lockId')
  })
  assert.ok(rec && rec.outcome === 'REVERTED', `${JSON.stringify(rec)}\n${f.lines.join('\n')}`)
  assert.ok(!existsSync(f.lockFile), 'the re-stamped lock (same id) was cleared by the landing')
  assert.equal(f.ticketState(), 'failed', 'culprit ticket re-opened')
})
