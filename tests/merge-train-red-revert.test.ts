/**
 * Train red-revert (scripts/lib/merge-train-red-revert.mts) against a real git fixture: the fixture repo carries its own
 * `scripts/run-fast-tests.sh` (a test fails iff `broken/<test basename>` exists), so the real base re-run probes each
 * ticket landing (mapped from the queue's landing records, never first-parent commit shape), and the real
 * merge-batch.mjs lands the revert through a stubbed gate command that runs the same failing test (no Docker / LLM).
 * The fail-closed case (kernel culprit) keeps the lock.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { writeMainRedLock } from '../scripts/lib/merge-batch-main-red.mts'
import {
  attemptRedRevert,
  defaultRedRevertDeps,
  REVERTED_RED_STATUS,
  type RedRevertRecord,
} from '../scripts/lib/merge-train-red-revert.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DAEMON = join(ROOT, 'scripts/merge-queue-daemon.mjs')
const { acquireQueueLock } = (await import(
  pathToFileURL(join(ROOT, 'scripts/lib/merge-train-queue.mjs')).href
)) as { acquireQueueLock: (path: string, wait: number) => { release(): void } | null }
const A = 'tests/a.test.ts'
const B = 'tests/b.test.ts'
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

function withEnv(t: TestContext, vars: Record<string, string>) {
  const prev = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  Object.assign(process.env, vars)
  t.after(() => {
    for (const [k, v] of Object.entries(prev))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  })
}

/** merge-stream.sh's CI-red lock: its `source=ci_check` header + the real `red-lock-fields` CLI (gh shim). */
function ciCheckLock(dir: string, sha: string, tests: string[]): string {
  const jobs = { jobs: [{ name: 'fast-tests', conclusion: 'failure', steps: [] }] }
  const prefix = 'fast-tests\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z '
  const log = tests.map(f => `${prefix}  FAIL ${f} (1 unlisted / 1 cases, 9ms) — exit 1`).join('\n')
  const gh = join(dir, 'fake-gh')
  const replies = { jobs: JSON.stringify(jobs), '--log-failed': log }
  writeFileSync(
    gh,
    `#!${process.execPath}\nprocess.stdout.write(${JSON.stringify(replies)}[process.argv.at(-1)])\n`,
    { mode: 0o755 },
  )
  const cli = join(ROOT, 'scripts/lib/merge-train-queue.mjs')
  const r = spawnSync(process.execPath, [cli, 'red-lock-fields', '--run', '7', '--gh', gh], {
    encoding: 'utf8',
    timeout: 4_000,
  })
  assert.equal(r.status, 0, r.stderr)
  const reason = 'CI verify.yml run #7 concluded failure on main'
  return `locked_at=2026-12-04T10:02:00Z\nbase=main\nsha=${sha}\nreason=${reason}\nsource=ci_check\n${r.stdout}`
}

function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-red-revert-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const origin = join(root, 'origin.git')
  const state = join(root, 'state')
  mkdirSync(join(state, 'tmp'), { recursive: true })
  withEnv(t, {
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
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  spawnSync('git', ['init', '-q', '--bare', '-b', 'main', origin])
  mkdirSync(repo)
  git('init', '-q', '-b', 'main')
  write('scripts/run-fast-tests.sh', RUNNER)
  write(A, '// a\n')
  write(B, '// b\n')
  write('.gitignore', '/build/\n/.kovo/\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('remote', 'add', 'origin', origin)
  git('push', '-q', 'origin', 'main')
  const green = git('rev-parse', 'main')
  const tickets: Record<string, unknown>[] = []
  /**
   * Land `branch` onto main with a landed ticket + its landing record (`landedSha`, as markLanded writes it): one
   * commit per `commits` entry, as a first-parent `Merge <b> (merge batch)` or, `ff`, a merge-batch buildTip
   * fast-forward (main moves onto the branch head: every branch commit becomes a first-parent commit).
   */
  const land = (
    branch: string,
    files: Record<string, string>,
    { ff = false, commits = [files] }: { ff?: boolean; commits?: Record<string, string>[] } = {},
  ) => {
    git('checkout', '-q', '-b', branch, 'main')
    for (const [i, set] of commits.entries()) {
      for (const [rel, text] of Object.entries(set)) write(rel, text)
      git('add', '-A')
      git('commit', '-q', '-m', `${branch} #${i + 1}`)
    }
    const head = git('rev-parse', 'HEAD')
    git('checkout', '-q', 'main')
    if (ff) git('merge', '-q', '--ff-only', branch)
    else git('merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
    const landedSha = git('rev-parse', 'main')
    const at = new Date().toISOString()
    tickets.push({
      branch,
      sha: head,
      stream: branch,
      state: 'landed',
      status: 'MERGED',
      landedSha,
      updatedAt: at,
    })
    return landedSha
  }
  const queueFile = join(state, 'merge-train-queue.json')
  const lockFile = join(state, 'main-red.lock')
  const lines: string[] = []
  /**
   * Publish tickets, the red lock (a real producer: merge-batch-main-red's formatter, or merge-stream.sh's `ci_check`
   * header + the `red-lock-fields` CLI it appends, run against a gh shim), and ci-auto-heal's lastGreen; attempt once.
   */
  const redAndAttempt = async (
    tests: string[],
    writer: 'merge_batch' | 'ci_check' = 'merge_batch',
  ) => {
    git('push', '-q', 'origin', 'main')
    writeFileSync(
      queueFile,
      JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries: tickets }),
    )
    const red = git('rev-parse', 'main')
    if (writer === 'ci_check') writeFileSync(lockFile, ciCheckLock(root, red, tests))
    else
      writeMainRedLock(lockFile, {
        base: 'main',
        baseSha: red,
        tests,
        at: new Date().toISOString(),
      })
    const heal = {
      version: 1,
      consecutive: 1,
      runs: {},
      lastGreen: { runId: '1', sha: green, at: '' },
    }
    writeFileSync(join(state, 'ci-heal-state.json'), JSON.stringify(heal))
    const env = {
      ...process.env,
      KOVO_MERGE_BATCH_GATE_CMD: `bash scripts/run-fast-tests.sh --files ${tests.join(',')}`,
      KOVO_GATE_CACHE_BYPASS: '1',
      KOVO_NO_OPUS_REVIEW: '1',
      KOVO_MERGE_LOCK_WAIT_SEC: '0',
    }
    const deps = await defaultRedRevertDeps(
      { repo, base: 'main', remoteGate: 'local', push: true },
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
    return { red, rec: await attemptRedRevert(deps), again: () => attemptRedRevert(deps) }
  }
  const ticket = (branch: string) =>
    (JSON.parse(readFileSync(queueFile, 'utf8')).entries as Record<string, string>[]).find(
      e => e.branch === branch,
    )
  const daemon = (...args: string[]) =>
    spawnSync(process.execPath, [DAEMON, ...args, '--repo', repo], {
      encoding: 'utf8',
      env: process.env,
      timeout: 20_000,
    })
  return {
    repo,
    state,
    git,
    write,
    land,
    redAndAttempt,
    ticket,
    lines,
    lockFile,
    daemon,
  }
}

function failClosed(rec: RedRevertRecord | null) {
  assert.ok(rec, 'an attempt was recorded')
  assert.equal(rec.outcome, 'FAIL_CLOSED', JSON.stringify(rec))
  return rec as Extract<RedRevertRecord, { outcome: 'FAIL_CLOSED' }>
}

test('culprit landing isolated by first-parent bisect, reverted through the real merge-batch gate, ticket re-opened', async t => {
  const f = setup(t)
  f.land('agents/ok1', { 'docs/one.md': 'one\n' })
  const culprit = f.land('agents/bad', {
    'broken/a.test.ts': 'x\n',
    'src/feature.ts': 'export {}\n',
  })
  f.land('agents/ok2', { 'docs/two.md': 'two\n' })
  const { rec, again } = await f.redAndAttempt([A])
  assert.ok(rec && rec.outcome === 'REVERTED', `${JSON.stringify(rec)}\n${f.lines.join('\n')}`)
  assert.equal(rec.culprit, culprit)
  assert.equal(rec.revertBranch, `agents/revert-${culprit.slice(0, 8)}`)
  assert.equal(rec.ticket, 'agents/bad')
  assert.ok(!existsSync(f.lockFile), 'the PASS landing cleared the red lock')
  const main = f.git('rev-parse', 'main')
  assert.equal(f.git('ls-remote', 'origin', 'refs/heads/main').split('\t')[0], main, 'pushed')
  assert.equal(f.git('merge-base', '--is-ancestor', rec.revertSha, 'main'), '')
  assert.throws(() => f.git('cat-file', '-e', 'main:broken/a.test.ts'), 'culprit change reverted')
  assert.throws(
    () => f.git('cat-file', '-e', 'main:src/feature.ts'),
    'whole culprit landing reverted',
  )
  assert.equal(f.git('show', 'main:docs/two.md'), 'two', 'later landings kept')
  const bad = f.ticket('agents/bad')
  assert.equal(bad?.state, 'failed')
  assert.equal(bad?.status, REVERTED_RED_STATUS)
  assert.match(String(bad?.reason), new RegExp(`${A}.*git revert ${rec.revertSha}`))
  assert.equal(f.ticket('agents/ok1')?.state, 'landed')
  assert.equal(f.ticket('agents/ok2')?.state, 'landed')
  assert.ok(f.lines.some(l => l.startsWith(`RED_REVERT_CULPRIT sha=${culprit.slice(0, 8)}`)))
  assert.equal(await again(), null, 'no lock left: nothing to attempt')
  const status = f.daemon('--status')
  assert.equal(status.status, 0, status.stderr)
  assert.match(
    status.stdout,
    new RegExp(
      `^ {2}RED_REVERT_REVERTED culprit=${culprit.slice(0, 8)} ticket=agents/bad revert=`,
      'm',
    ),
  )
})

test('kernel-lane culprit fails closed: lock kept, no revert branch, ticket stays landed', async t => {
  const f = setup(t)
  f.land('agents/ok1', { 'docs/one.md': 'one\n' })
  const culprit = f.land('agents/kern', {
    'broken/a.test.ts': 'x\n',
    'src/server/kernel/verdict.ts': 'export {}\n',
  })
  const { rec, again } = await f.redAndAttempt([A], 'ci_check')
  const fc = failClosed(rec)
  assert.equal(
    fc.source,
    'ci_check',
    'a merge-stream CI lock reaches the bisect (never unsupported_source)',
  )
  assert.equal(fc.reason, 'kernel_culprit')
  assert.equal(fc.culprit, culprit)
  assert.match(fc.detail, /src\/server\/kernel\/verdict\.ts/)
  assert.ok(existsSync(f.lockFile), 'lock kept: the train stays idle')
  assert.equal(f.git('branch', '--list', 'agents/revert-*'), '')
  assert.equal(f.ticket('agents/kern')?.state, 'landed')
  assert.equal(await again(), null, 'the same lock is attempted once')
  const status = f.daemon('--status', '--json')
  const s = JSON.parse(status.stdout.trim().split('\n').at(-1) ?? '{}')
  assert.equal(s.redRevert.outcome, 'FAIL_CLOSED')
  assert.equal(s.redRevert.reason, 'kernel_culprit')
})
