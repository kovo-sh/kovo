/**
 * Red-revert never reverts onto a healed main (QA bug hunt 658c20706). A `main-red.lock` can outlive a CI heal: the
 * bisect runs from the lock's historical red sha, so before the revert is built the lock's failing tests are re-run on
 * the CURRENT head through the same probe (real local base re-run over a real git fixture whose
 * `scripts/run-fast-tests.sh` fails a test iff `broken/<basename>` exists):
 *   - healed head -> no revert branch, no gate run, `RED_REVERT_SKIPPED reason=head_healed head=<sha>`, FAIL_CLOSED
 *     record (the lock stays for its owner to clear), ticket still landed;
 *   - still-red head (moved past the red sha) -> the culprit is reverted onto that head as before;
 *   - inconclusive head probe -> fail closed, never read as red or green.
 * The gate (`runMergeBatch`) is the stubbed boundary: it records the call and fast-forwards main onto the revert.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  rerunTestsOnBase,
  writeMainRedLock,
  type RerunOnBase,
} from '../scripts/lib/merge-batch-main-red.mts'
import {
  attemptRedRevert,
  REVERTED_RED_STATUS,
  type RedRevertRecord,
} from '../scripts/lib/merge-train-red-revert.mts'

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

function withEnv(t: TestContext, vars: Record<string, string>) {
  const prev = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  Object.assign(process.env, vars)
  t.after(() => {
    for (const [k, v] of Object.entries(prev))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  })
}

function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-red-revert-healed-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(join(state, 'tmp'), { recursive: true })
  mkdirSync(repo)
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
    KOVO_POOL_OFF: '1',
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
  git('init', '-q', '-b', 'main')
  write('scripts/run-fast-tests.sh', RUNNER)
  write(A, '// a\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const green = git('rev-parse', 'main')
  const tickets: Record<string, unknown>[] = []
  const land = (branch: string, files: Record<string, string>) => {
    git('checkout', '-q', '-b', branch, 'main')
    for (const [rel, text] of Object.entries(files)) write(rel, text)
    git('add', '-A')
    git('commit', '-q', '-m', branch)
    const head = git('rev-parse', 'HEAD')
    git('checkout', '-q', 'main')
    git('merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
    const landedSha = git('rev-parse', 'main')
    tickets.push({ branch, sha: head, state: 'landed', status: 'MERGED', landedSha })
    return landedSha
  }
  const queueFile = join(state, 'merge-train-queue.json')
  const lockFile = join(state, 'main-red.lock')
  const lockRed = () => {
    writeFileSync(
      queueFile,
      JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries: tickets }),
    )
    const red = git('rev-parse', 'main')
    writeMainRedLock(lockFile, {
      base: 'main',
      baseSha: red,
      tests: [A],
      at: new Date().toISOString(),
    })
    return red
  }
  const lines: string[] = []
  const gateRuns: string[] = []
  const attempt = (rerunOnBase: RerunOnBase = rerunTestsOnBase) =>
    attemptRedRevert({
      repo,
      base: 'main',
      push: false,
      lockFile,
      stateDir: state,
      queueFile,
      greenBound: () => green,
      rerunOnBase,
      runMergeBatch: async branch => {
        gateRuns.push(branch)
        git('merge', '-q', '--ff-only', branch)
        return { verdict: 'reported', status: 'MERGED', sha: git('rev-parse', 'main'), note: '' }
      },
      landingWait: {
        budgetMs: 0,
        pollMs: 1,
        nowMs: () => 0,
        sleep: async () => {},
        signal: new AbortController().signal,
      },
      acquireLock: () => ({ release() {} }),
      log: line => lines.push(line),
      now: () => '2026-12-15T00:00:00.000Z',
    })
  const ticket = (branch: string) =>
    (JSON.parse(readFileSync(queueFile, 'utf8')).entries as Record<string, string>[]).find(
      e => e.branch === branch,
    )
  /** A ticketless direct push onto main after the lock was written. */
  const push = (files: Record<string, string | null>, subject: string) => {
    for (const [rel, text] of Object.entries(files))
      if (text === null) git('rm', '-q', rel)
      else write(rel, text)
    git('add', '-A')
    git('commit', '-q', '-m', subject)
    return git('rev-parse', 'main')
  }
  return { git, land, lockRed, attempt, ticket, push, lines, gateRuns, lockFile }
}

function failClosed(rec: RedRevertRecord | null) {
  assert.ok(rec && rec.outcome === 'FAIL_CLOSED', JSON.stringify(rec))
  return rec
}

test('healed head: zero revert commits, RED_REVERT_SKIPPED head_healed, lock and ticket kept', async t => {
  const f = setup(t)
  f.land('agents/ok1', { 'docs/one.md': 'one\n' })
  const culprit = f.land('agents/bad', { 'broken/a.test.ts': 'x\n' })
  f.lockRed()
  const healed = f.push({ 'broken/a.test.ts': null }, 'fix(ci): heal main')
  const fc = failClosed(await f.attempt())
  assert.equal(fc.reason, 'head_healed', fc.detail)
  assert.equal(fc.culprit, culprit, 'the bisect still names the culprit')
  assert.ok(
    f.lines.includes(`RED_REVERT_SKIPPED reason=head_healed head=${healed}`),
    f.lines.join('\n'),
  )
  assert.deepEqual(f.gateRuns, [], 'no revert landed')
  assert.equal(f.git('branch', '--list', 'agents/revert-*'), '', 'no revert branch')
  assert.equal(f.git('rev-parse', 'main'), healed, 'main untouched')
  assert.equal(f.git('log', '--format=%s', '--grep=^Revert', 'main'), '', 'zero revert commits')
  assert.ok(existsSync(f.lockFile), 'the lock owner clears it')
  assert.equal(f.ticket('agents/bad')?.state, 'landed')
})

test('still-red head past the red sha: the culprit is reverted onto the current head as before', async t => {
  const f = setup(t)
  const culprit = f.land('agents/bad', { 'broken/a.test.ts': 'x\n' })
  f.land('agents/ok1', { 'docs/one.md': 'one\n' })
  f.lockRed()
  const head = f.push({ 'docs/later.md': 'later\n' }, 'docs: later direct push')
  const rec = await f.attempt()
  assert.ok(rec && rec.outcome === 'REVERTED', `${JSON.stringify(rec)}\n${f.lines.join('\n')}`)
  assert.equal(rec.culprit, culprit)
  assert.ok(f.lines.some(l => l.startsWith(`RED_REVERT_PROBE sha=${head.slice(0, 8)} ${A}=3/3`)))
  assert.ok(!f.lines.some(l => l.startsWith('RED_REVERT_SKIPPED')))
  assert.deepEqual(f.gateRuns, [`agents/revert-${culprit.slice(0, 8)}`])
  assert.equal(f.git('rev-parse', `${rec.revertSha}^`), head, 'built on the current head')
  assert.throws(() => f.git('cat-file', '-e', 'main:broken/a.test.ts'), 'culprit reverted')
  assert.equal(f.git('show', 'main:docs/later.md'), 'later', 'the later push kept')
  assert.equal(f.ticket('agents/bad')?.status, REVERTED_RED_STATUS)
})

test('inconclusive head probe fails closed: no revert, never read as red or green', async t => {
  const f = setup(t)
  f.land('agents/bad', { 'broken/a.test.ts': 'x\n' })
  f.lockRed()
  const head = f.push({ 'docs/later.md': 'later\n' }, 'docs: later direct push')
  const rec = await f.attempt(async req =>
    req.baseSha === head
      ? { kind: 'inconclusive', fault: 'remote', detail: 'no pool node placed' }
      : rerunTestsOnBase(req),
  )
  const fc = failClosed(rec)
  assert.equal(fc.reason, 'inconclusive', fc.detail)
  assert.match(fc.detail, new RegExp(`${head.slice(0, 8)} remote: no pool node placed`))
  assert.ok(!f.lines.some(l => l.startsWith('RED_REVERT_SKIPPED')))
  assert.deepEqual(f.gateRuns, [])
  assert.equal(f.git('branch', '--list', 'agents/revert-*'), '')
  assert.equal(f.git('rev-parse', 'main'), head)
  assert.ok(existsSync(f.lockFile))
  assert.equal(f.ticket('agents/bad')?.state, 'landed')
})
