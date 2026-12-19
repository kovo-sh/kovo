/**
 * Red-revert settles a gate child that died without a verdict row by reading the base (QA bug hunt 55351bc6b,
 * merge-train-red-revert-landing.mts). The real merge-batch.mjs child lands the revert with --push onto a bare
 * origin whose receive hook SIGTERMs the child's whole process group (the daemon-abort shape: `INVALID_SUMMARY
 * rc=143`, no row):
 *   - post-receive (origin already moved): the record says REVERTED, the culprit's ticket is re-opened and the
 *     validated red lock is cleared, never FAIL_CLOSED land_failed with main silently reverted;
 *   - pre-receive (origin refused, nothing moved): FAIL_CLOSED land_failed, ticket stays landed, revert ref dropped;
 *   - post-receive that also takes origin away (the base cannot be read): FAIL_CLOSED landing_unknown, never
 *     land_failed.
 * Real git fixture; `scripts/run-fast-tests.sh` fails a test iff `broken/<basename>` exists (no Docker / LLM).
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

type Hook = 'post-receive' | 'pre-receive'

/** One red main (ok1, bad, ok2 landed as merge-batch merges), the revert landed by the real merge-batch child. */
async function revertWithKilledGate(t: TestContext, hook: Hook, extra = '') {
  const root = mkdtempSync(join(tmpdir(), 'kovo-red-revert-kill-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const origin = join(root, 'origin.git')
  const state = join(root, 'state')
  mkdirSync(join(state, 'tmp'), { recursive: true })
  mkdirSync(repo)
  // The red-revert module's own git calls (commit-tree) read process.env: the identity goes there, restored after.
  const identity: Record<string, string> = {
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  const prev = Object.fromEntries(Object.keys(identity).map(k => [k, process.env[k]]))
  Object.assign(process.env, identity)
  t.after(() => {
    for (const [k, v] of Object.entries(prev))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  })
  const env: Record<string, string | undefined> = {
    ...process.env,
    KOVO_TMPDIR: join(state, 'tmp'),
    KOVO_GATE_STATE_DIR: state,
    KOVO_STATE_DIR: state,
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_POOL_OFF: '1',
    KOVO_MERGE_BATCH_GATE_CMD: `bash scripts/run-fast-tests.sh --files ${A}`,
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_NO_OPUS_REVIEW: '1',
    KOVO_MERGE_LOCK_WAIT_SEC: '0',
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
  spawnSync('git', ['init', '-q', '--bare', '-b', 'main', origin], { env })
  git('init', '-q', '-b', 'main')
  write('scripts/run-fast-tests.sh', RUNNER)
  write(A, '// a\n')
  write('.gitignore', '/build/\n/.kovo/\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('remote', 'add', 'origin', origin)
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
  land('agents/ok1', { 'docs/one.md': 'one\n' })
  const culprit = land('agents/bad', { 'broken/a.test.ts': 'x\n', 'src/feature.ts': 'export {}\n' })
  land('agents/ok2', { 'docs/two.md': 'two\n' })
  git('push', '-q', 'origin', 'main')
  const red = git('rev-parse', 'main')
  // Installed after the fixture's own push: the revert landing's push is the only one that runs it.
  writeFileSync(
    join(origin, 'hooks', hook),
    `#!/usr/bin/env bash\n${extra}kill -TERM 0\nsleep 5\n`,
    {
      mode: 0o755,
    },
  )
  const queueFile = join(state, 'merge-train-queue.json')
  const lockFile = join(state, 'main-red.lock')
  writeFileSync(
    queueFile,
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries: tickets }),
  )
  writeMainRedLock(lockFile, {
    base: 'main',
    baseSha: red,
    tests: [A],
    at: new Date().toISOString(),
  })
  const heal = {
    version: 1,
    consecutive: 1,
    runs: {},
    lastGreen: { runId: '1', sha: green, at: '' },
  }
  writeFileSync(join(state, 'ci-heal-state.json'), JSON.stringify(heal))
  const lines: string[] = []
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
  const rec = (await attemptRedRevert(deps)) as RedRevertRecord
  assert.ok(rec, lines.join('\n'))
  const ticket = (
    JSON.parse(readFileSync(queueFile, 'utf8')).entries as Record<string, string>[]
  ).find(e => e.branch === 'agents/bad')
  const originMain = () =>
    spawnSync('git', ['-C', origin, 'rev-parse', 'refs/heads/main'], {
      encoding: 'utf8',
      env,
    }).stdout.trim()
  return { rec, lines, culprit, red, git, ticket, lockFile, originMain, origin }
}

test('gate killed after it pushed the revert: REVERTED, culprit ticket re-opened, validated lock cleared', async t => {
  const f = await revertWithKilledGate(t, 'post-receive')
  const why = `${JSON.stringify(f.rec)}\n${f.lines.join('\n')}`
  assert.ok(f.rec.outcome === 'REVERTED', why)
  assert.ok(
    f.lines.some(l =>
      /^RED_REVERT_LANDING_OBSERVED .* status=INVALID_SUMMARY rc=143 .*observed=landed/.test(l),
    ),
    why,
  )
  assert.equal(f.rec.culprit, f.culprit)
  assert.equal(f.rec.revertSha, f.originMain(), 'the revert reached origin')
  assert.equal(
    f.rec.landedSha,
    f.rec.revertSha,
    'the fast-forward landing commit is the revert itself',
  )
  assert.equal(f.rec.ticket, 'agents/bad')
  assert.equal(f.ticket?.state, 'failed')
  assert.equal(f.ticket?.status, REVERTED_RED_STATUS)
  assert.ok(
    !existsSync(f.lockFile),
    'the validated lock is cleared like merge-batch post-landing would',
  )
})

test('gate killed before its push landed: FAIL_CLOSED land_failed, nothing reverted, ticket stays landed', async t => {
  const f = await revertWithKilledGate(t, 'pre-receive')
  const why = `${JSON.stringify(f.rec)}\n${f.lines.join('\n')}`
  assert.ok(f.rec.outcome === 'FAIL_CLOSED', why)
  assert.equal(f.rec.reason, 'land_failed', why)
  assert.match(f.rec.detail, /INVALID_SUMMARY rc=143/)
  assert.ok(
    f.lines.some(l => l.startsWith('RED_REVERT_LANDING_OBSERVED') && l.endsWith('observed=absent')),
    why,
  )
  assert.equal(f.originMain(), f.red, 'origin untouched')
  assert.equal(f.git('rev-parse', 'main'), f.red, 'local main untouched')
  assert.equal(f.git('branch', '--list', 'agents/revert-*'), '', 'revert ref dropped')
  assert.equal(f.ticket?.state, 'landed')
  assert.ok(existsSync(f.lockFile), 'lock kept: fail closed')
})

test('gate killed after its push and origin unreadable: FAIL_CLOSED landing_unknown, never land_failed', async t => {
  const f = await revertWithKilledGate(t, 'post-receive', 'mv "$PWD" "$PWD.gone"\n')
  const why = `${JSON.stringify(f.rec)}\n${f.lines.join('\n')}`
  assert.ok(f.rec.outcome === 'FAIL_CLOSED', why)
  assert.equal(f.rec.reason, 'landing_unknown', why)
  assert.match(
    f.rec.detail,
    /INVALID_SUMMARY rc=143 .*left no verdict and main could not be read \(fetch origin main: rc=128 fatal/,
  )
  assert.ok(existsSync(`${f.origin}.gone`), 'the hook moved origin away after accepting the push')
  assert.equal(f.ticket?.state, 'landed', 'unknown: the ticket is not re-opened')
  assert.notEqual(
    f.git('branch', '--list', 'agents/revert-*'),
    '',
    'revert ref kept for the operator',
  )
  assert.ok(existsSync(f.lockFile), 'lock kept: fail closed')
})
