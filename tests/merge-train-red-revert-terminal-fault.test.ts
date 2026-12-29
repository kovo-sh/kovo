/**
 * QA 518c92719 P2s on the red-revert attempt ledger (merge-train-red-revert-record.mts):
 *  - A git call that exits by itself with a non-verdict code (128 bad object / ENOSPC / stale index.lock, 129 usage)
 *    is `git_exit`: an infra fault retried after the bounded backoff. Post-merge review pmr-85eed4ebb763: an identical
 *    128 that persists past a backoff (a disk that stays full) is no deterministic verdict; it keeps backing off and is
 *    re-attempted once the cause clears, never a permanent FAIL_CLOSED that idles the train. A run with no exit of its
 *    own stays `inconclusive`.
 *  - The INFRA_RETRY backoff counts from the time the attempt FAILED, not from its start (`base.at`): a long attempt
 *    never eats its own backoff.
 * Real git repo; a PATH `git` shim answers `rev-list` with exit 128 while a fault marker exists, else execs real git.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { attemptRedRevert, type RedRevertDeps } from '../scripts/lib/merge-train-red-revert.mts'
import {
  RED_REVERT_RECORD_SCHEMA,
  failedRecord,
  type RecordBase,
  readRedRevertRecord,
  recordState,
} from '../scripts/lib/merge-train-red-revert-record.mts'

const IDENTITY = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const BASE: RecordBase = {
  schema: RED_REVERT_RECORD_SCHEMA,
  lockKey: 'k1',
  lockId: 'rl-1',
  source: 'merge_batch_main_red',
  redSha: 'a'.repeat(40),
  tests: ['tests/x.test.ts'],
  at: '2026-01-01T00:00:00.000Z',
  ...{ head: '', searched: [], settled: [] },
}

test('failedRecord: a repeated identical git_exit stays a transient INFRA_RETRY with a growing backoff', () => {
  const fail = {
    reason: 'git_exit',
    detail: 'no_verdict: git rev-list: exited 128: fatal: write error: No space left on device',
    culprit: null,
  } as const
  const first = failedRecord(BASE, fail, false, null, BASE.at)
  assert.ok(first.outcome === 'INFRA_RETRY' && first.attempt === 1)
  const second = failedRecord(BASE, fail, false, first, BASE.at)
  assert.ok(second.outcome === 'INFRA_RETRY' && second.attempt === 2)
  assert.equal(second.detail, fail.detail)
  assert.equal(second.retryAt, '2026-01-01T00:02:00.000Z')
  assert.equal(recordState(second).kind, 'transient')
  // A different git answer, another lock, or a no-exit fault keeps the same retry semantics.
  const changed = failedRecord(BASE, { ...fail, detail: `${fail.detail}x` }, false, first, BASE.at)
  assert.ok(changed.outcome === 'INFRA_RETRY' && changed.attempt === 2)
  const other = failedRecord({ ...BASE, lockKey: 'k2' }, fail, false, first, BASE.at)
  assert.ok(other.outcome === 'INFRA_RETRY' && other.attempt === 1)
  const flaky = { ...fail, reason: 'inconclusive' } as const
  const f1 = failedRecord(BASE, flaky, false, null, BASE.at)
  assert.equal(failedRecord(BASE, flaky, false, f1, BASE.at).outcome, 'INFRA_RETRY')
})

test('failedRecord: the backoff counts from the failure time, not the attempt start', () => {
  const fail = { reason: 'inconclusive', detail: 'node_lost', culprit: null } as const
  const r = failedRecord(BASE, fail, false, null, '2026-01-01T00:10:00.000Z')
  assert.ok(r.outcome === 'INFRA_RETRY')
  assert.equal(r.retryAt, '2026-01-01T00:11:00.000Z')
  assert.equal(r.at, BASE.at, 'the record keeps its attempt start')
})

test('attemptRedRevert: a git exit 128 that repeats past the backoff keeps retrying and proceeds once it clears', async t => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'red-revert-git-exit-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'tests'), { recursive: true })
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', env: { ...process.env, ...IDENTITY } })
      .toString()
      .trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'tests', 'x.test.ts'), 'ok\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'green')
  const green = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, 'tests', 'x.test.ts'), 'broken\n')
  git('commit', '-q', '-am', 'red')
  const red = git('rev-parse', 'HEAD')
  const realGit = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const marker = join(root, 'git-fault')
  writeFileSync(marker, '')
  writeFileSync(
    join(bin, 'git'),
    [
      '#!/bin/sh',
      `if [ "$1" = rev-list ] && [ -e "${marker}" ]; then echo "fatal: bad object deadbeef" >&2; exit 128; fi`,
      `exec "${realGit}" "$@"`,
      '',
    ].join('\n'),
  )
  chmodSync(join(bin, 'git'), 0o755)
  const path = process.env.PATH
  process.env.PATH = `${bin}:${path ?? ''}`
  t.after(() => {
    process.env.PATH = path
  })
  const lockFile = join(root, 'main-red.lock')
  writeFileSync(
    lockFile,
    `source=merge_batch_main_red\nsha=${red}\nfailed_tests=tests/x.test.ts\nreason=red\n`,
  )
  const stateDir = join(root, 'state')
  mkdirSync(stateDir)
  let nowMs = Date.parse('2026-01-01T00:00:00.000Z')
  const ATTEMPT_MS = 10 * 60_000 // each attempt runs ten minutes before git answers (longer than the 60s backoff)
  const lines: string[] = []
  const deps: RedRevertDeps = {
    repo,
    base: 'main',
    push: false,
    lockFile,
    stateDir,
    queueFile: join(root, 'queue.json'),
    greenBound: () => {
      nowMs += ATTEMPT_MS
      return green
    },
    rerunOnBase: async () => {
      throw new Error('never probed: the landing map fails first')
    },
    runMergeBatch: async () => {
      throw new Error('never lands')
    },
    clearProvenLock: async () => false, // main is still red
    landingWait: {
      budgetMs: 0,
      pollMs: 1,
      nowMs: () => nowMs,
      sleep: async () => {},
      signal: new AbortController().signal,
    },
    acquireLock: () => ({ release() {} }),
    log: l => lines.push(l),
    now: () => new Date(nowMs).toISOString(),
  }
  const startedAt = nowMs
  const first = await attemptRedRevert(deps)
  assert.ok(first?.outcome === 'INFRA_RETRY', lines.join('\n'))
  assert.equal(first.reason, 'git_exit')
  assert.match(first.detail, /exited 128: fatal: bad object deadbeef/)
  assert.equal(first.at, new Date(startedAt).toISOString())
  assert.equal(
    first.retryAt,
    new Date(startedAt + ATTEMPT_MS + 60_000).toISOString(),
    'backoff from the failure',
  )
  // Right after the failure the retry is not yet due (the old start-based retryAt had already passed).
  assert.equal(await attemptRedRevert(deps), null)
  nowMs += 61_000
  // The identical 128 repeats on attempt 2 (the cause outlasted the first backoff): still transient, longer backoff.
  const second = await attemptRedRevert(deps)
  assert.ok(second?.outcome === 'INFRA_RETRY', lines.join('\n'))
  assert.equal(second.reason, 'git_exit')
  assert.equal(second.attempt, 2)
  assert.equal(second.detail, first.detail)
  assert.equal(recordState(second).kind, 'transient')
  assert.equal(second.retryAt, new Date(nowMs + 120_000).toISOString())
  assert.ok(!lines.some(l => l.startsWith('RED_REVERT_FAIL_CLOSED')), lines.join('\n'))
  assert.deepEqual(readRedRevertRecord(stateDir), second)
  // The cause clears: the next due wake re-attempts the lock and gets past the git call (to the probe stub).
  rmSync(marker)
  nowMs += 121_000
  const third = await attemptRedRevert(deps)
  assert.ok(third !== null, 'the cleared fault is re-attempted, not idled on a terminal record')
  assert.ok(third.outcome !== 'REVERTED' && third.reason !== 'git_exit', lines.join('\n'))
  assert.match(third.detail, /never probed/)
})
