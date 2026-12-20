/**
 * QA 518c92719 P2s on the red-revert attempt ledger (merge-train-red-revert-record.mts):
 *  - A git call that exits by itself with a non-verdict code (128 bad object, 129 usage) is `git_exit`: retried once,
 *    and the identical answer on the next attempt of the same lock is a deterministic fault -> FAIL_CLOSED (terminal:
 *    the main-red lock stays), never INFRA_RETRY without end. A run with no exit of its own stays `inconclusive`.
 *  - The INFRA_RETRY backoff counts from the time the attempt FAILED, not from its start (`base.at`): a long attempt
 *    never eats its own backoff.
 * Real git repo; a PATH `git` shim answers `rev-list` with a deterministic exit 128 and execs the real git otherwise.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { attemptRedRevert, type RedRevertDeps } from '../scripts/lib/merge-train-red-revert.mts'
import {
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
  schema: 'kovo.merge-train.red-revert/v1',
  lockKey: 'k1',
  source: 'merge_batch_main_red',
  redSha: 'a'.repeat(40),
  tests: ['tests/x.test.ts'],
  at: '2026-01-01T00:00:00.000Z',
}

test('failedRecord: a repeated identical git_exit is FAIL_CLOSED; a changed answer or an inconclusive one retries', () => {
  const fail = {
    reason: 'git_exit',
    detail: 'no_verdict: git rev-list: exited 128: fatal: bad object deadbeef',
    culprit: null,
  } as const
  const first = failedRecord(BASE, fail, false, null, BASE.at)
  assert.ok(first.outcome === 'INFRA_RETRY' && first.attempt === 1)
  const second = failedRecord(BASE, fail, false, first, BASE.at)
  assert.equal(second.outcome, 'FAIL_CLOSED')
  assert.equal(recordState(second).kind, 'failed')
  assert.match(second.outcome === 'FAIL_CLOSED' ? second.detail : '', /deterministic git fault/)
  // A different git answer, another lock, or a no-exit fault is not a repeat.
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

test('attemptRedRevert: a deterministic git exit 128 retries once after a backoff from the failure, then fails closed', async t => {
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
  writeFileSync(
    join(bin, 'git'),
    [
      '#!/bin/sh',
      'case "$1" in rev-list) echo "fatal: bad object deadbeef" >&2; exit 128 ;; esac',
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
  const second = await attemptRedRevert(deps)
  assert.ok(second?.outcome === 'FAIL_CLOSED', lines.join('\n'))
  assert.equal(second.reason, 'git_exit')
  assert.ok(
    lines.some(l => /^RED_REVERT_FAIL_CLOSED reason=git_exit .*deterministic git fault/.test(l)),
    lines.join('\n'),
  )
  assert.deepEqual(readRedRevertRecord(stateDir), second)
  // Terminal: the lock is never re-attempted, however long the train waits.
  nowMs += 24 * 60 * 60_000
  assert.equal(await attemptRedRevert(deps), null)
})
