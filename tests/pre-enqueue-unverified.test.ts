/**
 * A ticket whose pre-enqueue check reached no verdict (infra-inconclusive, deferred to the merge gate) never sinks a
 * batch of verified tickets, and a head whose last conclusive pre-enqueue verdict was FAIL is never enqueued.
 *
 * The check's typed verdict is ledgered beside the queue (scripts/lib/pre-enqueue-deferral.mts); `enqueueBranch`
 * refuses a FAIL head and stamps the typed `preEnqueue` fact on the ticket; `dequeueReadyBatch` claims an unverified
 * lead alone, leaves an unverified follower queued, and claims nothing while an unverified ticket gates (no
 * speculative or critical candidate stacks on it). Clean twin: verified / unchecked tickets still batch together.
 * The real `merge-train-queue.mjs enqueue` CLI runs end to end against a throwaway git repo + state dir.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  deferredResult,
  preEnqueueStanding,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const QUEUE_CLI = join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(QUEUE_CLI).href)

const sha = (c: string) => c.repeat(40)
const stats = { elapsedMs: 1, selected: 1, deferredBuild: 0, selection: 'graph' }
const PASSED: PreEnqueueResult = { ok: true, tsc: 'ok', ...stats }
const FAILED: PreEnqueueResult = {
  ok: false,
  reason: 'fast-test',
  detail: 'not ok 1',
  failedFiles: ['tests/x.test.ts'],
  firstError: 'not ok 1',
  ...stats,
}
const INCONCLUSIVE = deferredResult('timeout', 'remote ETIMEDOUT after 1200000ms', 1)

function stateDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pre-enqueue-unverified-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('the verdict ledger: FAIL refuses the head until a PASS; inconclusive is unverified; a new head re-checks', t => {
  const dir = stateDir(t)
  const record = (s: string, result: PreEnqueueResult) =>
    recordPreEnqueueVerdict(dir, { branch: 'agents/b', sha: s, result })
  assert.deepEqual(preEnqueueStanding(dir, 'agents/b', sha('a')), {
    kind: 'admitted',
    fact: { kind: 'unchecked' },
  })
  record(sha('a'), INCONCLUSIVE)
  assert.deepEqual(preEnqueueStanding(dir, 'agents/b', sha('a')), {
    kind: 'admitted',
    fact: { kind: 'unverified', diagnostic: 'timeout remote ETIMEDOUT after 1200000ms' },
  })
  record(sha('a'), FAILED)
  record(sha('a'), INCONCLUSIVE) // an inconclusive re-check never clears a conclusive FAIL
  const refused = preEnqueueStanding(dir, 'agents/b', sha('a'))
  assert.equal(refused.kind, 'refused')
  assert.match(
    refused.kind === 'refused' ? refused.line : '',
    /^ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL .*reason=fast-test/,
  )
  assert.deepEqual(
    preEnqueueStanding(dir, 'agents/b', sha('b')).kind,
    'admitted',
    'a new head re-checks',
  )
  assert.equal(
    preEnqueueStanding(dir, 'agents/other', sha('a')).kind,
    'admitted',
    'keyed by branch + sha',
  )
  record(sha('a'), PASSED)
  assert.deepEqual(preEnqueueStanding(dir, 'agents/b', sha('a')), {
    kind: 'admitted',
    fact: { kind: 'verified' },
  })
  record(sha('c'), { ...PASSED, skipped: 'no-changes' }) // a plain skip is no verdict
  assert.deepEqual(preEnqueueStanding(dir, 'agents/b', sha('c')).kind, 'admitted')
})

function queue(t: TestContext) {
  const dir = stateDir(t)
  const file = join(dir, 'merge-train-queue.json')
  let tick = 0
  const now = () => new Date(Date.UTC(2026, 11, 17, 0, 0, tick++)).toISOString()
  const enqueue = (branch: string, s: string, result: PreEnqueueResult | null) => {
    if (result) recordPreEnqueueVerdict(dir, { branch, sha: s, result })
    return q.enqueueBranch({ branch, sha: s }, { file, now })
  }
  const claim = (claimant = process.pid): string[] =>
    q.dequeueReadyBatch({ file, soloSlots: 4, claimant }).map((c: { branch: string }) => c.branch)
  return { dir, file, enqueue, claim }
}

test('enqueueBranch refuses a FAIL head and stamps the typed unverified fact', t => {
  const { file, enqueue } = queue(t)
  const r = enqueue('agents/red', sha('1'), FAILED)
  assert.equal(r.enqueued, false)
  assert.match(r.refused, /^ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL branch=agents\/red/)
  assert.equal(q.readQueue(file).entries.length, 0)
  const u = enqueue('agents/timeout', sha('2'), INCONCLUSIVE)
  assert.equal(u.enqueued, true)
  assert.equal(q.readQueue(file).entries[0].preEnqueue.kind, 'unverified')
  enqueue('agents/timeout', sha('2'), PASSED) // a conclusive re-check of the same head replaces the fact
  assert.deepEqual(q.readQueue(file).entries[0].preEnqueue, { kind: 'verified' })
})

test('an unverified lead gates solo; an unverified follower stays queued; nothing stacks while it gates', t => {
  const { file, enqueue, claim } = queue(t)
  enqueue('agents/v1', sha('1'), PASSED)
  enqueue('agents/u', sha('2'), INCONCLUSIVE)
  enqueue('agents/v2', sha('3'), null) // unchecked (no recorded check): batches like before
  assert.deepEqual(claim(), ['agents/v1', 'agents/v2'], 'the unverified follower is never grouped')
  q.applyBatchResults(
    [
      { branch: 'agents/v1', sha: sha('1') },
      { branch: 'agents/v2', sha: sha('3') },
    ],
    [
      { branch: 'agents/v1', exit: 0, status: 'MERGED' },
      { branch: 'agents/v2', exit: 0, status: 'MERGED' },
    ],
    { file, mainSha: sha('f') },
  )
  enqueue('agents/v3', sha('4'), PASSED)
  assert.deepEqual(claim(), ['agents/u'], 'the unverified lead is claimed alone')
  assert.equal(q.claimableCount(file), 0, 'speculation sees nothing claimable while it gates')
  assert.deepEqual(claim(), [], 'no speculative batch is stacked on the unverified candidate')
  assert.equal(
    q.readQueue(file).entries.find((e: { branch: string }) => e.branch === 'agents/v3').state,
    'queued',
  )
})

test('clean twin: verified tickets still batch together', t => {
  const { enqueue, claim } = queue(t)
  enqueue('agents/a', sha('1'), PASSED)
  enqueue('agents/b', sha('2'), PASSED)
  enqueue('agents/c', sha('3'), null)
  assert.deepEqual(claim(), ['agents/a', 'agents/b', 'agents/c'])
})

test('real `merge-train-queue.mjs enqueue`: a FAIL head is refused, an inconclusive head enqueues unverified', t => {
  const repo = stateDir(t)
  const g = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      encoding: 'utf8',
    }).trim()
  g('init', '-q', '-b', 'main')
  g('commit', '-q', '--allow-empty', '-m', 'base')
  g('branch', 'agents/red')
  g('commit', '-q', '--allow-empty', '-m', 'work')
  g('branch', 'agents/timeout')
  const dir = seedThisHostTrainRecord(join(repo, '.state'))
  const env = { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir }
  const head = (b: string) => g('rev-parse', `refs/heads/${b}`)
  recordPreEnqueueVerdict(dir, { branch: 'agents/red', sha: head('agents/red'), result: FAILED })
  recordPreEnqueueVerdict(dir, {
    branch: 'agents/timeout',
    sha: head('agents/timeout'),
    result: INCONCLUSIVE,
  })
  const run = (...a: string[]) =>
    spawnSync(process.execPath, [QUEUE_CLI, ...a], {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: 20_000,
    })
  const red = run('enqueue', '--branch', 'agents/red', '--repo', repo, '--skip-check')
  assert.equal(red.status, 1, red.stderr)
  assert.match(red.stderr, /ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL branch=agents\/red/)
  const ok = run('enqueue', '--branch', 'agents/timeout', '--repo', repo, '--skip-check')
  assert.equal(ok.status, 0, ok.stderr)
  const status = run('status')
  assert.equal(status.status, 0, status.stderr)
  const entries = JSON.parse(status.stdout).entries as { branch: string; preEnqueue: unknown }[]
  assert.deepEqual(
    entries.map(e => [e.branch, e.preEnqueue]),
    [
      [
        'agents/timeout',
        { kind: 'unverified', diagnostic: 'timeout remote ETIMEDOUT after 1200000ms' },
      ],
    ],
  )
})
