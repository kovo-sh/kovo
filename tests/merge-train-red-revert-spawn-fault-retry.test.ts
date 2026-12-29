/**
 * QA 9bbe1d4c0 P2 (merge-train-red-revert attemptRedRevert): a throw that is no FailClosed verdict (the revert gate's
 * merge-batch child failing to spawn: `spawn merge-batch: <err>`) became a permanent FAIL_CLOSED `error` that was
 * never retried, idling the train on the lock. Faults retry; only verdicts are terminal: it is ledgered INFRA_RETRY
 * (`fault`) with the bounded backoff, the unlanded revert branch is dropped so the retry rebuilds it (never
 * `revert_branch_exists`), and once the gate spawns the retry lands the revert and re-opens the culprit's ticket.
 * Real git repo (a merge landing of one ticket turns `tests/x.test.ts` red); the base re-run reads the tree.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { conclusive } from '../scripts/lib/merge-infra-verdict.mts'
import {
  attemptRedRevert,
  type RedRevertDeps,
  settleOwedReopen,
} from '../scripts/lib/merge-train-red-revert.mts'
import {
  readRedRevertRecord,
  recordState,
  redRevertStatusLine,
} from '../scripts/lib/merge-train-red-revert-record.mts'

const IDENTITY = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const TEST_FILE = 'tests/x.test.ts'

/** `main` red by one landed ticket, its lock, its queue, and a revert gate that lands (or, `spawnFails`, never runs). */
function rig(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'red-revert-spawn-fault-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  // The revert's own git calls (commit-tree) read process.env: give them the identity, never the host's git config.
  const saved = Object.fromEntries(Object.keys(IDENTITY).map(k => [k, process.env[k]]))
  Object.assign(process.env, IDENTITY)
  t.after(() => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'tests'), { recursive: true })
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', env: { ...process.env, ...IDENTITY } })
      .toString()
      .trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, TEST_FILE), 'ok\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'green')
  const green = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', 'agents/culprit')
  writeFileSync(join(repo, TEST_FILE), 'broken\n')
  git('commit', '-q', '-am', 'culprit change')
  const ticketHead = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/culprit', 'agents/culprit')
  const red = git('rev-parse', 'HEAD')

  const queueFile = join(root, 'queue.json')
  const ticket = { branch: 'agents/culprit', sha: ticketHead, state: 'landed', landedSha: red }
  writeFileSync(
    queueFile,
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries: [ticket] }),
  )
  const lockFile = join(root, 'main-red.lock')
  writeFileSync(
    lockFile,
    `source=merge_batch_main_red\nsha=${red}\nfailed_tests=${TEST_FILE}\nreason=red\n`,
  )
  const stateDir = join(root, 'state')
  mkdirSync(stateDir)

  const clock = { nowMs: Date.parse('2026-01-01T00:00:00.000Z') }
  const gate = { spawnFails: false, onLanded: () => {} }
  const gateCalls: string[] = []
  const lines: string[] = []
  const revertRef = 'refs/heads/agents/revert-' + red.slice(0, 8)
  const deps: RedRevertDeps = {
    repo,
    base: 'main',
    push: false,
    lockFile,
    stateDir,
    queueFile,
    greenBound: () => green,
    // The tree is the test: red wherever x.test.ts is broken, on any host (first and second-host confirmation).
    rerunOnBase: async req => {
      req.ranOn(req.scope.kind === 'any' ? 'h1' : 'h2')
      const body = git('show', `${req.baseSha}:${TEST_FILE}`)
      const failed: Record<string, readonly string[]> =
        body === 'broken' ? { [TEST_FILE]: ['case'] } : {}
      return conclusive(failed)
    },
    runMergeBatch: async branch => {
      gateCalls.push(branch)
      // Production (defaultRedRevertDeps): a spawn_error exit of the gate child is thrown as this message.
      if (gate.spawnFails) throw new Error('spawn merge-batch: spawn EAGAIN')
      const tip = git('rev-parse', `refs/heads/${branch}`)
      git('update-ref', 'refs/heads/main', tip, red)
      gate.onLanded()
      return { verdict: 'reported', status: 'MERGED', sha: tip, note: '', fault: null }
    },
    clearProvenLock: async () => assert.fail('no rowless landing here'),
    landingWait: {
      budgetMs: 0,
      pollMs: 1,
      nowMs: () => clock.nowMs,
      sleep: async () => {},
      signal: new AbortController().signal,
    },
    acquireLock: () => ({ release() {} }),
    log: l => lines.push(l),
    now: () => new Date(clock.nowMs).toISOString(),
  }
  return { deps, git, red, stateDir, queueFile, lockFile, revertRef, lines, gateCalls, clock, gate }
}

test('attemptRedRevert: a merge-batch spawn fault is an INFRA_RETRY, and the retry lands the revert', async t => {
  const { deps, git, red, stateDir, queueFile, revertRef, lines, gateCalls, clock, gate } = rig(t)
  gate.spawnFails = true
  const first = await attemptRedRevert(deps)
  assert.ok(first?.outcome === 'INFRA_RETRY', `${JSON.stringify(first)}\n${lines.join('\n')}`)
  assert.equal(first.reason, 'fault')
  assert.equal(first.culprit, red)
  assert.match(first.detail, /spawn merge-batch: spawn EAGAIN/)
  assert.equal(recordState(first).kind, 'transient')
  assert.deepEqual(readRedRevertRecord(stateDir), first)
  assert.ok(
    lines.some(l => /^RED_REVERT_INFRA_RETRY reason=fault .*attempt=1/.test(l)),
    lines.join('\n'),
  )
  assert.deepEqual(gateCalls, [`agents/revert-${red.slice(0, 8)}`])
  assert.equal(
    git('for-each-ref', revertRef),
    '',
    'the unlanded revert branch is dropped for the retry',
  )

  clock.nowMs += 30_000 // inside the 60s backoff: no attempt
  assert.equal(await attemptRedRevert(deps), null)
  assert.equal(gateCalls.length, 1)

  clock.nowMs += 31_000
  gate.spawnFails = false
  const second = await attemptRedRevert(deps)
  assert.ok(second?.outcome === 'REVERTED', `${JSON.stringify(second)}\n${lines.join('\n')}`)
  assert.equal(second.culprit, red)
  assert.deepEqual(second.ticket, { kind: 'reopened', branch: 'agents/culprit' })
  assert.equal(git('show', `main:${TEST_FILE}`), 'ok', 'main is green again')
  const q = JSON.parse(readFileSync(queueFile, 'utf8')) as {
    entries: Array<{ state: string; status: string }>
  }
  assert.deepEqual([q.entries[0]?.state, q.entries[0]?.status], ['failed', 'REVERTED_RED'])
})

test('a queue that cannot be written when the revert lands: the ticket stays owed until it is re-opened', async t => {
  const { deps, red, stateDir, queueFile, lockFile, lines, gateCalls, gate } = rig(t)
  const queue = readFileSync(queueFile, 'utf8')
  gate.onLanded = () => writeFileSync(queueFile, '{ torn')
  const rec = await attemptRedRevert(deps)
  assert.ok(rec?.outcome === 'REVERTED' && rec.ticket.kind === 'owed', lines.join('\n'))
  assert.match(redRevertStatusLine(rec) ?? '', / ticket=owed:agents\/culprit /)

  // Still unwritable: a new red lock never replaces the record that remembers the debt.
  writeFileSync(
    lockFile,
    `source=merge_batch_main_red\nsha=${red}\nfailed_tests=${TEST_FILE}\nreason=b\n`,
  )
  assert.equal(await attemptRedRevert(deps), null)
  assert.equal(gateCalls.length, 1)
  assert.deepEqual(readRedRevertRecord(stateDir), rec)

  writeFileSync(queueFile, queue)
  assert.equal(settleOwedReopen(deps), true)
  const q = JSON.parse(readFileSync(queueFile, 'utf8')) as {
    entries: Array<{ state: string; status: string; failedMainSha: string }>
  }
  assert.deepEqual(
    [q.entries[0]?.state, q.entries[0]?.status, q.entries[0]?.failedMainSha],
    ['failed', 'REVERTED_RED', rec.landedSha],
  )
  const settled = readRedRevertRecord(stateDir)
  assert.ok(settled?.outcome === 'REVERTED')
  assert.deepEqual(settled.ticket, { kind: 'reopened', branch: 'agents/culprit' })
})
