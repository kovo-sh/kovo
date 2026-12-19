/**
 * A branch rewrite the orphan sweep's moved-head backstop (`by=orphan-sweep`) finds is the orphan sweep's own rewrite:
 * one `REQUEUE_MOVED_HEAD_COALESCED` line and no `REQUEUE_MOVED_HEAD_FAILED` row in the `--status` ledger. The same
 * rewrite handed off by any other mover (`by=target-branch`) keeps the failure row. Real git repo + the real queue.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { QueueEntry } from '../scripts/lib/merge-train-orphan-sweep.mts'
import {
  handOffMovedHead,
  type HandOffCaller,
} from '../scripts/lib/merge-train-requeue-moved-head.mts'

const q = await import(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href)
const BRANCH = 'agents/rewritten'

function rewrittenTicket(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-moved-head-coalesce-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const dir = join(root, 'repo')
  const state = join(root, 'state')
  const file = join(state, 'merge-train-queue.json')
  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_DIR|GIT_INDEX)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Coalesce fixture',
    GIT_AUTHOR_EMAIL: 'coalesce@example.test',
    GIT_COMMITTER_NAME: 'Coalesce fixture',
    GIT_COMMITTER_EMAIL: 'coalesce@example.test',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', dir, ...args], { encoding: 'utf8', env }).trim()
  const commit = (path: string) => {
    execFileSync('sh', ['-c', `mkdir -p "$(dirname "$1")" && echo "$1" > "$1"`, 'sh', path], {
      cwd: dir,
    })
    git('add', '-A')
    git('commit', '-q', '-m', path)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(dir)
  git('init', '-q', '-b', 'main')
  const base = commit('README.md')
  git('checkout', '-q', '-b', BRANCH)
  const a = commit('src/a.ts')
  q.enqueueBranch({ branch: BRANCH, sha: a, stream: 'rewritten' }, { file, env })
  q.markFailed(BRANCH, a, { file, status: 'GATE_FAILED', reason: 'gate red', mainSha: base })
  // The rewrite: the branch is reset off main and re-committed, so A is no ancestor of the new head.
  git('reset', '-q', '--hard', base)
  const b = commit('src/b.ts')
  git('checkout', '-q', 'main')
  const ticket = q
    .readQueue(file)
    .entries.find((e: QueueEntry) => e.branch === BRANCH) as QueueEntry
  const ledger = join(state, 'dispatch-rejections.jsonl')
  const handOff = (as: HandOffCaller) => {
    const says: string[] = []
    const io = { repo: dir, file, env, nowMs: Date.now(), say: (l: string) => says.push(l), as }
    const out = handOffMovedHead({ ...ticket, stream: 'rewritten' }, b, io)
    return { out, says }
  }
  const rows = () =>
    existsSync(ledger) ? readFileSync(ledger, 'utf8').split('\n').filter(Boolean) : []
  return { handOff, rows }
}

test('an orphan-sweep rewrite coalesces: no REQUEUE_MOVED_HEAD_FAILED row', t => {
  const { handOff, rows } = rewrittenTicket(t)
  const { out, says } = handOff({ kind: 'moved_head', by: 'orphan-sweep' })
  assert.equal(out.kind, 'unqueued')
  assert.equal(out.kind === 'unqueued' && out.why, 'branch_rewritten')
  assert.deepEqual(says, [
    `merge-train: REQUEUE_MOVED_HEAD_COALESCED branch=${BRANCH} by=orphan-sweep`,
  ])
  assert.deepEqual(rows(), [], 'no failure row is ledgered')
})

test('another mover rewriting the branch keeps the REQUEUE_MOVED_HEAD_FAILED row', t => {
  const { handOff, rows } = rewrittenTicket(t)
  const { says } = handOff({ kind: 'moved_head', by: 'target-branch' })
  assert.ok(
    says.some(l => l.includes('REQUEUE_MOVED_HEAD_FAILED')),
    says.join('\n'),
  )
  assert.ok(!says.some(l => l.includes('COALESCED')), says.join('\n'))
  const ledgered = rows().map(r => JSON.parse(r) as { reason: string; message: string })
  assert.equal(ledgered.length, 1)
  assert.equal(ledgered[0]?.reason, 'REQUEUE_MOVED_HEAD_FAILED')
  assert.match(ledgered[0]?.message ?? '', /branch_rewritten/)
})
