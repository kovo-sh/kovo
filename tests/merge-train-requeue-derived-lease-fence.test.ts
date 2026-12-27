/**
 * A lease the orphan sweep derives for a hand-enqueued (unleased) ticket never fences the owner's next push
 * (scripts/lib/merge-train-orphan-derived-lease.mts, merge-train-requeue-moved-head.mts): hand enqueue at A with no
 * lease, GATE_FAILED at A, the sweep derives + records its repair lease (`src/a.ts`), the owner pushes fix B touching
 * `src/b.ts` and the moved-head hand-off admits B. On main the derived lease was stored as the ticket's enqueue
 * `lease`, so B was fenced `next_push` for good. Real git repo + the real queue.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { QueueEntry } from '../scripts/lib/merge-train-orphan-sweep.mts'
import {
  recordDerivedLease,
  scopeOrphanTicket,
} from '../scripts/lib/merge-train-orphan-derived-lease.mts'
import { handOffMovedHead } from '../scripts/lib/merge-train-requeue-moved-head.mts'

const q = {
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
  ...(await import(new URL('../scripts/lib/merge-train-settlement.mts', import.meta.url).href)),
}
const BRANCH = 'agents/hand-fix'

test('an orphan-sweep derived lease does not fence the owner pushing a new file (fails on main)', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-derived-lease-fence-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const dir = join(root, 'repo')
  const state = join(root, 'state') // outside the repo: branch checkouts never touch the queue
  const file = join(state, 'merge-train-queue.json')
  const gitEnv = {
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Fence fixture',
    GIT_AUTHOR_EMAIL: 'fence@example.test',
    GIT_COMMITTER_NAME: 'Fence fixture',
    GIT_COMMITTER_EMAIL: 'fence@example.test',
  }
  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_DIR|GIT_INDEX)/.test(k)),
    ),
    ...gitEnv,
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
  git('checkout', '-q', 'main')
  const ticket = () =>
    q.readQueue(file).entries.find((e: QueueEntry) => e.branch === BRANCH) as QueueEntry

  // Hand enqueue (lease null), then GATE_FAILED at A.
  q.enqueueBranch({ branch: BRANCH, sha: a, stream: 'hand-fix' }, { file, env })
  assert.equal(ticket().lease, null)
  q.markFailed(BRANCH, a, { file, status: 'GATE_FAILED', reason: 'gate red', mainSha: base })

  // The orphan sweep derives its repair lease from A's diff and records it on the ticket.
  const scope = scopeOrphanTicket(dir, ticket())
  assert.equal(scope.kind, 'derived')
  if (scope.kind !== 'derived') return
  assert.deepEqual(scope.lease.globs, ['src/a.ts'])
  assert.equal(
    q.withQueue(file, (doc: { entries: QueueEntry[] }) =>
      recordDerivedLease(doc.entries, BRANCH, scope.lease),
    ),
    true,
  )
  const derived = ticket()
  assert.deepEqual(derived.derivedLease, { sha: a, globs: ['src/a.ts'], allowLedgers: false })
  assert.equal(derived.lease, null, "the owner's enqueue lease stays unleased")

  // The owner hand-pushes fix B touching a file outside the derived repair scope.
  git('checkout', '-q', BRANCH)
  const b = commit('src/b.ts')
  git('checkout', '-q', 'main')
  const says: string[] = []
  const out = handOffMovedHead({ ...derived, stream: 'hand-fix' }, b, {
    repo: dir,
    file,
    env,
    nowMs: Date.now(),
    say: l => says.push(l),
    as: { kind: 'moved_head', by: 'orphan-sweep' },
  })
  assert.deepEqual(out, { kind: 'enqueued', head: b }, says.join('\n'))
  assert.ok(
    !says.some(l => l.includes('REQUEUE_MOVED_HEAD_FAILED')),
    'the derived repair scope never refuses the owner push',
  )
  const e = ticket()
  assert.equal(e.state, 'queued')
  assert.equal(e.sha, b)
  assert.equal(e.lease, null)
  assert.equal(e.derivedLease, undefined, "B's repair scope is re-derived from B, never A's")
  assert.equal(e.movedHeadUnqueuedSha, undefined)
})
