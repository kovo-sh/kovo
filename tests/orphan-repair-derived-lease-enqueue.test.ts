/**
 * QA bug-hunt f13de8358: the orphan sweep's derived repair lease must never become the owner's enqueue lease on the
 * repair-plan path either (kovo-dispatch `executePlan` -> `nodeTicketFacts` -> merge-train `enqueueBranch`).
 * Hand enqueue A (unleased), GATE_FAILED; the sweep derives its lease (`src/a.ts`) and writes the real repair
 * manifest (`orphanDispatchManifest`); kovo-dispatch plans it (real `--dag --dry-run --json`); the repaired head R
 * enqueues with the plan job's ticket facts. Then the owner pushes B touching `src/b.ts`: the moved-head hand-off
 * must admit it (never `next_push`), because the ticket's `lease` stayed the owner's (null).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { QueueEntry } from '../scripts/lib/merge-train-orphan-sweep.mts'
import { orphanDispatchManifest } from '../scripts/lib/merge-train-orphan-dispatch.mts'
import {
  recordDerivedLease,
  scopeOrphanTicket,
} from '../scripts/lib/merge-train-orphan-derived-lease.mts'
import { orphanTicket } from '../scripts/lib/merge-train-orphan-ticket.mts'
import { handOffMovedHead } from '../scripts/lib/merge-train-requeue-moved-head.mts'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'

const q = {
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
  ...(await import(new URL('../scripts/lib/merge-train-settlement.mts', import.meta.url).href)),
}
const { nodeTicketFacts } = (await import(
  new URL('../scripts/lib/kovo-dispatch-dag-lease.mjs', import.meta.url).href
)) as { nodeTicketFacts: (job: unknown) => Record<string, unknown> }
const BRANCH = 'agents/hand-fix'

test('a repair plan job enqueues its derived lease as derived, never as the owner lease', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-derived-lease-enqueue-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const dir = join(root, 'repo')
  const state = join(root, 'state')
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
  const commit = (path: string, body = path) => {
    execFileSync('sh', ['-c', 'mkdir -p "$(dirname "$1")" && echo "$2" > "$1"', 'sh', path, body], {
      cwd: dir,
    })
    git('add', '-A')
    git('commit', '-q', '-m', path)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(dir)
  git('init', '-q', '-b', 'main')
  commit('scripts/kernel-manifest.json', '{"files":["src/kernel.ts"]}') // every launch reads it
  const base = commit('README.md')
  git('checkout', '-q', '-b', BRANCH)
  const a = commit('src/a.ts')
  git('checkout', '-q', 'main')
  const ticket = () =>
    q.readQueue(file).entries.find((e: QueueEntry) => e.branch === BRANCH) as QueueEntry

  q.enqueueBranch({ branch: BRANCH, sha: a, stream: 'hand-fix' }, { file, env })
  q.markFailed(BRANCH, a, { file, status: 'GATE_FAILED', reason: 'gate red', mainSha: base })

  // The sweep's derived scope, recorded apart from the owner's lease, then its real repair manifest.
  const scope = scopeOrphanTicket(dir, ticket())
  assert.equal(scope.kind, 'derived')
  if (scope.kind !== 'derived') return
  const recorded = q.withQueue(file, (doc: { entries: QueueEntry[] }) =>
    recordDerivedLease(doc.entries, BRANCH, scope.lease),
  )
  assert.equal(recorded, true)
  const orphan = orphanTicket(scope.entry, scope.lease)
  assert.equal(orphan.kind, 'dispatchable')
  if (orphan.kind !== 'dispatchable') return
  const promptFile = join(root, 'repair.md')
  writeFileSync(promptFile, 'Repair the failing gate for this branch.\n')
  const manifestFile = join(root, 'repair.dag.json')
  const manifest = orphanDispatchManifest({
    stream: orphan.stream,
    promptFile,
    kernel: false,
    bounded: false,
    lease: orphan.lease,
    mergePriority: orphan.mergePriority,
    criticalReason: orphan.criticalReason,
    openP0: null,
    joinHead: null,
  })
  writeFileSync(manifestFile, `${JSON.stringify(manifest)}\n`)
  const planned = await runKovoDispatchCli(['--dag', manifestFile, '--dry-run', '--json'], {
    cwd: dir,
    env,
  })
  assert.equal(planned.code, 0, planned.stderr)
  const job = JSON.parse(planned.stdout).jobs[0]
  // The repair takes the next free node; its ticket keeps the branch's own merge lane.
  assert.deepEqual([job.runBatchJob.priority, job.mergePriority], ['critical', 'normal'])

  // The repair pushes R (inside the derived scope) and enqueues it with the plan job's ticket facts.
  git('checkout', '-q', BRANCH)
  const r = commit('src/a.ts', 'repaired')
  git('checkout', '-q', 'main')
  const repaired = q.enqueueBranch(
    { branch: BRANCH, sha: r, ...nodeTicketFacts(job) },
    { file, env },
  )
  assert.equal(repaired.enqueued, true, String(repaired.refused))
  assert.equal(ticket().lease, null, "the repair's derived scope never becomes the owner's lease")
  q.markFailed(BRANCH, r, { file, status: 'GATE_FAILED', reason: 'gate red', mainSha: base })

  // The owner pushes B touching a file outside the derived scope: admitted, never fenced next_push.
  git('checkout', '-q', BRANCH)
  const b = commit('src/b.ts')
  git('checkout', '-q', 'main')
  const says: string[] = []
  const out = handOffMovedHead({ ...ticket(), stream: 'hand-fix' }, b, {
    repo: dir,
    file,
    env,
    nowMs: Date.now(),
    say: l => says.push(l),
    as: { kind: 'moved_head', by: 'orphan-sweep' },
  })
  assert.deepEqual(out, { kind: 'enqueued', head: b }, says.join('\n'))
  assert.equal(ticket().sha, b)
  assert.equal(ticket().lease, null)
})
