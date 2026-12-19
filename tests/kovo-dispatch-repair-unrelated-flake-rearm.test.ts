/**
 * kovo-dispatch auto-repair: the $0 re-merge after an `unrelated_gate_flake` bounce must really re-run the same
 * head's gate. On an unmoved main the queue refuses a plain (main-moved) same-head re-enqueue, so the re-merge rides
 * the head's one flake re-arm (`flakeRetry` -> FLAKE_RETRY_REARM): the failed queue entry goes back to `queued`.
 * One real git repo + one real merge-train queue file; the train's enqueue is the real `enqueueBranch` (<5s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { markFailed, readQueue } from '../scripts/lib/merge-train-queue.mjs'
import {
  FLAKE_RETRY_REARM,
  MAIN_MOVED_REARM,
  type RearmRequest,
} from '../scripts/lib/merge-train-head-refusal.mts'
import { remergeUnrelatedFlake } from '../scripts/lib/kovo-dispatch-unrelated-flake.mts'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
// Untyped .mjs surfaces (no declaration for the DAG runner; enqueueBranch is not in merge-train-queue.d.mts).
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')
const { enqueueBranch } = await load('scripts/lib/merge-train-queue.mjs')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-repair-flake-rearm-'))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim()

const FLAKY = 'tests/suite-gate-scoping-and-reachability.test.ts'
const FAST_PHASE = 'fast behavioral suites + quarantine/orphan gate'
const flakeSummary = [
  `  FAIL       61.0s  ${FAST_PHASE}`,
  `worker-gate: FAILED_PHASES=${FAST_PHASE}`,
  `FAIL ${FLAKY}`,
  `TEST_TIMEOUT ${FLAKY}: suite still running at the 60s wall cap (killed)`,
].join('\n')
const bounce = {
  exit: 1,
  detail: 'merge-failed',
  merge: { exit: 1, line: 'merge-stream: GATE_FAILED — gate exited 1', summary: flakeSummary },
}

describe('unrelated gate flake re-merge', () => {
  it('asks for the flake re-arm on every re-merge it makes', async () => {
    const requests: unknown[] = []
    const verdict = { repairable: false, reason: 'unrelated_gate_flake', files: [FLAKY] } as const
    await remergeUnrelatedFlake({ stream: 's' }, verdict, {
      again: false,
      remerge: async (_row, request) => requests.push(request),
      say: () => {},
    })
    assert.deepEqual(requests, [{ flakeRetry: true }])
  })

  it('an unrelated flake bounce on an unmoved main re-queues the same failed head', async () => {
    const root = tmp()
    const repo = join(root, 'repo')
    const wt = join(root, 'wt')
    execFileSync('git', ['init', '-q', '-b', 'main', repo])
    git(repo, 'config', 'user.name', 't')
    git(repo, 'config', 'user.email', 't@t')
    writeFileSync(join(repo, 'README.md'), 'x\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'init')
    git(repo, 'worktree', 'add', '-q', '-b', 'agents/s', wt)
    writeFileSync(join(wt, 'stream-module.ts'), 'export {}\n')
    git(wt, 'add', '-A')
    git(wt, 'commit', '-q', '-m', 'stream change')
    const main = git(repo, 'rev-parse', 'main')
    const head = git(repo, 'rev-parse', 'agents/s')

    // The flaked gate run: the head's ticket failed on the very main that is still main now.
    const file = join(root, 'queue', 'merge-train-queue.json')
    enqueueBranch({ branch: 'agents/s', sha: head, mainSha: main }, { file })
    assert.ok(markFailed('agents/s', head, { file, status: 'GATE_FAILED', mainSha: main }))

    const rearms: RearmRequest[] = []
    const enqueue = (rearm: RearmRequest) => async (branch: string) => {
      rearms.push(rearm)
      const t = enqueueBranch({ branch, sha: head, mainSha: main, rearm }, { file })
      const status = t.enqueued ? 'MERGED' : 'FAILED'
      const line = `merge-train: ${status} ${branch}`
      return t.enqueued
        ? { exit: 0, status, line }
        : { exit: 1, status, line, summary: flakeSummary }
    }
    const said: string[] = []
    const out = await dag.repairMergeFailedRow(
      { stream: 's', branch: 'agents/s', model: 'opus', ...bounce },
      {
        plan: {
          repoRoot: repo,
          baseSha: main,
          mergeLock: join(root, 'lock'),
          timeoutSec: null,
          pool: 'local',
          jobs: [{ stream: 's', local: { worktree: wt } }],
        },
        attempts: 2,
        env: {
          ...process.env,
          KOVO_TMPDIR: join(root, 'kt'),
          KOVO_POOL_OFF: '1',
          KOVO_GATE_STATE_DIR: join(root, 'gate'),
        },
        say: (l: string) => said.push(l),
        git: results.defaultGit,
        mergeTrain: {
          enqueue: async () => assert.fail('a repair re-merge never makes a first enqueue'),
          remerge: enqueue(MAIN_MOVED_REARM),
          flakeRetry: enqueue(FLAKE_RETRY_REARM),
        },
        dispatchRepair: async () => assert.fail('an unrelated flake never dispatches a worker'),
      },
    )

    assert.deepEqual(rearms, [FLAKE_RETRY_REARM])
    const entry = readQueue(file).entries.find(e => e.branch === 'agents/s') as Rec
    assert.equal(entry.sha, head)
    assert.equal(entry.state, 'queued')
    assert.equal(entry.flakeRearmSha, head)
    assert.equal(git(repo, 'rev-parse', 'main'), main, 'main never moved')
    assert.equal(out.exit, 0)
    assert.ok(said.includes(`[kovo-dispatch] AUTO_REPAIR_REMERGE_FLAKE job=s files=${FLAKY}`))
  })
})
