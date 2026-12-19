/**
 * Orphan sweep, cutover-shaped stream with an empty branch diff: a REVERTED_RED ticket reopened at a head already in
 * main's history has no `main...sha` diff, so no branch-path Deliverable Check can be built. That is deterministic:
 * the sweep escalates `empty_branch_diff` once (ticket + --status ledger) and never re-marks / re-fails it every tick.
 * Control: a transiently unreadable diff stays a retryable ORPHAN_REPAIR_FAILED.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { DispatchLaunch } from '../scripts/lib/merge-train-orphan-dispatch.mts'
import { sweepOrphanRepairs } from '../scripts/lib/merge-train-orphan-sweep.mts'

const q = await import(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href)
const STREAM = 'app-cutover-landed-r2'
const BRANCH = `agents/${STREAM}`

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-orphan-empty-diff-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const file = join(state, 'merge-train-queue.json')
  const env: Record<string, string | undefined> = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_DIR|GIT_INDEX)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Empty diff fixture',
    GIT_AUTHOR_EMAIL: 'empty@example.test',
    GIT_COMMITTER_NAME: 'Empty diff fixture',
    GIT_COMMITTER_EMAIL: 'empty@example.test',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', env }).trim()
  mkdirSync(join(repo, 'src'), { recursive: true })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'src/keep.ts'), 'export const keep = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', BRANCH)
  writeFileSync(join(repo, 'src/new.ts'), 'export const next = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'cutover')
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--ff-only', BRANCH) // landed: the head is in main's history (then reverted off red main)
  const lease = { kind: 'owner', globs: ['src/**'], allowLedgers: false }
  q.enqueueBranch({ branch: BRANCH, sha, stream: STREAM, lease }, { file, env })
  q.markFailed(BRANCH, sha, { file, status: 'REVERTED_RED', reason: 'reverted', mainSha: sha })

  const launches: DispatchLaunch[] = []
  const says: string[] = []
  const sweep = () =>
    sweepOrphanRepairs({
      repo,
      intervalMs: 0,
      env,
      file,
      say: l => says.push(l),
      processTable: () => [],
      acquireClaim: () => ({ release: () => {} }),
      kernelDiff: () => [],
      spawnDispatch: launch => (launches.push(launch), 9000 + launches.length),
    })
  const ticket = () =>
    q.readQueue(file).entries.find((e: { branch: string }) => e.branch === BRANCH)
  return { repo, sweep, launches, says, ticket, sha }
}

test('an empty-diff cutover ticket escalates empty_branch_diff once and is never re-tried', t => {
  const f = fixture(t)
  assert.deepEqual(f.sweep(), [])
  assert.deepEqual(f.sweep(), [])
  assert.deepEqual(f.sweep(), [])
  assert.equal(f.launches.length, 0)
  const escalated = f.says.filter(l => l.includes('ORPHAN_REPAIR_ESCALATED'))
  assert.equal(escalated.length, 1, f.says.join('\n'))
  assert.match(escalated[0], /reason=empty_branch_diff/)
  assert.ok(!f.says.some(l => l.includes('ORPHAN_REPAIR_FAILED')), f.says.join('\n'))
  const e = f.ticket()
  assert.equal(e.orphanRepairEscalation?.sha, f.sha)
  assert.equal(e.orphanRepairEscalation?.reason, 'empty_branch_diff')
  assert.equal(e.orphanRepairPendingSha, undefined)
})

test('control: an unreadable branch diff stays a retryable ORPHAN_REPAIR_FAILED', t => {
  const f = fixture(t)
  rmSync(join(f.repo, '.git', 'refs', 'heads', 'main'), { force: true }) // refs/heads/main unresolvable
  rmSync(join(f.repo, '.git', 'packed-refs'), { force: true })
  assert.deepEqual(f.sweep(), [])
  const failed = f.says.filter(l => l.includes('ORPHAN_REPAIR_FAILED'))
  assert.ok(failed.length >= 1, f.says.join('\n'))
  assert.ok(
    failed.some(l => l.includes('branch diff unreadable')),
    f.says.join('\n'),
  )
  const e = f.ticket()
  assert.equal(e.orphanRepairEscalation, undefined)
  assert.equal(e.orphanRepairPendingSha, undefined)
})
