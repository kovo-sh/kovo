/**
 * `merge-train-queue.mjs enqueue` on a kernel branch (merge-train-enqueue-kernel-lane.mts): it enqueues only with its
 * pre-landing review and stamps nothing. Every case spawns the real CLI and checker on a hermetic repo; the reviewed,
 * unreviewed, stamped, equivalent-only and non-kernel branches are in tests/kernel-review-first-{gate,enqueue}.test.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  BRANCH,
  kernelRepo,
  ORACLE,
  oracle,
  REPO_ROOT,
} from './helpers/kernel-review-first-repo.ts'

const unreviewed = (t: Parameters<typeof kernelRepo>[0]) => {
  const s = kernelRepo(t)
  s.write(ORACLE, oracle(`  if (t.status === 204) return false\n`))
  s.commit('feat')
  return s
}

test('an unreviewed kernel branch is refused, its ref untouched and the scratch worktree removed', t => {
  const s = unreviewed(t)
  const head = s.tip()
  const q = s.enqueue()
  assert.equal(q.status, 1, q.stderr)
  assert.match(q.stderr, /KERNEL_REVIEW_ENQUEUE_REFUSED .*retryable=0 \S/)
  assert.equal(q.ticket, undefined)
  assert.equal(s.tip(), head, 'nothing is stamped')
  assert.equal(s.git('worktree', 'list').split('\n').length, 1)
})

test('a range git cannot read is a retryable refusal, never a pass', t => {
  const s = unreviewed(t)
  s.git('branch', '-m', 'main', 'trunk')
  const q = s.enqueue()
  assert.equal(q.status, 75, q.stderr)
  assert.match(q.stderr, /KERNEL_REVIEW_ENQUEUE_REFUSED .*retryable=1/)
  assert.equal(q.ticket, undefined)
})

test('the retired --kernel-post-review flag is an unknown flag', t => {
  const s = unreviewed(t)
  const cli = join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs')
  const args = [cli, 'enqueue', '--branch', BRANCH, '--kernel-post-review', '--repo', s.repo]
  const r = spawnSync(process.execPath, args, { cwd: s.repo, env: s.env, encoding: 'utf8' })
  assert.equal(r.status, 2)
  assert.match(r.stderr, /unknown flag: --kernel-post-review/)
})
