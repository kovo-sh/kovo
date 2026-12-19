/**
 * bls-04 C-7: the merge-train kernel-review checker child is wall-clock bounded. A hung checker is SIGKILLed
 * and the review fails closed with a timeout note; an invalid operator override also fails closed.
 * Real child processes against fake checker scripts on disk.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  KERNEL_REVIEW_TIMEOUT_ENV,
  trainKernelReview,
} from '../scripts/lib/merge-train-kernel-review.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

function withEnv(t: TestContext, value: string) {
  const prev = process.env[KERNEL_REVIEW_TIMEOUT_ENV]
  process.env[KERNEL_REVIEW_TIMEOUT_ENV] = value
  t.after(() => {
    if (prev === undefined) delete process.env[KERNEL_REVIEW_TIMEOUT_ENV]
    else process.env[KERNEL_REVIEW_TIMEOUT_ENV] = prev
  })
}

function script(t: TestContext, body: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mt-kr-timeout-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const path = join(dir, 'check-kernel-review.mjs')
  writeFileSync(path, body)
  return { dir, path }
}

test('hung kernel-review checker is killed at the wall-clock cap and fails closed', t => {
  withEnv(t, '300')
  const { dir, path } = script(t, 'setInterval(() => {}, 1000)\n')
  const t0 = Date.now()
  const res = trainKernelReview({ worktree: dir, baseRef: 'HEAD~1', special: [], script: path })
  checkPerfBudget({
    file: import.meta.filename,
    name: 'kernel-review-cap',
    ms: Date.now() - t0,
    budgetMs: 4000,
  })
  assert.equal(res.ok, false)
  assert.match(res.note, /^check-kernel-review: timed out after 300ms/)
})

test('fast checker under the cap still yields its verdict', t => {
  withEnv(t, '30000')
  const verdict = { ok: true, kernelFilesTouched: [], formatEquivalentFiles: [], violations: [] }
  const { dir, path } = script(
    t,
    `process.stdout.write(${JSON.stringify(JSON.stringify(verdict))})\n`,
  )
  const res = trainKernelReview({ worktree: dir, baseRef: 'HEAD~1', special: [], script: path })
  assert.deepEqual(res, { kind: 'pass', ok: true, note: '' })
})

test('invalid timeout override fails the review closed without spawning', t => {
  withEnv(t, 'soon')
  const { dir, path } = script(t, 'process.exit(0)\n')
  const res = trainKernelReview({ worktree: dir, baseRef: 'HEAD~1', special: [], script: path })
  assert.deepEqual(res, {
    kind: 'infra_fault',
    ok: false,
    note: `check-kernel-review: ${KERNEL_REVIEW_TIMEOUT_ENV} must be a positive integer (got 'soon')`,
  })
})
