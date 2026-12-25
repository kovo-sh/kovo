/**
 * QA bug hunt 6552abd0b #4: merge-batch's batch preflight merge (`preflightMergeStep`) must keep a faulted git merge
 * and a faulted generated-JSON resolution (`ManifestRegenOutcome` infra_fault) apart from the conflict verdict:
 * only `git merge` exit 1 resolved to a `violation` is CONFLICT_DEFERRED; the rest re-queue as infra faults. Real
 * git in a temp repo; the `merge` fault comes from a PATH shim.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { preflightMergeStep } from '../scripts/lib/merge-batch-git-verdict.mts'
import type { ManifestRegenOutcome } from '../scripts/lib/merge-train-manifest-conflict.mts'
import { gitFaultRepo } from './helpers/git-fault-shim.ts'

const never = (): ManifestRegenOutcome => assert.fail('resolve must not run')

function step(t: Parameters<typeof gitFaultRepo>[0], conflict: boolean, resolve = never) {
  const f = gitFaultRepo(t, { conflict })
  const base = f.sha('main')
  const run = () =>
    preflightMergeStep({
      worktree: f.repo,
      base,
      branch: { name: 'agents/feature', sha: f.sha('feature') },
      depsSource: f.repo,
      env: {},
      resolve,
    })
  return { f, base, run }
}

test('a killed git merge is a crash fault and the worktree is reset to base', async t => {
  const { f, base, run } = step(t, false)
  f.shim('merge', 'kill')
  const pm = await run()
  assert.equal(pm.kind, 'fault')
  assert.equal(pm.kind === 'fault' && pm.fault, 'crash')
  assert.equal(f.sha('HEAD'), base)
})

test('a git merge exiting outside {0, 1} is a no_verdict fault, never CONFLICT_DEFERRED', async t => {
  const { f, run } = step(t, false)
  f.shim('merge', 128)
  const pm = await run()
  assert.equal(pm.kind === 'fault' && pm.fault, 'no_verdict')
})

test('a conflict whose resolution faulted stays an infra fault (rr.outcome is read)', async t => {
  const faulted: ManifestRegenOutcome = {
    ok: false,
    reason: 'regen timed out',
    outcome: { kind: 'infra_fault', fault: 'timeout', detail: 'regen timed out' },
  }
  const { f, base, run } = step(t, true, () => faulted)
  assert.deepEqual(await run(), { kind: 'fault', fault: 'timeout', detail: 'regen timed out' })
  assert.equal(f.sha('HEAD'), base)
})

test('a conflict the resolution rejects is the conflict verdict', async t => {
  const rejected: ManifestRegenOutcome = {
    ok: false,
    reason: 'conflicts beyond the generated-JSON registry: a.txt',
    outcome: { kind: 'violation', note: 'conflicts beyond the generated-JSON registry: a.txt' },
  }
  const { run } = step(t, true, () => rejected)
  assert.deepEqual(await run(), { kind: 'conflict', reason: rejected.reason })
})

test('a clean merge is merged without resolving', async t => {
  const { run } = step(t, false)
  assert.deepEqual(await run(), { kind: 'merged' })
})
