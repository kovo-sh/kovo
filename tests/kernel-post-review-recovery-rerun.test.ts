/**
 * Recovery re-dispatch (kernel-post-review-recovery-rerun.mts, wired after `dispatchKernelPostReviews` releases its
 * lock): a recovery drain that found the dispatch lock busy wrote the recovered health before trying the lock, so the
 * holder's post-release health re-read sees it and re-runs the pass for the ids it deferred from its stale snapshot.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { KernelPostReviewOutcome } from '../scripts/lib/kernel-post-merge-review.mts'
import { rerunDeferredAfterRecovery } from '../scripts/lib/kernel-post-review-recovery-rerun.mts'

const pass: KernelPostReviewOutcome[] = [
  { kind: 'dispatched', id: 'probe', base: 'a', head: 'b' },
  { kind: 'deferred_auth_outage', id: 'k1' },
  { kind: 'approved', id: 'k0' },
  { kind: 'deferred_auth_outage', id: 'k2' },
]

test('recovered after the pass: the deferred ids are re-dispatched and replace their deferrals', async () => {
  const lines: string[] = []
  let reruns = 0
  const out = await rerunDeferredAfterRecovery(pass, {
    outageNow: () => false,
    rerun: async () => {
      reruns += 1
      return [
        { kind: 'in_flight', id: 'probe' },
        { kind: 'approved', id: 'k0' },
        { kind: 'dispatched', id: 'k1', base: 'a', head: 'c' },
        { kind: 'dispatched', id: 'k2', base: 'a', head: 'd' },
      ]
    },
    say: l => lines.push(l),
  })
  assert.equal(reruns, 1)
  assert.deepEqual(out, [
    { kind: 'dispatched', id: 'probe', base: 'a', head: 'b' },
    { kind: 'approved', id: 'k0' },
    { kind: 'dispatched', id: 'k1', base: 'a', head: 'c' },
    { kind: 'dispatched', id: 'k2', base: 'a', head: 'd' },
  ])
  assert.match(lines.join('\n'), /R305_POST_MERGE_RECOVERED_REDISPATCH deferred=k1,k2/)
})

test('a re-run that is itself busy keeps the busy outcome (that holder re-checks on its own release)', async () => {
  const out = await rerunDeferredAfterRecovery(pass, {
    outageNow: () => false,
    rerun: async () => [{ kind: 'busy' }],
    say: () => {},
  })
  assert.deepEqual(
    out.map(d => d.kind),
    ['dispatched', 'approved', 'busy'],
  )
})

test('a still-open outage, or a pass with no deferrals, never re-runs', async () => {
  const rerun = async (): Promise<KernelPostReviewOutcome[]> => assert.fail('must not re-run')
  assert.deepEqual(
    await rerunDeferredAfterRecovery(pass, { outageNow: () => true, rerun, say: () => {} }),
    pass,
  )
  const none = pass.filter(d => d.kind !== 'deferred_auth_outage')
  let read = false
  const outageNow = () => ((read = true), false)
  assert.deepEqual(await rerunDeferredAfterRecovery(none, { outageNow, rerun, say: () => {} }), none)
  assert.equal(read, false, 'no deferral: health is not even re-read')
})
