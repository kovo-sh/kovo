/**
 * R3-05 overlap contract for the kovo-dispatch job-done hook with scripted review and pre-enqueue checks: on an
 * auto-merge implement job with a review chain, the review and the pre-enqueue check start together (after the
 * pre-gate oxfmt) and the branch is enqueued ONLY when both pass on the same head. A reviewer-attested new head
 * re-runs only the pre-enqueue check on that head; any other head movement discards both results and re-runs them
 * serially. Real child-process checks: `tests/kovo-dispatch-kernel-review-overlap.test.ts`; shared harness:
 * `tests/helpers/slow-split-kernel-review-overlap.ts`.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import {
  at,
  BRANCH,
  jobDone,
  PASS,
  setup,
  TSC_FAIL,
} from './helpers/slow-split-kernel-review-overlap.ts'

describe('kovo-dispatch R3-05: kernel review overlaps the pre-enqueue check', () => {
  test('both pass -> started together after oxfmt, enqueued exactly once, overlap logged', async t => {
    const s = setup(t)
    const h = await jobDone(t, s, {
      review: async () => (await delay(80), { ok: true }),
      pre: async () => (await delay(50), PASS),
    })
    assert.equal(h.result.exit, 0, h.log)
    assert.equal(h.merges, 1, h.events.join(','))
    assert.equal(h.events[0], 'oxfmt')
    const firstEnd = Math.min(at(h.events, 'review:end:1'), at(h.events, 'pre:end:1'))
    assert.ok(at(h.events, 'review:start:1') < firstEnd && at(h.events, 'pre:start:1') < firstEnd)
    assert.ok(at(h.events, 'merge') > at(h.events, 'review:end:1'))
    const m = h.log.match(
      /KERNEL_REVIEW_OVERLAP job=feat review_ms=(\d+) pre_enqueue_ms=(\d+) saved_ms=(\d+)/,
    )
    assert.ok(m, h.log)
    assert.ok(Number(m[3]) >= 30, `saved_ms=${m[3]} (pre ran inside the review window)`)
    assert.doesNotMatch(h.log, /_RERUN/)
  })

  test('review fails + pre-enqueue passes -> no enqueue, review detail', async t => {
    const h = await jobDone(t, setup(t), {
      review: () => ({ ok: false, detail: 'kernel-review-failed' }),
      pre: () => PASS,
    })
    assert.deepEqual(
      [h.result.exit, h.result.detail, h.result.merge, h.merges],
      [1, 'kernel-review-failed', null, 0],
    )
  })

  test('review passes + pre-enqueue fails -> no enqueue, merge-failed row for --auto-repair', async t => {
    const h = await jobDone(t, setup(t), { review: () => ({ ok: true }), pre: () => TSC_FAIL })
    assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'merge-failed', 0])
    assert.equal(h.result.merge.exit, 1)
    assert.match(h.result.merge.line, /pre-enqueue: FAIL reason=tsc/)
    assert.match(h.result.merge.summary, /FAILED_PHASES=typecheck/)
  })

  test('both fail -> no enqueue; the kernel review detail wins, the pre-enqueue failure is still reported', async t => {
    const h = await jobDone(t, setup(t), {
      review: () => ({ ok: false, detail: 'kernel-review-failed' }),
      pre: () => TSC_FAIL,
    })
    assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'kernel-review-failed', 0])
    assert.match(h.result.merge.line, /pre-enqueue: FAIL reason=tsc/)
  })

  test('reviewer commits a new head -> pre-enqueue re-runs on that head before the single enqueue', async t => {
    const s = setup(t)
    const head0 = s.git('rev-parse', 'HEAD')
    let reviewed = ''
    const h = await jobDone(t, s, {
      review: async () => {
        await delay(40)
        reviewed = s.commit('review: pin fp case\n\nReviewed-by: claude-opus-5-5 fp-case')
        return { ok: true, head: reviewed }
      },
      pre: async () => (await delay(10), PASS),
    })
    assert.equal(h.result.exit, 0, h.log)
    assert.equal(h.reviews(), 1, 'the review is not repeated')
    assert.deepEqual(h.preHeads, [head0, reviewed])
    assert.ok(at(h.events, 'pre:start:2') > at(h.events, 'review:end:1'))
    assert.ok(at(h.events, 'merge') > at(h.events, 'pre:end:2'))
    assert.equal(h.merges, 1)
    assert.match(h.log, /KERNEL_REVIEW_OVERLAP_RERUN job=feat mode=pre-enqueue review_head=/)
  })

  test('a re-run pre-enqueue failure on the reviewer head blocks the enqueue', async t => {
    const s = setup(t)
    const h = await jobDone(t, s, {
      review: () => ({ ok: true, head: s.commit('review: fix') }),
      pre: n => (n === 1 ? PASS : TSC_FAIL),
    })
    assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'merge-failed', 0])
  })

  test('head moves mid-flight without a review attestation -> both discarded, serial re-run', async t => {
    const s = setup(t)
    let moved = ''
    const h = await jobDone(t, s, {
      review: async n => (n === 1 ? (await delay(60), { ok: true }) : { ok: true }),
      pre: async n => {
        if (n === 1) moved = s.commit('foreign: head moved under the checks')
        return PASS
      },
    })
    assert.equal(h.result.exit, 0, h.log)
    assert.equal(h.reviews(), 2, 'review re-runs serially')
    assert.ok(at(h.events, 'review:start:2') > at(h.events, 'pre:end:1'))
    assert.ok(
      at(h.events, 'pre:start:2') > at(h.events, 'review:end:2'),
      'serial: pre after review',
    )
    assert.equal(h.preHeads[1], moved)
    assert.equal(h.merges, 1)
    assert.match(h.log, /KERNEL_REVIEW_OVERLAP_RERUN job=feat mode=serial/)
  })

  test('a serial re-run review failure never enqueues', async t => {
    const s = setup(t)
    const h = await jobDone(t, s, {
      review: n => (n === 1 ? { ok: true } : { ok: false, detail: 'kernel-review-failed' }),
      pre: n => (n === 1 && s.commit('foreign'), PASS),
    })
    assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'kernel-review-failed', 0])
  })

  test('serial re-run: a head that moves again after the serial review fails closed, never enqueues', async t => {
    const s = setup(t)
    const h = await jobDone(t, s, {
      // The serial review passes but a foreign commit lands before the serial check (no review attestation).
      review: n => (n === 2 && s.commit('foreign: second move'), { ok: true }),
      pre: n => (n === 1 && s.commit('foreign: first move'), PASS),
    })
    assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'kernel-review-failed', 0])
    assert.equal(h.preHeads.length, 1, 'no serial check runs on an unreviewed head')
    assert.match(h.log, /KERNEL_REVIEW_OVERLAP_HEAD_MOVED job=feat review /)
  })

  test('serial re-run: a head that moves during the serial check fails closed, never enqueues', async t => {
    const s = setup(t)
    const h = await jobDone(t, s, {
      review: () => ({ ok: true }),
      pre: n => (s.commit(`foreign: move ${n}`), PASS),
    })
    assert.deepEqual([h.result.exit, h.result.detail, h.merges], [1, 'kernel-review-failed', 0])
    assert.equal(h.reviews(), 2)
    assert.match(h.log, /KERNEL_REVIEW_OVERLAP_HEAD_MOVED job=feat pre-enqueue /)
  })

  test("serial re-run: the serial reviewer's own commit is checked on its head, then enqueued once", async t => {
    const s = setup(t)
    let reviewed = ''
    const h = await jobDone(t, s, {
      review: n => {
        if (n === 1) return { ok: true }
        reviewed = s.commit('review: pin fp case')
        return { ok: true, head: reviewed }
      },
      pre: n => (n === 1 && s.commit('foreign: first move'), PASS),
    })
    assert.equal(h.result.exit, 0, h.log)
    assert.equal(h.preHeads[1], reviewed)
    assert.equal(h.merges, 1)
  })

  test('a review-attested head that does not descend from the checked head is foreign -> serial', async t => {
    const s = setup(t)
    const h = await jobDone(t, s, {
      review: n => {
        if (n === 2) return { ok: true }
        // The branch is rewritten to a sibling commit (not a descendant) that the chain reports as its head.
        s.git('checkout', '-q', '--detach', s.base)
        const sibling = s.commit('rewritten history')
        s.git('checkout', '-q', '-B', BRANCH, sibling)
        return { ok: true, head: sibling }
      },
      pre: () => PASS,
    })
    assert.equal(h.result.exit, 0, h.log)
    assert.equal(h.reviews(), 2, 'the non-descendant head is re-reviewed serially')
    assert.match(h.log, /KERNEL_REVIEW_OVERLAP_RERUN job=feat mode=serial/)
    assert.doesNotMatch(h.log, /mode=pre-enqueue/)
  })
})
