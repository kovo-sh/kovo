/**
 * A group stacked on a running head: an unreviewed kernel branch in it leaves and the others land on the group's own gate.
 * Before that gate it waits for the review of such a branch. Once the head cannot carry the group any more nobody needs the
 * answer: the review is stopped and the train goes on at once.
 */
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import {
  docs,
  LATE,
  type Branch,
  type Rig,
  REST1,
  REST2,
  REVIEWED,
  rig,
  UNREVIEWED,
} from './helpers/merge-member-reviews-rig.ts'

/** REST1 heads the train; `stacked` gates on its tip once REST1's own gate is green, before REST1 lands. */
async function stackedOnHead(r: Rig, stacked: readonly Branch[], io: object = {}) {
  const queueStacked = r.prepare(...stacked)
  r.prepare(REST1)()
  const { promise: ended, resolve: end } = Promise.withResolvers<void>()
  await r.train(
    ({ priorityLane, branches, onStarted }) => {
      if (priorityLane !== 'landing') setImmediate(end) // once the train has seen the gate end
      else if (branches.join() === REST1.name) queueStacked()
      onStarted?.()
      return { ok: true }
    },
    {
      landingChecks: async ({ refs }: { refs: readonly string[] }) => {
        if (refs.join() === REST1.name) await ended
        return { ok: true, reason: '' }
      },
      speculative: io,
    },
  )
}

test('a stacked group that is the head when main moves once more: the same one is blocked', async t => {
  const r = rig(t)
  let moved = false
  /** The train asks for a tip's tree when it takes the group's own gate result: main moves right then. */
  const treeOf = (_repo: string, sha: string) => {
    const landed = r.git('log', '--format=%s', 'main').split('\n').includes(REST1.message)
    if (landed && !moved) {
      moved = true
      r.promoteVia()
    }
    return r.git('rev-parse', `${sha}^{tree}`)
  }
  await stackedOnHead(r, [LATE, REVIEWED], { treeOf })
  const both = `${LATE.name},${REVIEWED.name}`
  assert.deepEqual(
    r.gated,
    [REST1.name, both, both, REVIEWED.name].map((g, i) =>
      i === 1 ? `speculative:${g}` : `landing:${g}`,
    ),
    r.seen(),
  )
  r.assertOnlyLeaves(LATE, [REST1, REVIEWED])
})

test('a group gated ahead of time leaves the unreviewed branch out, so its gate counts for the others', async t => {
  const r = rig(t)
  await stackedOnHead(r, [UNREVIEWED, REVIEWED, REST2])
  assert.deepEqual(
    r.gated,
    [`landing:${REST1.name}`, `speculative:${REVIEWED.name},${REST2.name}`],
    r.seen(),
  )
  r.assertOnlyLeaves(UNREVIEWED, [REST1, REVIEWED, REST2])
})

const P0 = { priority: 'critical', criticalReason: 'p0' } // stacks on a running head, never joins its retest
const CRITICAL = { priority: 'critical', criticalReason: 'main-red' }
for (const [what, heads, ticket] of [
  ['the retest of a red head', [docs('kept'), docs('bad')], P0],
  ['the end of a red head', [docs('bad')], P0],
  ['the end of a red head, in the critical lane', [docs('bad')], CRITICAL],
  ['a head whose gate threw', [docs('bad')], P0],
] as const)
  test(`${what} never waits for the review of a branch stacked behind it: that one is stopped`, async t => {
    const r = rig(t)
    const BAD = heads.at(-1)!
    r.prepare(...heads)()
    const queueStacked = r.prepare({ ...UNREVIEWED, ticket })
    const logPath = join(r.state, 'red.log')
    writeFileSync(logPath, 'FAIL docs/bad.txt\n  AssertionError: expected 1 got 2\n')
    const verdict = {
      branch: BAD.name,
      verdict: 'culprit',
      confidence: 'high',
      evidence: 'bad.txt',
    }
    const asked = Promise.withResolvers<void>()
    const ends: string[] = []
    const throws = what.endsWith('threw')
    const run = r.train(
      async ({ branches, onStarted }) => {
        onStarted?.()
        if (r.gated.length === 1) {
          queueStacked()
          await asked.promise
          if (throws) throw new Error('the gate broke')
        }
        if (!branches.includes(BAD.name)) ends.push('retested')
        return { ok: !branches.includes(BAD.name), logPath }
      },
      {
        smartTriageModel: async () => ({ ok: true, text: JSON.stringify({ members: [verdict] }) }),
        // The pool has no room for the checker of the stacked branch, until long after the train should be done.
        kernelReview: async (q: { branch: string; stop: AbortSignal | null }) => {
          if (q.branch !== UNREVIEWED.name || ends.length) return r.kernelReview(q)
          asked.resolve()
          const stopped = new Promise(res => q.stop?.addEventListener('abort', res))
          const late = delay(5_000, 'late', { ref: false })
          ends.push((await Promise.race([stopped, late])) === 'late' ? 'answered' : 'stopped')
          q.stop?.throwIfAborted()
          return r.kernelReview(q)
        },
      },
    )
    await (throws ? assert.rejects(run, /the gate broke/) : run)
    assert.deepEqual(ends, heads.length > 1 ? ['stopped', 'retested'] : ['stopped'], r.seen())
    if (!throws) assert.equal(r.rows.get(BAD.name)?.status, 'GATE_FAILED', r.seen())
    if (ticket === CRITICAL)
      assert.equal(r.rows.get(UNREVIEWED.name)?.status, 'BLOCKED_KERNEL_REVIEW', r.seen())
  })
