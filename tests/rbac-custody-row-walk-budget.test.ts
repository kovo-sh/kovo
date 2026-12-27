// @kernel
/**
 * pmr-900961faee73 / pmr-b0fdd3c48020: the RBAC custody-row walks (self-set widening over same-credential reads and
 * own-row exclusion over the owner listing / page-gate readback) run over the registered bounded JSON walk. Anchors
 * nested past the retired silent depth-6 stop are seen, and a `budget_exhausted` walk fails closed (never confirms).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  KERNEL_JSON_WALK_MAX_NODES,
  leafVisitor,
  walkJsonBounded,
} from '../src/server/kernel/support/bounded-json-walk.ts'

/** Scalar padding that alone exceeds the registered node budget. */
const overBudgetPadding = (): number[] =>
  Array.from({ length: KERNEL_JSON_WALK_MAX_NODES + 1 }, (_, i) => i)
test('@kernel bounded walk: onObjectEnd fires post-order for every unpruned object, never after a stop', () => {
  const inner = { b: 1 },
    elem = { d: 2 },
    root = { a: inner, c: [elem] }
  const ended: unknown[] = []
  const walk = walkJsonBounded(
    root,
    leafVisitor(() => undefined, { onObjectEnd: o => ended.push(o) }),
  )
  assert.equal(walk.kind, 'complete')
  assert.deepEqual(ended, [inner, elem, root])
  const stoppedEnds: unknown[] = []
  const exhausted = walkJsonBounded(
    { pad: overBudgetPadding() },
    leafVisitor(() => undefined, { onObjectEnd: o => stoppedEnds.push(o) }),
  )
  assert.equal(exhausted.kind, 'budget_exhausted')
  assert.deepEqual(stoppedEnds, [])
})
