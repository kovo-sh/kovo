/**
 * `sinkHypothesisRisk` structural bands (the request-shape hint tier formerly shared with the deleted code-slice
 * allocator now lives beside its only consumer): a concrete `k=v` dispatch guard outranks a free hint, which outranks
 * no hint, and no unbound-parameter count or hop count can cross a band. Pure, < 5s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { sinkHypothesisRisk } from '../src/server/engine/swarm-blackboard.ts'
import { MAX_SINK_CALL_DEPTH } from '../src/server/run-safety-budgets.ts'

const ref = (unbound: number, hops: number, requestShapeHint?: string) => ({
  operationKey: 'http:POST /x',
  hops,
  unboundParams: Array.from({ length: unbound }, (_, i) => `p${i}`),
  ...(requestShapeHint === undefined ? {} : { requestShapeHint }),
})

describe('sinkHypothesisRisk', () => {
  it('bands by request-shape hint strength: concrete k=v guard > free hint > none', () => {
    assert.equal(Math.floor(sinkHypothesisRisk(ref(0, 0, 'action=delete'))), 2)
    assert.equal(Math.floor(sinkHypothesisRisk(ref(0, 0, 'multipart file'))), 1)
    assert.equal(Math.floor(sinkHypothesisRisk(ref(0, 0))), 0)
  })

  it('a `<expr>` placeholder value is a free hint, not a concrete guard', () => {
    assert.equal(Math.floor(sinkHypothesisRisk(ref(0, 0, 'op=<expr>'))), 1)
  })

  it('no unbound / hop count crosses a band', () => {
    const loud = sinkHypothesisRisk(ref(10_000, 0))
    const quiet = sinkHypothesisRisk(ref(0, MAX_SINK_CALL_DEPTH, 'free hint'))
    assert.ok(loud < 1 && quiet >= 1 && quiet > loud)
  })

  it('within a band, more unbound names and fewer hops rank higher', () => {
    assert.ok(sinkHypothesisRisk(ref(2, 0)) > sinkHypothesisRisk(ref(1, 0)))
    assert.ok(sinkHypothesisRisk(ref(1, 0)) > sinkHypothesisRisk(ref(1, 1)))
  })
})
