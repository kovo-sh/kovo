/**
 * pmr-ec4fb24058b1 (<5s, no Chromium): the clickjacking kernel binds the state change to the framed click only through
 * "exactly one input in the BrowserContext". The CDP witness records just the clicks it dispatched on the root page, so
 * a popup's Playwright click (or any other input verb) must still raise the count the host hands the kernel: the
 * assembly reads the context's host-counted `dispatchedInputs()`, never only `witness.dispatchedClicks().length`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  judgeCrossSiteClickjacking,
  type CrossSiteClickjackingRecord,
} from '../src/server/verify/coding-prove/prove-cross-site-clickjacking.ts'
import { record } from './helpers/clickjacking-record.ts'

const judged = (r: CrossSiteClickjackingRecord) =>
  judgeCrossSiteClickjacking(r, evaluate => evaluate())

describe('cross-site clickjacking: the kernel click count covers every input of the context', () => {
  it('confirms when the witnessed framed click is the only input in each context (clean twin)', () => {
    const j = judged(record(1, 1))
    assert.equal(j.confirmed, true, j.reason)
    assert.equal(j.reasonCode, 'confirmed')
  })

  it('rejects when a popup (or any other input verb) dispatched input the witness did not count', () => {
    const j = judged(record(2, 1))
    assert.equal(j.confirmed, false)
    assert.equal(j.reasonCode, 'clickjacking_click_count')
  })

  it('rejects when the twin context dispatched extra uncounted input', () => {
    const j = judged(record(1, 3))
    assert.equal(j.confirmed, false)
    assert.equal(j.reasonCode, 'clickjacking_unauth_twin_invalid')
    assert.match(j.reason, /exactly one click/)
  })
  it('rejects a control the host could not read, and says so instead of only "opacity 0"', () => {
    for (const why of ['node_not_in_tree', 'style_unreadable'] as const) {
      const j = judged(record(1, 1, 'none', { kind: 'unreadable', why }))
      assert.deepEqual([j.confirmed, j.reasonCode], [false, 'clickjacking_control_invisible'])
      assert.match(j.reason, new RegExp(`could not read the control's rendering: ${why}`))
    }
    const hidden = judged(record(1, 1, 'none', { kind: 'computed', opacity: 0 }))
    assert.equal(hidden.reasonCode, 'clickjacking_control_invisible')
    assert.doesNotMatch(hidden.reason, /could not read/)
  })
  it('rejects a framed document that was answered 200 but that Chromium never displayed (0 FP)', () => {
    const victim = judged(record(1, 1, 'victim'))
    assert.equal(victim.confirmed, false)
    assert.equal(victim.reasonCode, 'clickjacking_framed_document_unsealed')
    const twin = judged(record(1, 1, 'twin'))
    assert.equal(twin.confirmed, false)
    assert.equal(twin.reasonCode, 'clickjacking_unauth_twin_invalid')
  })
})
