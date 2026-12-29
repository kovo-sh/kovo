/**
 * The unauthenticated framed-click twin must run on the owner's pre-state (@kernel). A public "make public" toggle is
 * idempotent: clicked signed out while the record is already public it changes nothing, so its equal before / after
 * digests say nothing about who may make the change. When the script then resets the record to private between the
 * control and probe blocks, the owner's framed click does change it, and the finding would be false: a signed-out
 * visitor can make the same change. `browser_csrf` and `browser_cswsh` already refuse a twin on another pre-state.
 *
 * Pure kernel over a corpus pin; the live round is `browser-clickjacking-twin-pre-state-chromium.test.ts`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  evaluateBrowserClickjacking,
  type BrowserClickjackingInput,
  type ProtectedStateReadback,
} from '../src/server/kernel/oracles/browser-clickjacking.ts'

function confirmingPin(): BrowserClickjackingInput {
  const file = new URL(
    './parity/corpus/cso-w1-clickjacking-framed-click-matrix-fp.json',
    import.meta.url,
  )
  const corpus = JSON.parse(readFileSync(file, 'utf8')) as {
    browserClickjackingPins: { id: string; input: BrowserClickjackingInput }[]
  }
  const pin = corpus.browserClickjackingPins.find(p => p.id === 'cj-tp-unprotected-framed-click')
  assert.ok(pin, 'the confirming corpus pin exists')
  return pin.input
}

describe('browser_clickjacking kernel: the twin is bound to the owner pre-state (@kernel)', () => {
  test('clean positive: a twin on the owner pre-state that changes nothing confirms', () => {
    const input = confirmingPin()
    assert.equal(
      input.unauthFramedTwin?.beforeReadback.stateDigest,
      input.beforeReadback.stateDigest,
    )
    const verdict = evaluateBrowserClickjacking(input)
    assert.equal(verdict.confirmed, true, verdict.reason)
  })

  test('a twin that re-applied the already-set value never confirms', () => {
    const input = confirmingPin()
    const twin = input.unauthFramedTwin
    assert.ok(twin)
    const alreadySet = (r: ProtectedStateReadback): ProtectedStateReadback => ({
      ...r,
      stateDigest: input.afterReadback.stateDigest,
    })
    const verdict = evaluateBrowserClickjacking({
      ...input,
      unauthFramedTwin: {
        ...twin,
        beforeReadback: alreadySet(twin.beforeReadback),
        afterReadback: alreadySet(twin.afterReadback),
      },
    })
    assert.equal(verdict.confirmed, false, 'the twin ran on a different pre-state than the owner')
    assert.equal(verdict.reasonCode, 'clickjacking_unauth_twin_invalid')
  })
})
