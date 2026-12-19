/**
 * c60-4dbb02aa5b (R3-05) auth state machine through the canonical refusal reading: a `200` GraphQL mutation whose
 * refused root carries a typed FORBIDDEN error while a sibling root committed is neither a denied negative control nor
 * an in-window act that did not land; every-root-refused twins still confirm.
 * Rejecting FP corpus pin: `tests/parity/corpus/c60-refusal-auth-state-machine-graphql-partial-commit-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { buildEvidenceFactGraph, type RawFactExchangeInput } from '../src/server/kernel/index.ts'
import {
  type AuthStateMachineClaim,
  evaluateAuthStateMachineOracle,
} from '../src/server/kernel/oracles/auth-state-machine.ts'

interface PinCase {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly claim: AuthStateMachineClaim
}
const CASE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/c60-refusal-auth-state-machine-graphql-partial-commit-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly canonicalRefusalPins: readonly PinCase[]
}
const verdict = (c: PinCase) =>
  evaluateAuthStateMachineOracle({
    graph: buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: [] }),
    claim: c.claim,
  })

test('@kernel c60 corpus: GraphQL partial-data arms reject, every-root-refused twins confirm', () => {
  assert.equal(CASE.side, 'fp')
  assert.equal(CASE.expected.confirmed, false)
  const pins = CASE.canonicalRefusalPins
  assert.ok(pins.some(c => c.expected.confirmed) && pins.some(c => !c.expected.confirmed))
  for (const c of pins) {
    const res = verdict(c)
    assert.equal(res.confirmed, c.expected.confirmed, `${c.id}: ${res.rejectedBy} ${res.reason}`)
    if (c.expected.rejectedBy) assert.equal(res.rejectedBy, c.expected.rejectedBy, c.id)
  }
})

test('@kernel c60 FP: a committed sibling root never makes the control a denial', () => {
  const c = CASE.canonicalRefusalPins.find(
    p => p.id === 'graphql-control-partial-sibling-committed',
  )!
  assert.equal(verdict(c).rejectedBy, 'control_not_denied')
})

test('@kernel c60 FP: an in-window partial-data mutation confounds the custody window', () => {
  const c = CASE.canonicalRefusalPins.find(
    p => p.id === 'graphql-in-window-partial-sibling-committed',
  )!
  assert.equal(verdict(c).rejectedBy, 'confounding_transition_in_window')
})
