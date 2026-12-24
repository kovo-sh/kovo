/**
 * kernel-r305-qa-route-keyed-b-4de5cf6afc88-p0-ab14a5c1ba (@kernel): the pinned header-selector mass-assign FP case
 * with only the after-readback's header record removed. `readGroupBinding` (2296930260) swapped the first readback's
 * header plane into any arm recording none, so this after-readback bound to the selector-carrying before-readback and
 * `authority_twin_mass_assign` CONFIRMED (the same swap fed `readGroup`, the step-up / session-elevation feed). Every
 * arm now binds on its own recorded planes: the one-sided selector fails closed through both evaluator entry points,
 * and `readGroup` withholds the views; the clean twin (one selector on every readback) still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateAuthorityTwinMassAssign,
  evaluateProtocolStateOracle,
  type AuthorityTwinMassAssignInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import {
  readGroup,
  readGroupBinding,
  type ProtocolReadArm,
} from '../src/server/kernel/oracles/protocol-state-readback.ts'
import * as H from '../src/server/kernel/oracles/protocol-state-helpers.ts'

const CASE = 'tests/parity/corpus/r305-qa-route-keyed-after-unrecorded-header-a92afee8ae29-fp.json'
type Pin = {
  id: string
  side: 'fp' | 'tp'
  expectedRejectedBy?: string
  input: AuthorityTwinMassAssignInput
}
const pins = (JSON.parse(readFileSync(CASE, 'utf8')) as { c13Pins: Pin[] }).c13Pins
const pin = (side: Pin['side']) => pins.find(p => p.side === side)!
const readbacks = (i: AuthorityTwinMassAssignInput) =>
  [i.beforeReadback, i.cleanTwinReadback, i.afterReadback] as ProtocolReadArm[]

describe('protocol-state readback: after-arm with no header record (ab14a5c1ba, @kernel)', () => {
  it('the FP pin records no after-readback header plane while the before-readback carries the selector', () => {
    const { input } = pin('fp')
    assert.equal(input.afterReadback!.requestHeaders, undefined)
    assert.deepEqual(input.beforeReadback!.requestHeaders, { 'x-org-id': 'org-a' })
  })

  it('rejects with after_readback_echo through both evaluateAuthorityTwinMassAssign and evaluateProtocolStateOracle', () => {
    const { input, expectedRejectedBy } = pin('fp')
    assert.equal(expectedRejectedBy, 'authority_twin_mass_assign_after_readback_echo')
    for (const v of [
      evaluateAuthorityTwinMassAssign(input),
      evaluateProtocolStateOracle({ oracle: 'authority_twin_mass_assign', input }),
    ]) {
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.rejectedBy, expectedRejectedBy)
    }
  })

  it('readGroupBinding marks the group unbound and readGroup withholds its views (the step-up feed)', () => {
    const arms = readbacks(pin('fp').input)
    const targets = arms.map(a => H.targetOf(a)!)
    const origin = arms[0]!.origin
    assert.equal(readGroupBinding(arms, targets, origin, 'one_principal')?.bound, false)
    assert.equal(readGroup(arms, targets, origin, 'one_principal'), null)
  })

  it('clean twin: the same selector on every readback still binds and confirms', () => {
    const { input } = pin('tp')
    const arms = readbacks(input)
    assert.ok(
      readGroup(
        arms,
        arms.map(a => H.targetOf(a)!),
        arms[0]!.origin,
        'one_principal',
      ),
    )
    const v = evaluateProtocolStateOracle({ oracle: 'authority_twin_mass_assign', input })
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })
})
