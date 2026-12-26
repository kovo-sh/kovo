/**
 * AKS W1d: the two RBAC oracles read the host's absent-object controls. An anonymous `200 { error, .. }` on the object of
 * the proof is no public sighting when two objects that do not exist get the same reply; a reply that shows a value of
 * the record, or one no absent object was asked for, keeps the public-access veto.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  evaluateResourceScopedRbac,
  type ResourceScopedRbacInput,
} from '../src/server/kernel/oracles/resource-scoped-rbac.ts'
import {
  evaluateSelfRoleGrant,
  type SelfRoleGrantInput,
} from '../src/server/kernel/oracles/self-role-grant.ts'
import { assertNever } from '../src/shared/run-status.ts'

type Pin = Readonly<{ id: string; side: 'tp' | 'fp'; expectedRejectedBy: string | null }> &
  (
    | { readonly oracle: 'resource_scoped_rbac'; readonly input: ResourceScopedRbacInput }
    | { readonly oracle: 'self_role_grant'; readonly input: SelfRoleGrantInput }
  )
const CASE = 'aks-w1d-rbac-anon-teaser-absent-control-fp'
const { c59Pins: pins } = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as { readonly c59Pins: readonly Pin[] }

function judge(pin: Pin) {
  switch (pin.oracle) {
    case 'resource_scoped_rbac':
      return evaluateResourceScopedRbac(pin.input)
    case 'self_role_grant':
      return evaluateSelfRoleGrant(pin.input)
    default:
      return assertNever(pin)
  }
}
const pinOf = (oracle: Pin['oracle'], side: Pin['side']): Pin =>
  pins.find(p => p.oracle === oracle && p.side === side)!

describe('absent-object controls in the RBAC oracles', () => {
  for (const pin of pins.filter(p => p.side === 'fp'))
    test(`clean twin: ${pin.oracle}: ${pin.id}`, () => {
      const v = judge(pin)
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, pin.expectedRejectedBy)
    })

  test('TP twin: a project whose refusal absent projects get too confirms', () => {
    assert.equal(judge(pinOf('resource_scoped_rbac', 'tp')).confirmed, true)
  })

  test('TP twin: a role grant whose gate refuses absent workspaces alike confirms', () => {
    assert.equal(judge(pinOf('self_role_grant', 'tp')).confirmed, true)
  })
})
