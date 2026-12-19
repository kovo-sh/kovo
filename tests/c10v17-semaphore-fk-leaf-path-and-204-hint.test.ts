/**
 * Rung-1 guard (<5s, $0, no network) for the `secondary_fk_write` leaf binding:
 *   - `fkLeafPath` is ONE settlement param: `--args`, `kovo.bind({ params })` and the top-level `kovo.bind` spelling
 *     all resolve into the secondary-FK settlement plan (past `missing_fk_leaf_path`);
 *   - conflicting `fkLeafPath` values (bind vs `--args`, top-level vs `params`) and a malformed `--args` value fail
 *     closed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  applyProveBindCall,
  newProveRoundBindings,
  secondaryFkBindingsOf,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { planSecondaryFkSettlement } from '../src/server/verify/coding-prove/prove-secondary-fk-settlement.ts'
import { hopCustody } from './helpers/prior-grant-custody.ts'

const resolvedLeaf = (cliArgs: Record<string, unknown>, bind?: Record<string, unknown>) => {
  const bindings = newProveRoundBindings(cliArgs)
  if (bind !== undefined) applyProveBindCall(bindings, [], bind)
  return secondaryFkBindingsOf(bindings)
}

/** The plan the settlement builds from the resolved bindings (an empty round: no probe recorded yet). */
const planReasonOf = (fk: ReturnType<typeof secondaryFkBindingsOf>): string => {
  if (fk.kind === 'rejected') return fk.reasonCode
  const plan = planSecondaryFkSettlement({
    exchanges: [],
    canaries: [],
    ...fk,
    credentialCustodyOf: hopCustody,
  })
  return 'probe' in plan ? 'planned' : plan.reasonCode
}

describe('fkLeafPath resolves from every spelling into the secondary-FK settlement', () => {
  for (const [label, cli, bind] of [
    ['--args', { fkLeafPath: '/inventory_id' }, undefined],
    ['kovo.bind params', {}, { params: { fkLeafPath: '/inventory_id' } }],
    ['kovo.bind top-level', {}, { fkLeafPath: 'inventory_id' }],
    ['agreeing --args + bind', { fkLeafPath: '/inventory_id' }, { fkLeafPath: ['inventory_id'] }],
  ] as const) {
    it(label, () => {
      const fk = resolvedLeaf(cli, bind)
      assert.equal(fk.kind, 'resolved')
      assert.deepEqual(fk.kind === 'resolved' ? fk.fkLeafPath : null, ['inventory_id'])
      assert.equal(planReasonOf(fk), 'missing_cross_tenant_probe')
    })
  }

  it('no fkLeafPath anywhere keeps the missing_fk_leaf_path reject', () => {
    assert.equal(planReasonOf(resolvedLeaf({})), 'missing_fk_leaf_path')
  })
})

describe('conflicting or malformed fkLeafPath fails closed', () => {
  it('kovo.bind fkLeafPath disagreeing with --args throws at bind time', () => {
    assert.throws(
      () => resolvedLeaf({ fkLeafPath: '/inventory_id' }, { fkLeafPath: '/owner_id' }),
      (err: Error) =>
        err instanceof ProveSandboxApiMisuseError &&
        /conflicts with --args fkLeafPath/.test(err.message),
    )
  })

  it('top-level fkLeafPath disagreeing with params.fkLeafPath throws', () => {
    assert.throws(
      () => resolvedLeaf({}, { fkLeafPath: '/a', params: { fkLeafPath: '/b' } }),
      ProveSandboxApiMisuseError,
    )
  })

  it('a second kovo.bind with another fkLeafPath conflicts with the earlier binding', () => {
    const bindings = newProveRoundBindings({})
    applyProveBindCall(bindings, [], { fkLeafPath: '/a' })
    assert.throws(
      () => applyProveBindCall(bindings, [], { fkLeafPath: '/b' }),
      ProveSandboxApiMisuseError,
    )
  })

  it('a malformed --args fkLeafPath is a settlement rejection, never a silent drop', () => {
    const fk = resolvedLeaf({ fkLeafPath: 7 })
    assert.equal(fk.kind, 'rejected')
    assert.ok(fk.kind === 'rejected' && fk.hint.startsWith('--args fkLeafPath'), JSON.stringify(fk))
  })
})
