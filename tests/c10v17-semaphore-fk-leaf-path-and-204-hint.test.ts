/**
 * Rung-1 guard (<5s, $0, no network) for the `secondary_fk_write` leaf binding:
 *   - `fkLeafPath` is ONE settlement param: `--args` and `kovo.probe(fn, { params })`, in every path spelling,
 *     resolve into the secondary-FK settlement plan (past `missing_fk_leaf_path`);
 *   - conflicting `fkLeafPath` values (script params vs `--args`, or vs earlier ones) and a malformed `--args` value fail
 *     closed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  newProveRoundBindings,
  normalizeConfigureInput,
  secondaryFkBindingsOf,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import {
  writeRoundParams,
  type RoundParamStore,
} from '../src/server/verify/coding-prove/prove-round-params.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { planSecondaryFkSettlement } from '../src/server/verify/coding-prove/prove-secondary-fk-settlement.ts'

/** What `kovo.probe(fn, { params })` writes to the round's param store. */
const writeParams = (store: RoundParamStore, params: Record<string, unknown>): void =>
  writeRoundParams(store, normalizeConfigureInput(params), 'params', 'usage')

const resolvedLeaf = (cliArgs: Record<string, unknown>, params?: Record<string, unknown>) => {
  const bindings = newProveRoundBindings(cliArgs)
  if (params !== undefined) writeParams(bindings, params)
  return secondaryFkBindingsOf(bindings)
}

/** The plan the settlement builds from the resolved bindings (an empty round: no probe recorded yet). */
const planReasonOf = (fk: ReturnType<typeof secondaryFkBindingsOf>): string => {
  if (fk.kind === 'rejected') return fk.reasonCode
  const plan = planSecondaryFkSettlement({
    exchanges: [],
    ...fk,
  })
  return 'probe' in plan ? 'planned' : plan.reasonCode
}

describe('fkLeafPath resolves from every spelling into the secondary-FK settlement', () => {
  for (const [label, cli, params] of [
    ['--args', { fkLeafPath: '/inventory_id' }, undefined],
    ['script params, pointer', {}, { fkLeafPath: '/inventory_id' }],
    ['script params, dotted', {}, { fkLeafPath: 'inventory_id' }],
    [
      'agreeing --args + script params',
      { fkLeafPath: '/inventory_id' },
      { fkLeafPath: ['inventory_id'] },
    ],
  ] as const) {
    it(label, () => {
      const fk = resolvedLeaf(cli, params)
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
  it('a script fkLeafPath disagreeing with --args throws when written', () => {
    assert.throws(
      () => resolvedLeaf({ fkLeafPath: '/inventory_id' }, { fkLeafPath: '/owner_id' }),
      (err: Error) =>
        err instanceof ProveSandboxApiMisuseError &&
        /conflicts with --args fkLeafPath/.test(err.message),
    )
  })

  it('a second write with another fkLeafPath conflicts with the earlier one', () => {
    const bindings = newProveRoundBindings({})
    writeParams(bindings, { fkLeafPath: '/a' })
    assert.throws(() => writeParams(bindings, { fkLeafPath: '/b' }), ProveSandboxApiMisuseError)
  })

  it('a malformed --args fkLeafPath is a settlement rejection, never a silent drop', () => {
    const fk = resolvedLeaf({ fkLeafPath: 7 })
    assert.equal(fk.kind, 'rejected')
    assert.ok(fk.kind === 'rejected' && fk.hint.startsWith('--args fkLeafPath'), JSON.stringify(fk))
  })

  it('the settlement rejection and the script error say the same of one unreadable path', () => {
    const fk = resolvedLeaf({ fkLeafPath: 'a..b' })
    const why =
      'fkLeafPath: expected a non-empty JSON pointer, dotted path or segment array — json path: ' +
      'segment [1] must be a non-empty, whitespace-free string ("a..b"). Usage: '
    assert.ok(fk.kind === 'rejected' && fk.hint.startsWith(`--args ${why}`), JSON.stringify(fk))
    assert.throws(
      () => resolvedLeaf({}, { fkLeafPath: 'a..b' }),
      (err: Error) =>
        err instanceof ProveSandboxApiMisuseError &&
        err.reasonCode === 'sandbox_api_misuse' &&
        err.message.startsWith(`kovo.probe params ${why}`),
    )
  })
})
