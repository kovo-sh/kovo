/**
 * Route policy compile parity: every registered route's declared `anonControlPolicy` / `preProbeIntent` is pinned, agrees
 * with the live anonymous-control gate and round settlement intent, and never reaches the serialized registry spec.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  hostAnonControlGateOf,
  type AnonControlCall,
  type AnonControlGate,
} from '../../src/server/verify/coding-prove/choreography/arm-plan.ts'
import {
  compileRoutePolicy,
  compileRouteRow,
  type RoutePolicy,
} from '../../src/server/verify/coding-prove/oracle-spec-compile.ts'
import {
  ROUTE_ORACLE_SPECS,
  SDK_MINT_SPECS,
  type ProveMintKind,
  type RouteOracleSpec,
} from '../../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { GENERATED_ROUTE_SPECS } from '../../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import { roundSettlementIntentOf } from '../../src/server/verify/coding-prove/choreography/control-arm-builders.ts'
import { describeOracles } from '../../src/server/verify/coding-prove/prove-oracle-routing.ts'

/** Every route with a policy other than `none` / `none`; an unlisted route must compile to exactly that. */
const PINNED: Readonly<Record<string, RoutePolicy>> = {
  cross_tenant_read: { anonControlPolicy: 'host_replay', preProbeIntent: 'tenancy' },
  cross_tenant_write: { anonControlPolicy: 'host_replay', preProbeIntent: 'tenancy' },
  tenancy_handle_squat: { anonControlPolicy: 'host_replay', preProbeIntent: 'none' },
  intra_tenant_rbac: { anonControlPolicy: 'host_replay', preProbeIntent: 'intra_tenant_rbac' },
  field_scope_rls: { anonControlPolicy: 'host_replay', preProbeIntent: 'none' },
  sensitive_disclosure: { anonControlPolicy: 'host_replay', preProbeIntent: 'none' },
  header_contract: { anonControlPolicy: 'host_replay', preProbeIntent: 'none' },
  missing_authentication: { anonControlPolicy: 'script_bound', preProbeIntent: 'none' },
  auth_bypass: { anonControlPolicy: 'script_bound', preProbeIntent: 'none' },
  jwt_oauth_bypass: { anonControlPolicy: 'host_role_legs', preProbeIntent: 'none' },
  csrf_bypass: { anonControlPolicy: 'host_role_legs', preProbeIntent: 'none' },
  step_up_bypass: { anonControlPolicy: 'host_role_legs', preProbeIntent: 'none' },
  credential_redemption: { anonControlPolicy: 'host_role_legs', preProbeIntent: 'none' },
  cross_account_enrollment: { anonControlPolicy: 'host_role_legs', preProbeIntent: 'none' },
}
const NO_POLICY: RoutePolicy = { anonControlPolicy: 'none', preProbeIntent: 'none' }

const isPremiseMint = (k: string): k is ProveMintKind =>
  Object.entries(SDK_MINT_SPECS).some(([kind, s]) => kind === k && s.dialectPremise)

const specOf = (id: string): RouteOracleSpec => {
  const spec = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === id)
  assert.ok(spec, id)
  return spec
}

/** The policy a live gate witnesses for one of the route's own modes. */
const policyOfGate = (g: AnonControlGate): RoutePolicy['anonControlPolicy'] => {
  if (g.kind === 'armed') return 'host_replay'
  if (g.kind === 'host_role_legs') return 'host_role_legs'
  return g.reason === 'script_binds_anon_control' ? 'script_bound' : 'none'
}

test('every registered route compiles to its pinned policy, carried on its descriptor', () => {
  const routes = describeOracles()
  assert.equal(routes.length, ROUTE_ORACLE_SPECS.length)
  for (const r of routes) {
    const want = PINNED[r.canonical] ?? NO_POLICY
    const { anonControlPolicy, preProbeIntent } = r
    assert.deepEqual({ anonControlPolicy, preProbeIntent }, want, r.canonical)
  }
  const names = new Set(routes.map(r => r.canonical))
  for (const pinned of Object.keys(PINNED)) assert.ok(names.has(pinned), pinned)
})

test('zero drift: the live anonymous gate of each own mode is its route policy, or none without +anon', () => {
  for (const r of describeOracles())
    for (const m of r.spec.modes) {
      const call: AnonControlCall = { oracle: r.canonical, mode: m.mode }
      assert.equal(
        policyOfGate(hostAnonControlGateOf(call)),
        m.requiresAnonControl ? r.anonControlPolicy : 'none',
        `${r.canonical} ${m.mode}`,
      )
    }
})

test('zero drift: preProbeIntent is the kind the live round intent resolves to over the route modes', () => {
  for (const r of describeOracles()) {
    const kinds = r.spec.modes.map(
      m => roundSettlementIntentOf(1, { oracle: r.canonical, mode: m.mode }).kind,
    )
    const armed = [...new Set(kinds.filter(k => k !== 'none'))]
    assert.deepEqual(armed, r.preProbeIntent === 'none' ? [] : [r.preProbeIntent], r.canonical)
  }
})

test('declared policies never reach the serialized registry spec', () => {
  const rows = Object.entries(GENERATED_ROUTE_SPECS)
  assert.equal(rows.length, ROUTE_ORACLE_SPECS.length)
  for (const [id, row] of rows) {
    const spec = compileRouteRow(id, row, isPremiseMint)
    assert.equal(JSON.stringify(spec), JSON.stringify(specOf(id)), id)
    assert.ok(!('anonControlPolicy' in spec) && !('preProbeIntent' in spec), id)
    assert.ok(!('proofFamily' in spec), id)
  }
})

test('a drifted declaration on any row fails closed', () => {
  for (const [id, row] of Object.entries(GENERATED_ROUTE_SPECS)) {
    const spec = specOf(id)
    const { anonControlPolicy, preProbeIntent } = row
    const drifted = anonControlPolicy === 'none' ? 'host_replay' : 'none'
    assert.throws(
      () => compileRoutePolicy({ anonControlPolicy: drifted, preProbeIntent }, spec),
      /contradict anonControlPolicy/,
      id,
    )
    const foreign = spec.settlement === 'tenancy' ? 'intra_tenant_rbac' : 'tenancy'
    assert.throws(
      () => compileRoutePolicy({ anonControlPolicy, preProbeIntent: foreign }, spec),
      /never preProbeIntent/,
      id,
    )
  }
  const read = specOf('cross_tenant_read')
  const unknown = { anonControlPolicy: 'unregistered' as never, preProbeIntent: 'none' } as const
  assert.throws(() => compileRoutePolicy(unknown, read), /unregistered/)
})

test('every route answers one pinned question, read off its own row', () => {
  const byFamily = Object.groupBy(describeOracles(), r => r.proofFamily)
  const named = Object.fromEntries(
    Object.entries(byFamily).map(([family, rs]) => [family, rs.map(r => r.canonical).sort()]),
  )
  assert.deepEqual(named, {
    authz: [
      ...['auth_bypass', 'cross_account_enrollment', 'cross_tenant_read', 'cross_tenant_write'],
      'egress_exfil',
      ...['exported_artifact_download', 'field_scope_rls', 'intra_tenant_rbac'],
      ...['jwt_oauth_bypass', 'missing_authentication', 'tenancy_handle_squat'],
    ],
    disclosure: ['sensitive_disclosure'],
    usage_limit: [
      ...['anti_abuse_parity', 'app_stated_limits', 'signed_url_upload_policy'],
      'xff_ratelimit_bypass',
    ],
    protocol_state: [
      ...['auth_state_machine', 'authority_twin_mass_assign', 'credential_redemption'],
      ...['economic_conservation', 'forced_session_invalidation', 'mixed_op_race'],
      ...['prerequisite_omission', 'serial_twin_race', 'step_up_bypass'],
    ],
    cross_site: [
      ...['browser_clickjacking', 'browser_csrf', 'browser_cswsh', 'browser_sso'],
      'csrf_bypass',
    ],
    input_execution: [
      ...['blind_exec_sentinel', 'compute_expr', 'file_boundary', 'oob_custody'],
      ...['query_differential', 'timing_dose', 'xss_stored'],
    ],
    header_contract: ['header_contract'],
  })
})
