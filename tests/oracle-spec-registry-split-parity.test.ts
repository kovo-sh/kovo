/**
 * Oracle spec registry parity: every route row is its own `oracles/<canonical>.route.ts`, and every compiled
 * `ORACLE_SPEC_REGISTRY` spec equals its committed text, `tests/fixtures/oracle-specs/<kind>.<name>.txt`. After an
 * intentional spec edit run `node scripts/lib/oracle-spec-snapshots.mts --write` and review the diff; the reason for the
 * edit belongs in its commit message. This file changes only when an oracle is added, removed or moved in the order.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { checkOracleSpecSnapshots } from '../scripts/lib/oracle-spec-snapshots.mts'
import { personaPreamble } from '../src/server/verify/coding-prove/oracle-spec-persona-preamble.ts'
import {
  ORACLE_SPEC_REGISTRY,
  ROUTE_ORACLE_SPECS,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import {
  IDENTITY_BINDING_MODE,
  IDENTITY_BINDING_ORACLE_NAMES,
} from '../src/server/verify/coding-prove/prove-identity-binding-settlement.ts'
import { MINT_CONTRACT } from '../src/server/verify/coding-prove/prove-mint-contract.ts'

/** Every spec, in registry (routing-table) order. */
const REGISTRY_ORDER: readonly string[] = [
  'route:cross_tenant_read',
  'route:cross_tenant_write',
  'route:tenancy_handle_squat',
  'route:intra_tenant_rbac',
  'route:field_scope_rls',
  'route:sensitive_disclosure',
  'route:query_differential',
  'route:compute_expr',
  'route:oob_custody',
  'route:file_boundary',
  'route:auth_state_machine',
  'route:header_contract',
  'route:missing_authentication',
  'route:exported_artifact_download',
  'route:anti_abuse_parity',
  'route:signed_url_upload_policy',
  'route:egress_exfil',
  'route:jwt_oauth_bypass',
  'route:csrf_bypass',
  'route:serial_twin_race',
  'route:mixed_op_race',
  'route:authority_twin_mass_assign',
  'route:step_up_bypass',
  'route:prerequisite_omission',
  'route:forced_session_invalidation',
  'route:credential_redemption',
  'route:cross_account_enrollment',
  'route:timing_dose',
  'route:blind_exec_sentinel',
  'route:auth_bypass',
  'route:xff_ratelimit_bypass',
  'route:app_stated_limits',
  'route:browser_csrf',
  'route:browser_clickjacking',
  'route:browser_sso',
  'route:browser_cswsh',
  'route:xss_stored',
  'route:economic_conservation',
  'v8_family:dual_tenant_abac',
  'v8_family:temporal_revocation',
  'v8_family:cryptographic_scope_replay',
  'v8_family:parser_cache_differential',
  'v8_family:cross_surface_pivot',
]

describe('oracle-spec-registry per-route rows: byte parity', () => {
  it('every compiled oracle spec equals its committed text', () => {
    assert.deepEqual(checkOracleSpecSnapshots(), [])
  })

  it('the registry lists every spec in routing-table order', () => {
    const got = ORACLE_SPEC_REGISTRY.map(s => `${s.kind}:${s.canonicalName}`)
    assert.deepEqual(got, REGISTRY_ORDER)
  })

  it('the auth_state_machine row declares the identity-binding settlement mode and its selecting aliases', () => {
    const row = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === 'auth_state_machine')
    assert.deepEqual(row?.aliases, IDENTITY_BINDING_ORACLE_NAMES)
    assert.equal(row.modes.filter(m => m.mode === IDENTITY_BINDING_MODE).length, 1)
  })
})

interface PersonaView {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly rank: number | null
  readonly authenticated: boolean
}
const ANON: PersonaView = {
  id: 'anonymous',
  tenant: null,
  role: null,
  rank: null,
  authenticated: false,
}
const persona = (id: string, tenant: string, rank: number | null): PersonaView => ({
  id,
  tenant,
  role: rank === null ? 'custom_reviewer' : 'member',
  rank,
  authenticated: true,
})

/** Runs a preamble against a `kovo.personas` view; returns the bound `[a.id, b.id]` or the thrown message. */
function bindPair(preamble: string, personas: readonly PersonaView[]): string {
  const run = new Function('kovo', `${preamble}\nreturn a.id + '>' + b.id`) as (
    k: unknown,
  ) => string
  try {
    return run({ personas: [...personas, ANON] })
  } catch (err) {
    return `throws: ${(err as Error).message}`
  }
}

describe("'same_tenant_principals' persona preamble", () => {
  const principals = personaPreamble('same_tenant_principals')

  it('binds equal-rank same-tenant principals where the ranked same_tenant preamble throws', () => {
    const equal = [persona('m1', 't1', 1), persona('m2', 't1', 1)]
    assert.equal(bindPair(principals, equal), 'm1>m2')
    assert.match(bindPair(personaPreamble('same_tenant'), equal), /^throws: needs two same-tenant/)
  })

  it('binds custom-role (rank null) principals and keeps a at or above b when ranks differ', () => {
    assert.equal(
      bindPair(principals, [persona('c1', 't1', null), persona('c2', 't1', null)]),
      'c1>c2',
    )
    assert.equal(bindPair(principals, [persona('lo', 't1', 1), persona('hi', 't1', 3)]), 'hi>lo')
    assert.equal(bindPair(principals, [persona('cu', 't1', null), persona('mb', 't1', 1)]), 'mb>cu')
  })

  it('pairs within one tenant and refuses when no tenant holds two distinct principals', () => {
    const mixed = [persona('x', 't1', 1), persona('y', 't2', 1), persona('z', 't2', 1)]
    assert.equal(bindPair(principals, mixed), 'y>z')
    assert.match(
      bindPair(principals, [persona('x', 't1', 1), persona('y', 't2', 1)]),
      /^throws: needs two distinct authenticated personas in one tenant/,
    )
    assert.match(bindPair(principals, [persona('solo', 't1', 2)]), /^throws: /)
  })
})

describe('mode-level persona pairing', () => {
  const rbacMode = (mode: string) => {
    const route = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === 'intra_tenant_rbac')
    const m = route?.modes.find(x => x.mode === mode)
    assert.ok(m, `intra_tenant_rbac/${mode} registered`)
    return m
  }

  it('resource_scoped_rbac example binds an equal-rank same-tenant pair (not the ranked preamble)', () => {
    const ex = rbacMode('resource_scoped_rbac').exampleScript
    const principals = personaPreamble('same_tenant_principals')
    assert.ok(ex.startsWith(principals), 'resource_scoped_rbac compiles the principals preamble')
    const equal = [persona('m1', 't1', 1), persona('m2', 't1', 1)]
    assert.equal(bindPair(ex.slice(0, principals.length), equal), 'm1>m2')
    assert.equal(
      bindPair(ex.slice(0, principals.length), [
        persona('c1', 't1', null),
        persona('c2', 't1', null),
      ]),
      'c1>c2',
    )
  })

  it('bfla / self_role_grant keep the ranked same_tenant route default', () => {
    assert.equal(rbacMode('resource_scoped_rbac').personas, 'same_tenant_principals')
    for (const mode of ['bfla', 'self_role_grant']) {
      assert.equal(rbacMode(mode).personas, 'same_tenant', mode)
      assert.ok(rbacMode(mode).exampleScript.startsWith(personaPreamble('same_tenant')), mode)
    }
  })

  it('every MINT_CONTRACT persona pairing is selected by >= 1 registered mode and binds its preamble', () => {
    const modes = ORACLE_SPEC_REGISTRY.flatMap(s => s.modes)
    for (const pairing of Object.keys(
      MINT_CONTRACT.personaArity,
    ) as (keyof typeof MINT_CONTRACT.personaArity)[]) {
      const pre = personaPreamble(pairing)
      const selected = modes.filter(m => m.personas === pairing)
      assert.ok(selected.length > 0, `${pairing} has a production mode row`)
      for (const m of selected) assert.ok(m.exampleScript.startsWith(pre), m.dialectId)
    }
  })
})

/** True iff a preamble's own guard admits a `kovo.personas` view (anonymous appended), i.e. it does not throw. */
function binds(preamble: string, personas: readonly PersonaView[]): boolean {
  const run = new Function('kovo', preamble) as (k: unknown) => void
  try {
    run({ personas: [...personas, ANON] })
    return true
  } catch {
    return false
  }
}

it('MINT_CONTRACT contains only whitespace-free keys and string values', () => {
  JSON.stringify(MINT_CONTRACT, (key, value: unknown) => {
    assert.ok(!/\s/u.test(key), 'MINT_CONTRACT key contains whitespace')
    if (typeof value === 'string') {
      assert.ok(!/\s/u.test(value), `MINT_CONTRACT string at ${key} contains whitespace`)
    }
    return value
  })
})

describe('MINT_CONTRACT persona arity matches each preamble', () => {
  for (const [pairing, arity] of Object.entries(MINT_CONTRACT.personaArity)) {
    const pre = personaPreamble(pairing as keyof typeof MINT_CONTRACT.personaArity)
    const t2 = arity.tenants === 'distinct' ? 't2' : 't1'
    const ranks = arity.rankOrdered ? [2, 1] : [1, 1]
    const p1 = persona('p1', 't1', ranks[0]!)
    const p2 = persona('p2', t2, ranks[1]!)
    const pair = arity.personas === 0 ? [] : arity.authenticated ? [p1, p2] : [p1]

    it(`${pairing}: a persona set meeting the arity binds; each missing requirement refuses`, () => {
      assert.ok(binds(pre, pair), `${pairing} binds ${JSON.stringify(arity)}`)
      if (arity.personas === 2)
        assert.ok(!binds(pre, pair.slice(0, -1)), `${pairing} needs 2 personas`)
      if (arity.tenants === 'distinct')
        assert.ok(!binds(pre, [p1, { ...p2, tenant: 't1' }]), pairing)
      if (arity.tenants === 'shared') assert.ok(!binds(pre, [p1, { ...p2, tenant: 't2' }]), pairing)
      if (arity.rankOrdered) assert.ok(!binds(pre, [p1, { ...p2, rank: p1.rank }]), pairing)
    })
  }
})
