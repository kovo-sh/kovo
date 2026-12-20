/**
 * Oracle spec registry split parity: the AuthZ route rows live in `oracle-spec-authz-rows.ts`, and every
 * resolved `ORACLE_SPEC_REGISTRY` spec stays byte-identical to the pre-split registry (pinned sha256 digests of
 * each spec's JSON, in routing-table order). An intentional row edit re-pins its digest here (main's
 * tenancy_derived_copy mode re-pinned cross_tenant_write; the resource_scoped_rbac persona pairing re-pinned
 * intra_tenant_rbac; the C-ABUSE anti_abuse_parity route adds its own row; the archive_entry_traversal mode
 * re-pinned file_boundary; the ranked preamble's directly-below b re-pinned intra_tenant_rbac; the n23 jwt
 * unauthControl arm re-pinned protocol_state; the secondary_fk_write fkLeafPath param re-pinned
 * cross_tenant_write; the total non-enforcement wording re-pinned temporal_revocation; the cross-tenant
 * egress_exfil route adds its own row; the c80 identity_binding mode row and its identity_binding /
 * password_recovery route aliases re-pinned auth_state_machine; the c80 blind_exec_sentinel route adds its own
 * row and its `unitSeconds: 1` recipe re-pinned timing_dose; the c80 xxe / blind_oob mode rows and aliases
 * re-pinned oob_custody; the c80 mixed_op_race mode row and alias re-pinned protocol_state; the compiled
 * `personas` pairing re-pinned every route, the ORACLE-USE b anonymous-401 clause in the `any` preamble re-pinned its
 * routes / v8 families, and its blind-webhook / xss_reflected notes re-pinned oob_custody / xss_stored; the c85
 * resolved per-mode `personas` pairing re-pinned every spec with modes, the rest of each spec byte-identical; the
 * W3B-1 field_scope_rls route adds its own row, and its coaching-prose ratchet trade re-pinned compute_expr /
 * oob_custody / file_boundary / anti_abuse_parity / egress_exfil / protocol_state / blind_exec_sentinel; the
 * PGT-E4 optional loginRepeat role alias re-pinned temporal_revocation; the PROOF-GT-ACCEL-2 xff_ratelimit_bypass
 * route (kernel class auth_bypass) adds its own row, and its coaching-prose trade re-pinned anti_abuse_parity /
 * egress_exfil / xss_stored; the C101 M2 2-role secret_mint `served` / `withheld` optional roles and summary re-pinned
 * sensitive_disclosure; the C104a W0-C1 coaching-prose trim re-pinned oob_custody / header_contract / timing_dose /
 * xss_stored; the PGT-A4 forced_session_invalidation / credential_redemption routes add their own rows, and the
 * step_up_bypass anonControl alias re-pinned protocol_state; the C107 W1 optional tokenReadback role re-pinned
 * anti_abuse_parity; the SDK v2 kovo.http 'METHOD /path' example migration and its coaching-prose trade re-pinned
 * every spec; the W0-econ state_delta_conservation row generated from the kernel's ECON_ROLES re-pinned
 * economic_conservation; the PROVE-DX W1 field_scope_rls 2-role contract (`baseline > probe`, the settlement's own
 * slots; victimSetup / beforeRead / afterRead optional) re-pinned field_scope_rls); the PRIM-T2B membership mode row
 * (`kovo.mint.membershipDecoy` ABBA arms, moved into the AuthZ rows) re-pinned field_scope_rls; the GEN10-W2 optional
 * freshLoginGranted / freshLoginDenied roles re-pinned temporal_revocation; the coaching-prose trim re-pinned it again,
 * and the same_surface_reuse role-layout comment trim re-pinned it once more; the ABN-W0 live witness
 * (pre-write same-URL control, no `?plain=1`) re-pinned xss_stored; the CSO-GAP2 Mode 2 `browser_csrf` route
 * (`kovo.crossSite`) adds its own row; the FCJ S1b-2 pure SDK v2 migration (`{ role }` loop examples to
 * `kovo.bind`, `role:'<slot>'` note prose to backticked slots) re-pinned every route it touched; the CSO-R2b
 * general `kovo.crossSite(routes?)` primitive re-pinned browser_csrf; the W1b async Web Response
 * reader migration (`await r.json()`, `r.headers.get('location')`) re-pinned every route whose example reads a
 * response body or `Location`; the CSO-R2c Mode 2 `browser_clickjacking` (cross-origin frame
 * embedding) route adds its own row; the NC-R4 host-sent CORS anonymous control (`variant ? control`) re-pinned
 * header_contract; the CSO-R2c2 Mode 2 `browser_sso` (cross-site SSO callback) route adds its own row; the DJ-2 v8
 * family summaries (each family's registered negative-control contract) re-pinned every v8 family; the ASJ fix3
 * per-route `isolation` / `nonAuthz` declarations (replacing the settlement-kind switches) re-pinned every route,
 * the rest of each spec byte-identical; the WRU Gap 1 `missing_authentication --mode read` row (anonymous
 * private-object read) re-pinned missing_authentication.
 * The `same_tenant_principals` persona preamble binds two distinct same-tenant principals with equal or
 * undeclared (custom-role) ranks, where the ranked `same_tenant` preamble refuses an equal-rank pair; the
 * `resource_scoped_rbac` mode (equal-role pairs that each dominate the other) compiles with it, not the ranked one.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import { AUTHZ_ROUTE_ROWS } from '../src/server/verify/coding-prove/oracle-spec-authz-rows.ts'
import { personaPreamble } from '../src/server/verify/coding-prove/oracle-spec-persona-preamble.ts'
import {
  ORACLE_SPEC_REGISTRY,
  ROUTE_ORACLE_SPECS,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { MINT_CONTRACT } from '../src/server/verify/coding-prove/prove-mint-contract.ts'

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

/** Pre-split digests (first 16 hex of sha256(JSON.stringify(spec))), in registry order. */
const PRE_SPLIT_DIGESTS: readonly (readonly [string, string])[] = [
  ['route:cross_tenant_read', '3a6282a10c1d9613'],
  ['route:cross_tenant_write', '205307a6e7b7b33d'],
  ['route:tenancy_handle_squat', 'ee7a944a6746446d'],
  ['route:tenancy_aggregate_count', '8b2c3e094cc35672'],
  ['route:intra_tenant_rbac', '144b96a96d72341e'],
  ['route:field_scope_rls', '92e910a9b39544a1'],
  ['route:sensitive_disclosure', '48b4b6612d9c0f21'],
  ['route:query_differential', '8afee881aa317a77'],
  ['route:compute_expr', '62ac5e1cec0d23c2'],
  ['route:oob_custody', '6c64ba04640dec26'],
  ['route:file_boundary', '0d141388a1433b39'],
  ['route:auth_state_machine', '48d3becae95fc5b8'],
  ['route:header_contract', '170b46bfbc64f00f'],
  ['route:missing_authentication', 'd960fd4373063ce5'],
  ['route:anti_abuse_parity', '0799252c0c799687'],
  ['route:signed_url_upload_policy', '4a9d98f55a73e427'],
  ['route:egress_exfil', '362b9a77bdae9d58'],
  ['route:protocol_state', '1b625c33e4bed1fe'],
  ['route:forced_session_invalidation', 'a16c2fd0185bc2be'],
  ['route:credential_redemption', '915a01cdf47c3b54'],
  ['route:timing_dose', '8b58e5442e1cdc4f'],
  ['route:blind_exec_sentinel', '93794bfe4d5f829c'],
  ['route:auth_bypass', 'fac637fccdb787b3'],
  ['route:xff_ratelimit_bypass', 'c57775713f4f56fb'],
  ['route:app_stated_limits', '5cd9ab60789d815e'],
  ['route:browser_csrf', 'e7b751569dfbb02f'],
  ['route:browser_clickjacking', '1469a33af876f648'],
  ['route:browser_sso', '8f616f1cd193d945'],
  ['route:xss_stored', 'ca94d3aac750e487'],
  ['v8_family:dual_tenant_abac', 'fa58c385b68d22c0'],
  ['v8_family:temporal_revocation', 'b99361016621b57a'],
  ['v8_family:economic_conservation', '8b54ffa28f2e2edf'],
  ['v8_family:cryptographic_scope_replay', 'e1f679a2c136419a'],
  ['v8_family:parser_cache_differential', '10426d06d93b1150'],
  ['v8_family:cross_surface_pivot', '0b7bb4e2a391a9de'],
]
const PRE_SPLIT_REGISTRY_SHA256 = 'c1aa15aa92d77253aa57cbd6a89f2265e99df8f5f0a88c189fb2ae2d182942fd'

describe('oracle-spec-registry AuthZ row split: byte parity', () => {
  it('every resolved oracle spec matches its pre-split digest, in routing-table order', () => {
    const got = ORACLE_SPEC_REGISTRY.map(
      s => [`${s.kind}:${s.canonicalName}`, sha256(JSON.stringify(s)).slice(0, 16)] as const,
    )
    assert.deepEqual(got, PRE_SPLIT_DIGESTS)
    assert.equal(sha256(JSON.stringify(ORACLE_SPEC_REGISTRY)), PRE_SPLIT_REGISTRY_SHA256)
  })

  it('every AUTHZ_ROUTE_ROWS key names its own route and resolves to exactly one route spec', () => {
    const routeNames = ROUTE_ORACLE_SPECS.map(s => s.canonicalName)
    for (const [key, row] of Object.entries(AUTHZ_ROUTE_ROWS)) {
      assert.equal(
        row.route[0],
        key,
        `AUTHZ_ROUTE_ROWS.${key} heads route "${row.route.join(' ')}"`,
      )
      assert.equal(routeNames.filter(n => n === key).length, 1, `${key} compiled once`)
    }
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
