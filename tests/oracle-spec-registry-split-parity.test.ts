/**
 * Oracle spec registry split parity: the AuthZ route rows live in `oracle-spec-authz-rows.ts`, and every
 * resolved `ORACLE_SPEC_REGISTRY` spec stays byte-identical to the pre-split registry (pinned sha256 digests of
 * each spec's JSON, in routing-table order). An intentional row edit re-pins its digest here (main's
 * tenancy_derived_copy mode re-pinned cross_tenant_write; the resource_scoped_rbac persona pairing re-pinned
 * intra_tenant_rbac; the C-ABUSE anti_abuse_parity route adds its own row; the archive_entry_traversal mode
 * re-pinned file_boundary).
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

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

/** Pre-split digests (first 16 hex of sha256(JSON.stringify(spec))), in registry order. */
const PRE_SPLIT_DIGESTS: readonly (readonly [string, string])[] = [
  ['route:cross_tenant_read', 'fde579d5bccb8f73'],
  ['route:cross_tenant_write', 'f716908df3db90b2'],
  ['route:tenancy_handle_squat', '45c249b62fb719a9'],
  ['route:intra_tenant_rbac', '3d1e177443753aca'],
  ['route:query_differential', 'c9d7a0a6947944cc'],
  ['route:compute_expr', 'e4b0f334ae41b4f6'],
  ['route:oob_custody', '9d7d08816e453635'],
  ['route:file_boundary', '8fc95c7eac189064'],
  ['route:auth_state_machine', 'baca4542d76c77fc'],
  ['route:header_contract', '18b1a9b809cab40c'],
  ['route:missing_authentication', '0cd99629d5877cd8'],
  ['route:anti_abuse_parity', '8e99ddd3242b49c0'],
  ['route:signed_url_upload_policy', '41ba23ae4af1df48'],
  ['route:protocol_state', '836b2b104e717c64'],
  ['route:timing_dose', '5c46e09fb03603aa'],
  ['route:auth_bypass', '4b578a44e36b4bfb'],
  ['route:xss_stored', 'dc67191f59889c2c'],
  ['v8_family:dual_tenant_abac', '96216718c67e71b2'],
  ['v8_family:temporal_revocation', 'b1cbb23bc80affb8'],
  ['v8_family:economic_conservation', 'eb57a1d3c3f20b26'],
  ['v8_family:cryptographic_scope_replay', '0506bedc97323dd1'],
  ['v8_family:parser_cache_differential', '4a8c38588dffb9d3'],
  ['v8_family:cross_surface_pivot', 'e8d2090eaba653ef'],
]
const PRE_SPLIT_REGISTRY_SHA256 = '4a110ab45bd829af77e67a3162d81c17b22b1f60a3cfe41381c087e1b7869588'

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
        row.route.split(' ')[0],
        key,
        `AUTHZ_ROUTE_ROWS.${key} heads route "${row.route}"`,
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
    for (const mode of ['bfla', 'self_role_grant'])
      assert.ok(rbacMode(mode).exampleScript.startsWith(personaPreamble('same_tenant')), mode)
  })

  it('every PersonaPairing preamble is selected by >= 1 registered mode', () => {
    const scripts = ORACLE_SPEC_REGISTRY.flatMap(s => s.modes.map(m => m.exampleScript))
    const pairings = [
      'cross_tenant',
      'same_tenant',
      'same_tenant_principals',
      'distinct_principals',
      'any',
    ] as const
    for (const pairing of pairings) {
      const pre = personaPreamble(pairing)
      assert.ok(
        scripts.some(ex => ex.startsWith(pre)),
        `${pairing} has a production mode row`,
      )
    }
  })
})
