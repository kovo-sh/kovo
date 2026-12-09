/**
 * N-persona typed access matrix: any number of personas, typed tiers only, and crawl parity with the Phase-0
 * stratification selector. Free-text labels and handles never elevate (untyped personas fail closed).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  Phase0OriginCtx,
  Phase0RunCtx,
} from '../src/server/discovery/providers/phase0/context.ts'
import {
  phase0OriginReadHelpers,
  stratifiedCrawlPersonasFor,
} from '../src/server/discovery/providers/phase0/stages/origin-setup.ts'
import {
  classifyPersonaMetadata,
  personaAccessMatrix,
  type PersonaMetadataInput,
} from '../src/server/persona-privilege.ts'
import {
  personaAccessRows,
  personaAccessSummary,
} from '../src/components/project/persona-access.ts'

const ORIGIN = 'https://app.example.test'

const persona = (
  handle: string,
  privilege: string,
  tenantRef?: string,
  roleLabel = '',
): PersonaMetadataInput => ({
  handle,
  privilege,
  tenantRef: tenantRef ?? null,
  roleLabel,
})

/** Crawl-time selection for one origin through the real `phase0OriginReadHelpers` persona spine. */
function crawlSelection(personas: readonly PersonaMetadataInput[]): string[] {
  const grantPersonas = new Map(personas.map(p => [p.handle, { ...p, originAllowlist: [ORIGIN] }]))
  const run = {
    host: { scoreEndpointRisk: () => 0, STATIC_ASSET_RE: /$^/ },
    storage: {},
    runId: 'run-slots',
    readPagedMetrics: [],
    scopeRevision: 0,
    dynamicPaths: new Set<string>(),
    grant: { personas: grantPersonas },
    params: { personas: personas.map(p => p.handle) },
    dynamicParams: new Map(),
  } as unknown as Phase0RunCtx
  const oc = {
    origin: ORIGIN,
    rejectedPersonas: new Set<string>(),
    evidenceFor: () => undefined,
  } as unknown as Phase0OriginCtx
  phase0OriginReadHelpers(run, oc)
  return stratifiedCrawlPersonasFor(oc)
}

/** Five custom, non-English personas: more than the retired three fixed slots. */
const CUSTOM: readonly PersonaMetadataInput[] = [
  persona('lectora_acme', 'viewer', 'acmé', 'Lectora (solo lectura)'),
  persona('mitglied_acme', 'member', 'acmé', 'Mitglied'),
  persona('propriétaire_acme', 'owner', 'acmé', 'Propriétaire'),
  persona('管理者_beta', 'admin', 'ベータ', '管理者'),
  persona('владелец_gamma', 'owner', 'гамма', 'Владелец'),
]

describe('typed N-persona access matrix', () => {
  test('renders every one of 5 custom non-English personas with typed tiers and crawl parity', () => {
    const matrix = personaAccessMatrix(CUSTOM)
    assert.equal(matrix.personas.length, CUSTOM.length)
    assert.deepEqual(
      matrix.personas.map(p => [p.handle, p.privilegeTier, p.tenantRef, p.gap]),
      [
        ['lectora_acme', 'low', 'acmé', null],
        ['mitglied_acme', 'standard', 'acmé', null],
        ['propriétaire_acme', 'elevated', 'acmé', null],
        ['管理者_beta', 'elevated', 'ベータ', null],
        ['владелец_gamma', 'elevated', 'гамма', null],
      ],
    )
    assert.deepEqual(matrix.tenants.sort(), ['acmé', 'ベータ', 'гамма'].sort())
    assert.equal(matrix.crossPrivilegeReady, true)
    assert.equal(matrix.crossTenantReady, true)
    const crawl = crawlSelection(CUSTOM)
    assert.deepEqual(
      matrix.personas
        .filter(p => p.crawlSelected)
        .map(p => p.handle)
        .sort(),
      [...crawl].sort(),
    )
    const rows = personaAccessRows(matrix)
    assert.equal(rows.size, CUSTOM.length)
    assert.equal(rows.get('管理者_beta')?.tierLabel, 'Elevated')
    assert.equal(personaAccessSummary(matrix), '5 of 5 typed · 3 tenants')
    for (const row of rows.values()) {
      assert.doesNotMatch([row.handle, row.tierLabel, row.tenantLabel].join(' '), /null|undefined/)
    }
  })

  test('a handle named support_admin_free never auto-elevates without explicit config', () => {
    const untyped = classifyPersonaMetadata({
      handle: 'support_admin_free',
      roleLabel: 'support admin',
    })
    assert.equal(untyped.elevated, false)
    assert.equal(untyped.typed, false)
    const matrix = personaAccessMatrix([
      { handle: 'support_admin_free', roleLabel: 'support admin', tenantRef: 'acmé' },
      persona('mitglied_acme', 'member', 'acmé'),
    ])
    const row = matrix.personas.find(p => p.handle === 'support_admin_free')!
    assert.equal(row.privilegeTier, 'untyped')
    assert.equal(row.gap, 'untyped')
    assert.equal(matrix.crossPrivilegeReady, false)
    assert.match(personaAccessRows(matrix).get('support_admin_free')!.hint ?? '', /privilege tier/)
    // Explicit typed config is the only way to elevate it.
    const typed = personaAccessMatrix([
      persona('support_admin_free', 'admin', 'acmé'),
      persona('mitglied_acme', 'member', 'acmé'),
    ])
    assert.equal(
      typed.personas.find(p => p.handle === 'support_admin_free')!.privilegeTier,
      'elevated',
    )
    assert.equal(typed.crossPrivilegeReady, true)
  })

  test('typed personas without a tenant and revoked personas report gaps and never pair', () => {
    const matrix = personaAccessMatrix([
      persona('owner_x', 'owner'),
      persona('member_x', 'member', 'acmé'),
      persona('old_owner', 'revoked', 'beta'),
    ])
    const gaps = Object.fromEntries(matrix.personas.map(p => [p.handle, p.gap]))
    assert.deepEqual(gaps, { member_x: null, owner_x: 'tenant', old_owner: 'revoked' })
    assert.equal(matrix.crossPrivilegeReady, false)
    assert.equal(matrix.crossTenantReady, false)
    assert.deepEqual(matrix.tenants, ['acmé'])
  })

  test('an empty project yields an empty matrix', () => {
    const matrix = personaAccessMatrix([])
    assert.deepEqual(matrix, {
      personas: [],
      tenants: [],
      crossPrivilegeReady: false,
      crossTenantReady: false,
    })
    assert.equal(personaAccessSummary(matrix), '0 of 0 typed · 0 tenants')
  })

  test('descriptors expose only non-secret metadata keys', () => {
    const matrix = personaAccessMatrix(
      CUSTOM.map(p => ({ ...p, headerName: 'Authorization', credentialId: 'cred-1' })),
    )
    for (const p of matrix.personas) {
      assert.deepEqual(Object.keys(p).sort(), [
        'crawlSelected',
        'gap',
        'handle',
        'privilegeTier',
        'roleLabel',
        'tenantRef',
      ])
    }
  })
})
