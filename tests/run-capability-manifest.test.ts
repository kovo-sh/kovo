/**
 * Rung-1 (<5s, $0) contract for the c85 W0-CAP run capability manifest: persona pairings are witnessed by real persona
 * pairs (single- vs multi-tenant), OOB carrier availability is pure `oobCarriers` set membership (IMDS / internal /
 * redirect sets), the verdict is a closed typed union with zero prose, and every registered oracle is evaluated through
 * exhaustive switches (a full manifest makes every one available; an unknown union member throws).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { PersonaPairing } from '../src/server/verify/coding-prove/oracle-spec-persona-preamble.ts'
import {
  ORACLE_SPEC_REGISTRY,
  ROUTE_ORACLE_SPECS,
  v8FamilySpecOf,
  type OracleSpec,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { V8_PERSONAS } from '../src/server/verify/coding-prove/oracle-spec-v8-rows.ts'
import type { ProveOobCarrier } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  evaluateOracleAvailability as evaluateWith,
  type CapabilityPersonaFact,
  type RunCapabilityManifest,
} from '../src/server/kernel/support/oracle-availability.ts'
import {
  buildRunCapabilityManifest,
  type RunCapabilityFacts,
} from '../src/server/verify/coding-prove/run-capability-manifest.ts'

/** The registry's own v8 pairing table, passed in as data exactly as the non-kernel caller does. */
const evaluateOracleAvailability = (spec: OracleSpec, m: RunCapabilityManifest) =>
  evaluateWith(spec, m, V8_PERSONAS)

const ALL_CARRIERS: readonly ProveOobCarrier[] = [
  ...['live', 'json', 'inert', 'imds', 'internal'],
  ...['https', 'internal_https', 'internal_tcp', 'redirect'],
] as const satisfies readonly ProveOobCarrier[]

const persona = (
  id: string,
  tenant: string | null,
  privilegeRank: number | null = null,
): CapabilityPersonaFact => ({ id, tenant, privilegeRank, authenticated: true })
const ANON: CapabilityPersonaFact = {
  id: 'anonymous',
  tenant: null,
  privilegeRank: null,
  authenticated: false,
}

const facts = (over: Partial<RunCapabilityFacts> = {}): RunCapabilityFacts => ({
  personas: [persona('p1', 't1', 2), persona('p2', 't1', 1), ANON],
  oobCarriers: ALL_CARRIERS,
  browser: 'bound',
  ...over,
})
const route = (name: string): OracleSpec => {
  const s = ROUTE_ORACLE_SPECS.find(r => r.canonicalName === name)
  assert.ok(s, `route ${name} registered`)
  return s
}
const v8 = (name: string): OracleSpec => {
  const s = v8FamilySpecOf(name)
  assert.ok(s, `v8 family ${name} registered`)
  return s
}

describe('buildRunCapabilityManifest', () => {
  it('single-tenant ranked personas witness same-tenant pairings but never cross_tenant', () => {
    const m = buildRunCapabilityManifest(facts())
    assert.deepEqual([...m.personaPairings].sort(), [
      'any',
      'distinct_principals',
      'same_tenant',
      'same_tenant_principals',
    ])
  })

  it('two tenants witness cross_tenant; equal or undeclared ranks never witness same_tenant', () => {
    const m = buildRunCapabilityManifest(
      facts({ personas: [persona('p1', 't1'), persona('p2', 't2'), persona('p3', 't2'), ANON] }),
    )
    assert.ok(m.personaPairings.has('cross_tenant'))
    assert.ok(m.personaPairings.has('same_tenant_principals'))
    assert.ok(!m.personaPairings.has('same_tenant'))
  })

  it('unauthenticated or tenant-less personas witness no tenant pairing (the preamble would throw)', () => {
    const m = buildRunCapabilityManifest(
      facts({
        personas: [persona('p1', null), { ...persona('p2', 't2'), authenticated: false }, ANON],
      }),
    )
    assert.deepEqual([...m.personaPairings].sort(), ['any', 'distinct_principals'])
    const solo = buildRunCapabilityManifest(facts({ personas: [persona('p1', 't1')] }))
    assert.deepEqual([...solo.personaPairings], ['any'])
  })

  it('blank, case-folded, whitespace-padded, or same-id tenants never witness cross_tenant or blank same_tenant', () => {
    const caseFolded = buildRunCapabilityManifest(
      facts({ personas: [persona('p1', 'Tenant-A', 2), persona('p2', ' tenant-a ', 1), ANON] }),
    )
    assert.ok(!caseFolded.personaPairings.has('cross_tenant'))
    assert.ok(!caseFolded.personaPairings.has('same_tenant'))
    assert.deepEqual(evaluateOracleAvailability(route('egress_exfil'), caseFolded), {
      available: false,
      missing: ['distinct_tenants'],
    })
    assert.deepEqual(evaluateOracleAvailability(v8('dual_tenant_abac'), caseFolded), {
      available: false,
      missing: ['distinct_tenants'],
    })

    const blankTenants = buildRunCapabilityManifest(
      facts({
        personas: [persona('p1', 'tenant-a', 2), persona('p2', '   ', 1), persona('p3', '', 0)],
      }),
    )
    assert.ok(!blankTenants.personaPairings.has('cross_tenant'))
    assert.ok(!blankTenants.personaPairings.has('same_tenant'))
    assert.ok(!blankTenants.personaPairings.has('same_tenant_principals'))

    const dupId = buildRunCapabilityManifest(
      facts({ personas: [persona('p1', 't1'), persona('p1', 't2')] }),
    )
    assert.ok(!dupId.personaPairings.has('cross_tenant'))

    const nonFiniteRank = buildRunCapabilityManifest(
      facts({ personas: [persona('p1', 't1', Number.POSITIVE_INFINITY), persona('p2', 't1', 1)] }),
    )
    assert.ok(!nonFiniteRank.personaPairings.has('same_tenant'))

    const opaqueNegativeRank = buildRunCapabilityManifest(
      facts({ personas: [persona('p1', 't1', 0), persona('p2', 't1', -1)] }),
    )
    assert.ok(!opaqueNegativeRank.personaPairings.has('same_tenant'))
    assert.ok(opaqueNegativeRank.personaPairings.has('same_tenant_principals'))
    assert.deepEqual(evaluateOracleAvailability(route('intra_tenant_rbac'), opaqueNegativeRank), {
      available: false,
      missing: ['ranked_same_tenant_pair'],
    })

    const fractionalRank = buildRunCapabilityManifest(
      facts({ personas: [persona('p1', 't1', 1.5), persona('p2', 't1', 1)] }),
    )
    assert.ok(!fractionalRank.personaPairings.has('same_tenant'))

    const aliasedIds = buildRunCapabilityManifest(
      facts({ personas: [persona('Alice', 't1', 2), persona(' alice ', 't2', 1)] }),
    )
    assert.deepEqual([...aliasedIds.personaPairings], ['any'])
    assert.deepEqual(evaluateOracleAvailability(route('xss_stored'), aliasedIds), {
      available: false,
      missing: ['distinct_principal_pair'],
    })

    const blankIds = buildRunCapabilityManifest(
      facts({ personas: [persona('', 't1', 2), persona('   ', 't2', 1)] }),
    )
    assert.deepEqual([...blankIds.personaPairings], ['any'])

    const allUnauth = buildRunCapabilityManifest(
      facts({
        personas: [{ id: 'anon', tenant: null, privilegeRank: null, authenticated: false }, ANON],
      }),
    )
    assert.deepEqual([...allUnauth.personaPairings], ['any'])
    assert.deepEqual(evaluateOracleAvailability(v8('parser_cache_differential'), allUnauth), {
      available: false,
      missing: ['distinct_principal_pair'],
    })
    assert.deepEqual(evaluateOracleAvailability(route('xss_stored'), allUnauth), {
      available: false,
      missing: ['distinct_principal_pair'],
    })
  })

  it('carries OOB carriers as one set (no duplicate booleans) and the browser binding kind', () => {
    const m = buildRunCapabilityManifest(
      facts({ oobCarriers: ['imds', 'internal', 'imds'], browser: 'unavailable' }),
    )
    assert.deepEqual(Object.keys(m).sort(), ['browser', 'oobCarriers', 'personaPairings'])
    assert.deepEqual([...m.oobCarriers].sort(), ['imds', 'internal'])
    assert.ok(!m.oobCarriers.has('redirect'))
    assert.equal(m.browser, 'unavailable')
    assert.ok(Object.isFrozen(m))
  })
})

describe('evaluateOracleAvailability', () => {
  const single = buildRunCapabilityManifest(facts())
  const multi = buildRunCapabilityManifest(
    facts({
      personas: [persona('p1', 't1', 2), persona('p2', 't2', 1), persona('p3', 't1', 1), ANON],
    }),
  )

  it('egress_exfil and dual_tenant_abac report exactly distinct_tenants on a single-tenant target', () => {
    for (const spec of [route('egress_exfil'), v8('dual_tenant_abac')])
      assert.deepEqual(evaluateOracleAvailability(spec, single), {
        available: false,
        missing: ['distinct_tenants'],
      })
  })

  it('egress_exfil and dual_tenant_abac are available on a multi-tenant target', () => {
    for (const spec of [route('egress_exfil'), v8('dual_tenant_abac')])
      assert.deepEqual(evaluateOracleAvailability(spec, multi), { available: true })
  })

  it('an OOB-premise oracle is excluded structurally when the default carrier is not mintable', () => {
    for (const carriers of [
      [],
      ['imds'],
      ['internal', 'internal_https', 'internal_tcp'],
      ['redirect', 'inert'],
    ]) {
      const m = buildRunCapabilityManifest(
        facts({ oobCarriers: carriers as readonly ProveOobCarrier[] }),
      )
      assert.deepEqual(evaluateOracleAvailability(route('oob_custody'), m), {
        available: false,
        missing: ['oob_carrier_live'],
      })
    }
    const live = buildRunCapabilityManifest(facts({ oobCarriers: ['live'] }))
    assert.deepEqual(evaluateOracleAvailability(route('oob_custody'), live), { available: true })
  })

  it('lists every absent capability across spec and modes (single-tenant, no broker)', () => {
    const bare = buildRunCapabilityManifest(facts({ oobCarriers: [] }))
    assert.deepEqual(evaluateOracleAvailability(route('egress_exfil'), bare), {
      available: false,
      missing: ['distinct_tenants', 'oob_carrier_live'],
    })
  })

  it('a browser_exec route needs a bound browser; header-only routes never do', () => {
    const noBrowser = buildRunCapabilityManifest(facts({ browser: 'unavailable' }))
    const browserRoute = ROUTE_ORACLE_SPECS.find(r => r.settlement === 'browser_exec')
    assert.ok(browserRoute)
    assert.deepEqual(evaluateOracleAvailability(browserRoute, noBrowser), {
      available: false,
      missing: ['browser'],
    })
    assert.deepEqual(evaluateOracleAvailability(route('header_contract'), noBrowser), {
      available: true,
    })
  })

  it('a full manifest makes every registered oracle available; verdicts carry typed keys only', () => {
    const everything = buildRunCapabilityManifest(
      facts({
        personas: [persona('p1', 't1', 2), persona('p2', 't1', 1), persona('p3', 't2', 1), ANON],
      }),
    )
    assert.equal(everything.personaPairings.size, 5)
    for (const spec of ORACLE_SPEC_REGISTRY)
      assert.deepEqual(
        evaluateOracleAvailability(spec, everything),
        { available: true },
        spec.canonicalName,
      )
    const empty = buildRunCapabilityManifest({
      personas: [],
      oobCarriers: [],
      browser: 'unavailable',
    })
    for (const spec of ORACLE_SPEC_REGISTRY) {
      const v = evaluateOracleAvailability(spec, empty)
      if (v.available) continue
      assert.ok(v.missing.length > 0)
      for (const k of v.missing) assert.match(k, /^[a-z_]+$/, `${spec.canonicalName}: ${k}`)
    }
  })

  it('exhaustive switches throw on an unknown union member (assertNever)', () => {
    const rogue = { ...route('egress_exfil'), personas: 'rogue_pairing' as PersonaPairing }
    assert.throws(() => evaluateOracleAvailability(rogue, single), /PersonaPairing: rogue_pairing/)
    const rogueSettlement = { ...route('egress_exfil'), settlement: 'rogue' as 'terminal' }
    assert.throws(
      () => evaluateOracleAvailability(rogueSettlement, multi),
      /ProveSettlementKind: rogue/,
    )
    const baseRoute = ROUTE_ORACLE_SPECS.find(r => r.canonicalName === 'header_contract')
    assert.ok(baseRoute)
    const modeRestricted = {
      ...baseRoute,
      modes: [
        { ...baseRoute.modes[0]!, personas: 'cross_tenant' as PersonaPairing, requiredMints: [] },
        {
          ...baseRoute.modes[1]!,
          personas: 'any' as PersonaPairing,
          requiredMints: ['oobCanary' as const],
        },
      ],
    }
    const bare = buildRunCapabilityManifest(facts({ oobCarriers: [] }))
    assert.deepEqual(evaluateOracleAvailability(modeRestricted, bare), {
      available: false,
      missing: ['distinct_tenants', 'oob_carrier_live'],
    })
    assert.deepEqual(evaluateOracleAvailability(modeRestricted, multi), { available: true })
    const rogueModePairing = {
      ...baseRoute,
      modes: [{ ...baseRoute.modes[0]!, personas: 'rogue_mode_pairing' as PersonaPairing }],
    }
    assert.throws(
      () => evaluateOracleAvailability(rogueModePairing, single),
      /PersonaPairing: rogue_mode_pairing/,
    )
    const forgedPairingManifest: RunCapabilityManifest = {
      ...single,
      personaPairings: new Set([
        ...single.personaPairings,
        'rogue_pairing' as PersonaPairing,
        'rogue_mode_pairing' as PersonaPairing,
      ]),
    }
    assert.throws(
      () => evaluateOracleAvailability(rogue, forgedPairingManifest),
      /PersonaPairing: rogue_pairing/,
    )
    assert.throws(
      () => evaluateOracleAvailability(rogueModePairing, forgedPairingManifest),
      /PersonaPairing: rogue_mode_pairing/,
    )
    const dual = v8FamilySpecOf('dual_tenant_abac')
    assert.ok(dual)
    const rogueSpecKind = {
      ...dual,
      kind: 'rogue_kind' as 'v8_family',
    }
    assert.throws(() => evaluateOracleAvailability(rogueSpecKind, single), /CapabilityOracleSpec/)
    const rogueBrowserManifest: RunCapabilityManifest = {
      ...multi,
      browser: 'rogue_browser' as RunCapabilityManifest['browser'],
    }
    const browserRoute = ROUTE_ORACLE_SPECS.find(r => r.settlement === 'browser_exec')
    assert.ok(browserRoute)
    assert.throws(
      () => evaluateOracleAvailability(browserRoute, rogueBrowserManifest),
      /CapabilityBrowserKind: rogue_browser/,
    )
    const mixedCaseV8: OracleSpec = {
      ...dual,
      canonicalName: ' Dual_Tenant_Abac ',
      modes: [],
    }
    assert.deepEqual(evaluateOracleAvailability(mixedCaseV8, single), {
      available: false,
      missing: ['distinct_tenants'],
    })
  })
})
