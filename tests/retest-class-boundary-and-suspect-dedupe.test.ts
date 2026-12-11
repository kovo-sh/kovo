/**
 * Deep Audit R2 L01 P0-2 / L02 P0-3 / L08 P0-3. Hermetic and fast: no store, network, or Docker.
 *
 * - Retest class resolution goes through the canonical taxonomy (underscore-joined IDs included); an unresolved
 *   class still reaches the target-gone gate and fails closed.
 * - The unwired pause-aware `ActiveClock` is gone: run duration is the single wall-clock path.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { resolveRetestClassBoundary } from '../src/server/retest-class-boundary.ts'
import { assessRetestHealth, buildAgentScriptRetestInputs } from '../src/server/retest-health.ts'
import { VULN_TAXONOMY } from '../src/vuln-taxonomy.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = 'https://app.example.test'
const cleanAttempt = [
  { exitCode: 0, signaturesValid: true, nonceMismatch: false, oraclePassed: false },
]

/** Control arm denied (no served entitled control) and a target-gone-shaped 404 probe. */
const goneProbeNoServedControl = [
  {
    exchangeId: 'c1',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/t/1',
    status: 403,
    body: '{}',
    sessionRole: 'control' as const,
    personaHandle: 'owner_a',
  },
  {
    exchangeId: 'p1',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/t/1',
    status: 404,
    body: '{}',
    sessionRole: 'probe' as const,
    personaHandle: 'member_b',
  },
]

function assessFor(vulnClass: string | null) {
  const inputs = buildAgentScriptRetestInputs({
    confirmed: false,
    verdictReason: 'claim_not_reproduced',
    attempts: cleanAttempt,
    exchanges: goneProbeNoServedControl,
    vulnClass,
  })
  return { inputs, health: assessRetestHealth(inputs.baseline, inputs.probeArms, inputs.session) }
}

describe('retest class boundary resolves through the canonical taxonomy', () => {
  test('every canonical taxonomy ID resolves to an explicit boundary kind', () => {
    for (const entry of VULN_TAXONOMY) {
      const boundary = resolveRetestClassBoundary(entry.id)
      assert.notEqual(boundary, 'unresolved', entry.id)
      for (const alias of entry.aliases)
        assert.notEqual(resolveRetestClassBoundary(alias), 'unresolved', alias)
    }
  })

  test('underscore-joined tenancy IDs are access boundaries (regex \\b guessing missed them)', () => {
    for (const id of [
      'cross_tenant_data_access',
      'dual_tenant_abac',
      'tenant_isolation_bypass',
      'bola',
      'bfla',
    ]) {
      assert.equal(resolveRetestClassBoundary(id), 'access_read', id)
    }
    assert.equal(resolveRetestClassBoundary('missing_authentication'), 'auth_boundary')
    assert.equal(resolveRetestClassBoundary('auth_bypass'), 'auth_boundary')
    assert.equal(resolveRetestClassBoundary('open_redirect'), 'redirect')
    assert.equal(resolveRetestClassBoundary('sqli'), 'other')
  })

  for (const vulnClass of ['cross_tenant_data_access', 'dual_tenant_abac']) {
    test(`${vulnClass}: a 404 probe without a served entitled control never certifies a fix`, () => {
      const { inputs, health } = assessFor(vulnClass)
      assert.equal(inputs.baseline.accessBoundary, true)
      assert.equal(inputs.probeArms.requireDefinitiveDenial, true)
      assert.equal(health.healthy, false)
      assert.equal(health.failureReason, 'baseline_unhealthy')
    })
  }

  for (const vulnClass of ['not_a_registered_class', null]) {
    test(`unresolved class ${String(vulnClass)} fails closed at the target-gone gate`, () => {
      assert.equal(resolveRetestClassBoundary(vulnClass), 'unresolved')
      const { inputs, health } = assessFor(vulnClass)
      assert.equal(inputs.baseline.accessBoundary, true)
      assert.equal(health.healthy, false)
      assert.equal(health.failureReason, 'baseline_unhealthy')
    })
  }

  test('resolved non-boundary class keeps the target-gone gate off', () => {
    assert.equal(assessFor('sqli').inputs.baseline.accessBoundary, false)
  })
})

describe('run duration has a single wall-clock path (unwired ActiveClock removed)', () => {
  test('active-clock module is deleted and nothing under src/ or worker/ references it', () => {
    assert.equal(
      existsSync(join(REPO_ROOT, 'src/server/orchestration/scope/active-clock.ts')),
      false,
    )
    const offenders: string[] = []
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        if (name === 'node_modules') continue
        const full = join(dir, name)
        if (statSync(full).isDirectory()) walk(full)
        else if (
          /\.(?:ts|mts)$/.test(name) &&
          /active-clock|ActiveClock|AssignmentClock/.test(readFileSync(full, 'utf8'))
        )
          offenders.push(full)
      }
    }
    for (const root of ['src', 'worker'])
      if (existsSync(join(REPO_ROOT, root))) walk(join(REPO_ROOT, root))
    assert.deepEqual(offenders, [])
  })
})
