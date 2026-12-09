/**
 * Rung-1: `auth_bypass` is an advertised, routable single-request prove oracle (terminal settlement through the
 * kernel `auth_bypass` vulnClass) with a universal catalog dialect: an anonymous denied control arm plus a
 * client-supplied identity header/cookie probe arm, no minted canary.
 */
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import {
  DEFAULT_PROVE_DIALECTS_CATALOG,
  parseProveDialectsCatalog,
  PROVE_DIALECTS_SCHEMA,
} from '../src/server/verify/coding-prove/prove-dialects-catalog.ts'
import {
  CANONICAL_PROVE_ORACLES,
  describeOracles,
  resolveOracleRoute,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'

describe('auth_bypass prove route', () => {
  const rt = createKovoScanRuntime({ target: 'http://127.0.0.1:9' })
  after(() => rt.dispose())

  it('listOracles() and resolveOracleRoute advertise the canonical terminal auth_bypass route', () => {
    assert.ok(CANONICAL_PROVE_ORACLES.includes('auth_bypass'))
    assert.ok(rt.kernel.listOracles().includes('auth_bypass'))
    const route = resolveOracleRoute(' AUTH_BYPASS ')
    assert.ok(route)
    assert.equal(route.canonical, 'auth_bypass')
    assert.equal(route.settlement, 'terminal')
    assert.equal(route.kernelVulnClass, 'auth_bypass')
    assert.equal(
      describeOracles().filter(
        r => r.kernelVulnClass === 'auth_bypass' && r.canonical === 'auth_bypass',
      ).length,
      1,
    )
  })

  it('joins exactly one mint-free, anon-control dialect onto the auth_bypass route', () => {
    const route = resolveOracleRoute('auth_bypass')
    assert.ok(route)
    assert.equal(route.dialects.length, 1)
    const [d] = route.dialects
    assert.ok(d)
    assert.equal(DEFAULT_PROVE_DIALECTS_CATALOG.byId.get('auth_bypass_client_identity'), d)
    assert.equal(d.oracle, 'auth_bypass')
    assert.equal(d.mode, 'client_supplied_identity')
    assert.deepEqual([...d.mintKinds], [])
    assert.equal(d.requiresAnonControl, true)
  })

  it('fails closed on a mint-free dialect that drops the anonymous denied control', () => {
    const dialect = { id: 'x', oracle: 'auth_bypass', mode: 'm', mintKinds: [] }
    assert.throws(
      () =>
        parseProveDialectsCatalog({
          schema: PROVE_DIALECTS_SCHEMA,
          dialects: [{ ...dialect, requiresAnonControl: false }],
        }),
      /must require an anonymous denied control/,
    )
    const ok = parseProveDialectsCatalog({
      schema: PROVE_DIALECTS_SCHEMA,
      dialects: [{ ...dialect, requiresAnonControl: true }],
    })
    assert.equal(ok.dialects.length, 1)
  })
})
