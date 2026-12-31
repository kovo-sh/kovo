/**
 * Rung-1 guard for `ORACLE_SPEC_REGISTRY` (C48 W0): the registry is the one oracle manifest. Routes, catalog
 * dialects and mint kinds are derived from it 1:1, `parseProveJsonPath` is the one JSON path grammar, the
 * signed_url_upload_policy / protocol_state sub-oracles are routable and documented, and xss_* route browser_exec.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  ORACLE_SPEC_REGISTRY,
  parseProveJsonPath,
  ROUTE_ORACLE_SPECS,
  SDK_MINT_SPECS,
} from '../src/server/verify/coding-prove/index.ts'
import {
  ALLOWED_MINT_KINDS,
  buildProveDialectsCatalog,
  DEFAULT_PROVE_DIALECTS_CATALOG,
} from '../src/server/verify/coding-prove/prove-dialects-catalog.ts'
import {
  CANONICAL_PROVE_ORACLES,
  describeOracles,
  oracleNotRoutableHint,
  resolveOracleRoute,
  settledKernelClass,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { REGISTERED_V8_FAMILIES } from '../src/server/oracle-spec.ts'

describe('ORACLE_SPEC_REGISTRY bijection', () => {
  it('route specs map 1:1 onto ORACLE_ROUTES / describeOracles() in table order', () => {
    const routeNames = ORACLE_SPEC_REGISTRY.filter(s => s.kind === 'route').map(
      s => s.canonicalName,
    )
    assert.deepEqual(routeNames, [...CANONICAL_PROVE_ORACLES])
    assert.deepEqual(
      describeOracles().map(d => d.canonical),
      routeNames,
    )
    for (const d of describeOracles()) {
      const spec = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === d.canonical)!
      assert.equal(d.spec, spec)
      assert.deepEqual(d.aliases, spec.aliases)
      assert.equal(d.settlement, spec.settlement)
      assert.deepEqual(
        d.dialects.map(x => x.id),
        spec.modes.map(m => m.dialectId),
        `${d.canonical} dialects are exactly its registry modes`,
      )
      for (const n of [d.canonical, ...d.aliases]) assert.equal(resolveOracleRoute(n), d, n)
    }
  })

  it('catalog dialects are the registry modes; mint kinds are the dialect-premise SDK mints', () => {
    const modes = ROUTE_ORACLE_SPECS.flatMap(s => s.modes.map(m => m.dialectId))
    assert.deepEqual(
      DEFAULT_PROVE_DIALECTS_CATALOG.dialects.map(d => d.id),
      modes,
    )
    const premise = Object.entries(SDK_MINT_SPECS)
      .filter(([, v]) => v.dialectPremise)
      .map(([k]) => k)
    assert.deepEqual([...ALLOWED_MINT_KINDS].sort(), premise.sort())
    assert.equal(SDK_MINT_SPECS.booleanOperands.returns, 'record')
    assert.ok(!ALLOWED_MINT_KINDS.has('booleanOperands'))
  })

  it('cross_tenant_write carries the tenancy write / delete dialects (no empty tenancy parent)', () => {
    const write = resolveOracleRoute('cross_tenant_write')!
    assert.deepEqual(
      write.dialects.map(d => d.mode),
      ['write', 'delete', 'secondary_fk_write', 'derived_copy'],
    )
    assert.deepEqual(
      resolveOracleRoute('tenancy_canary')!.dialects.map(d => d.mode),
      ['read'],
    )
    assert.equal(resolveOracleRoute('singleton_subresource_write'), write)
  })

  it('lists every registered v8 family beside the routes', () => {
    const v8 = ORACLE_SPEC_REGISTRY.filter(s => s.kind === 'v8_family').map(s => s.canonicalName)
    // `economic_conservation` settles on its own route row, so the registry never lists it twice.
    assert.deepEqual(
      v8,
      [...REGISTERED_V8_FAMILIES].filter(f => f !== 'economic_conservation'),
    )
    assert.equal(resolveOracleRoute('economic_conservation')?.canonical, 'economic_conservation')
  })
})

describe('required oracles are routable and documented', () => {
  const documented = (name: string): void => {
    const route = resolveOracleRoute(name)
    assert.ok(route, `${name} routable`)
    assert.ok(route.spec.summary.length > 0, `${name} summary`)
    const m = route.spec.modes.find(x => x.mode === name) ?? route.spec.modes[0]
    assert.ok(m, `${name} has a mode contract`)
    assert.ok(m.requiredRoles.length > 0, `${name} roles`)
    assert.ok(m.exampleScript.includes('kovo.'), `${name} example`)
    for (const [, path] of m.exampleScript.matchAll(/'(\/[^']*)'/g))
      assert.match(path!, /^\/(?:srv\/)?fixture-[a-d]\b/, `${name} neutral route ${path}`)
  }

  it('xss_* are one registry route settled by browser_exec (no side table); browser_exec is no oracle name, only a mint', () => {
    for (const name of ['xss_stored', 'xss_reflected', 'XSS_DOM ']) {
      const route = resolveOracleRoute(name)!
      assert.equal(route.canonical, 'xss_stored', name)
      assert.equal(route.settlement, 'browser_exec', name)
      assert.equal(route.kernelVulnClass, 'browser_exec', name)
    }
    assert.deepEqual(resolveOracleRoute('xss_stored')!.aliases, ['xss_reflected', 'xss_dom'])
    assert.ok(CANONICAL_PROVE_ORACLES.includes('xss_stored'))
    assert.equal(resolveOracleRoute('browser_exec'), null)
    // The sink nonce is a host-tracked handle mint, never a catalog dialect premise (no side route).
    const nonce = SDK_MINT_SPECS.browserExecNonce
    assert.equal(nonce.returns, 'handle')
    assert.equal(nonce.dialectPremise, false)
    assert.ok(!ALLOWED_MINT_KINDS.has('browserExecNonce'))
  })

  it('settledKernelClass reads mode, then oracle name, then registry modes; fails closed outside the domain', () => {
    const computeExpr = { ssti: true, cmdi: true, code_eval: true } as const
    const queryDiff = { sqli_boolean: true, sqli_error: true, nosqli: true } as const
    assert.equal(settledKernelClass('compute_expr', undefined, computeExpr), 'ssti')
    assert.equal(settledKernelClass('compute_expr', 'stored', computeExpr), 'ssti')
    assert.equal(settledKernelClass('cmdi', 'stored', computeExpr), 'cmdi')
    assert.equal(settledKernelClass('template_eval', 'code_eval', computeExpr), 'code_eval')
    assert.equal(settledKernelClass('query_differential', undefined, queryDiff), 'sqli_boolean')
    assert.equal(settledKernelClass(' NoSQLi', undefined, queryDiff), 'nosqli')
    assert.equal(settledKernelClass('boolean', 'sqli_error', queryDiff), 'sqli_error')
    assert.equal(settledKernelClass('xss_stored', undefined, queryDiff), null)
    assert.equal(settledKernelClass('no_such_oracle', 'bogus', queryDiff), null)
  })

  it('route specs carry no stale lease metadata', () => {
    for (const r of ROUTE_ORACLE_SPECS) assert.ok(!Object.hasOwn(r, 'readOnly'), r.canonicalName)
  })

  it('signed_url_upload_policy and the seven protocol_state routes', () => {
    const signed = resolveOracleRoute('signed_url_upload_policy')!
    assert.equal(signed.settlement, 'signed_url_upload_policy')
    assert.ok(signed.spec.summary.length > 0 && (signed.note ?? '').includes('kovo.args.mintedUrl'))
    assert.equal(resolveOracleRoute('protocol_state'), null, 'the settlement is no route')
    for (const sub of [
      'jwt_oauth_bypass',
      'csrf_bypass',
      'serial_twin_race',
      'authority_twin_mass_assign',
      'step_up_bypass',
      'mixed_op_race',
      'prerequisite_omission',
    ]) {
      const route = resolveOracleRoute(sub)!
      assert.deepEqual([route.canonical, route.settlement], [sub, 'protocol_state'])
      assert.deepEqual(
        route.dialects.map(d => d.mode),
        [sub],
      )
      // The workflow example reaches its fresh state through built routes, which the literal-route check cannot read.
      if (sub !== 'prerequisite_omission') documented(sub)
    }
  })

  it('a mint-free dialect still needs an anonymous denied control or a host witness', () => {
    const [spec] = ROUTE_ORACLE_SPECS
    assert.ok(spec?.modes[0])
    const bare = { ...spec.modes[0], requiredMints: [], requiresAnonControl: false }
    assert.throws(
      () =>
        buildProveDialectsCatalog([{ ...spec, modes: [{ ...bare, requiresHostWitness: false }] }]),
      /anonymous denied control/,
    )
    const witnessed = buildProveDialectsCatalog([
      { ...spec, modes: [{ ...bare, requiresHostWitness: true }] },
    ])
    assert.equal(witnessed.dialects[0]?.requiresHostWitness, true)
  })

  it('not-routable hint lists every canonical oracle and guesses no closest name', () => {
    const hint = oracleNotRoutableHint('cross_tenant_raed')
    assert.match(hint, /"cross_tenant_raed" is not a routable oracle/)
    for (const name of CANONICAL_PROVE_ORACLES) assert.ok(hint.includes(name), name)
    assert.doesNotMatch(hint, /[Cc]losest/)
  })
})

describe('parseProveJsonPath', () => {
  it('accepts RFC 6901, dotted and array forms identically', () => {
    for (const raw of ['/a/0/b', 'a.0.b', ['a', '0', 'b']] as const)
      assert.deepEqual(parseProveJsonPath(raw), ['a', '0', 'b'])
  })

  it('unescapes RFC 6901 ~1 / ~0 and keeps dots inside pointer segments', () => {
    assert.deepEqual(parseProveJsonPath('/a~1b/c~0d/e.f'), ['a/b', 'c~d', 'e.f'])
  })

  it('fails closed on empty, whitespace, bad escape and non-string input', () => {
    for (const bad of ['', '/', 'a..b', '/a//b', 'a. b', '/a~2', []])
      assert.throws(() => parseProveJsonPath(bad), TypeError, JSON.stringify(bad))
    assert.throws(() => parseProveJsonPath([1] as unknown as string[]), TypeError)
  })
})
