/**
 * Council c74 F5: an operator-declared routing header whose name the bypass grammar matches (`X-Tenant-Id`) rides the
 * anonymous control and never becomes a secret needle, while every undeclared bypass / credential header is stripped.
 *
 * pmr-ff3efa83618b: the relaxed name gate applies only to `declared_routing` attestations (names that passed the
 * vault's load-time credential-name floor). An identity-valued extra header (`X-Forwarded-User: <handle>`) is attested
 * as `identity_extra` and stays under the bypass grammar, so the anonymous control never carries an identity carrier.
 */
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { personaRoutingHeaders } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { attestedAnonReplayHeaders } from '../src/server/boundary/transport/broker-request-send.ts'
import type { WireCredentialProvenance } from '../src/server/core/ports/kernel-host-ports.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../src/server/proof-kernel/reflection.ts'

const PLACEHOLDER = '[persona:admin:secret]'
const declared = (value: string) => ({ source: 'declared_routing', value }) as const
const identityExtra = (value: string) => ({ source: 'identity_extra', value }) as const

function provenance(names: readonly string[]): WireCredentialProvenance {
  return {
    authenticated: true,
    source: 'persona_vault',
    sources: ['persona_vault'],
    personaHandle: 'admin',
    session: null,
    headerNames: [...names],
    cookieNames: ['sid'],
    vaultCookieNames: ['sid'],
    jarCookieNames: [],
    vaultHeaderNames: [...names],
    callerAuthHeaderNames: [],
    authMutated: false,
  }
}

const SPOOFS = {
  'X-Forwarded-For': '10.0.0.1',
  'X-Real-IP': '10.0.0.1',
  'X-Admin': 'true',
  'X-Role': 'admin',
  'X-Impersonate-User': 'root',
  'X-Bypass-Auth': '1',
  'X-Auth-User': 'admin',
}

describe('c74 F5 declared routingHeaders on anonymous replay', () => {
  const fact = {
    wireCredentialProvenance: provenance(['authorization', 'x-tenant-id']),
    requestHeaders: {
      authorization: PLACEHOLDER,
      cookie: `sid=${PLACEHOLDER}`,
      'x-tenant-id': 'default',
      accept: 'application/json',
      'x-view': 'default-list',
    },
  }

  it('a declared X-Tenant-Id survives and its value never poisons the secret needles', () => {
    const out = attestedAnonReplayHeaders(
      {
        'X-Tenant-Id': 'default',
        Authorization: 'Bearer script',
        Cookie: 'sid=script',
        Accept: 'application/json',
        'X-View': 'default-list',
      },
      fact,
      AUTH_OR_BYPASS_HEADER_RE,
      { 'X-Tenant-Id': declared('default') },
    )
    assert.equal(out.attested, true)
    assert.deepEqual(out.headers, {
      'X-Tenant-Id': 'default',
      Accept: 'application/json',
      'X-View': 'default-list',
    })
  })

  it('a declared routing header the script never sent is restored from the broker wire', () => {
    const out = attestedAnonReplayHeaders(
      { Accept: 'application/json' },
      fact,
      AUTH_OR_BYPASS_HEADER_RE,
      { 'x-tenant-id': declared('default') },
    )
    assert.deepEqual(out.headers, { Accept: 'application/json', 'x-tenant-id': 'default' })
  })

  it('a declared name whose wire value differs from the declared value is stripped', () => {
    const out = attestedAnonReplayHeaders(
      { 'X-Tenant-Id': 'other', Accept: 'application/json' },
      { ...fact, requestHeaders: { ...fact.requestHeaders, 'x-tenant-id': 'other' } },
      AUTH_OR_BYPASS_HEADER_RE,
      { 'x-tenant-id': declared('default') },
    )
    assert.deepEqual(out.headers, { Accept: 'application/json' })
  })

  it('undeclared X-Tenant-Id and every spoofing / credential header stay stripped (0% FP)', () => {
    const probe = {
      'X-Tenant-Id': 'default',
      Authorization: 'Bearer x',
      Cookie: 'sid=x',
      ...SPOOFS,
      Accept: 'application/json',
    }
    for (const wireFact of [undefined, fact]) {
      const out = attestedAnonReplayHeaders(probe, wireFact, AUTH_OR_BYPASS_HEADER_RE, {})
      assert.deepEqual(out.headers, { Accept: 'application/json' })
    }
    // Declaring one routing header never relaxes stripping for the other, undeclared, bypass headers.
    const out = attestedAnonReplayHeaders(probe, fact, AUTH_OR_BYPASS_HEADER_RE, {
      'x-tenant-id': declared('default'),
    })
    assert.deepEqual(out.headers, { 'X-Tenant-Id': 'default', Accept: 'application/json' })
  })

  it('a credential-named routing declaration is never honoured, even when broker-attested', () => {
    const out = attestedAnonReplayHeaders(
      { Authorization: 'Bearer x', Accept: '*/*' },
      {
        wireCredentialProvenance: provenance(['authorization']),
        requestHeaders: { authorization: 'Bearer x', accept: '*/*' },
      },
      AUTH_OR_BYPASS_HEADER_RE,
      { authorization: declared('Bearer x') },
    )
    assert.deepEqual(out.headers, { Accept: '*/*' })
  })

  it('an unattested fact keeps the static bypass strip for a declared X-Tenant-Id', () => {
    const out = attestedAnonReplayHeaders(
      { 'X-Tenant-Id': 'default' },
      undefined,
      AUTH_OR_BYPASS_HEADER_RE,
      { 'x-tenant-id': declared('default') },
    )
    assert.deepEqual(out.headers, {})
  })

  it('an identity-valued extra header under a bypass-grammar name never rides the anonymous control', () => {
    for (const [name, value] of [
      ['x-forwarded-user', 'admin'],
      ['x-role', 'admin'],
      ['x-remote-user', 'admin'],
      ['x-impersonate-user', 'admin'],
      ['x-tenant-id', 'default'],
    ] as const) {
      const out = attestedAnonReplayHeaders(
        { [name]: value, Accept: 'application/json' },
        {
          wireCredentialProvenance: provenance(['authorization', name]),
          requestHeaders: { authorization: PLACEHOLDER, [name]: value, accept: 'application/json' },
        },
        AUTH_OR_BYPASS_HEADER_RE,
        { [name]: identityExtra(value) },
      )
      assert.deepEqual(out.headers, { Accept: 'application/json' }, `${name} replayed anonymously`)
    }
  })

  it('a trusted-header persona (X-Forwarded-User: <handle>) is stripped end to end via the vault attestation', () => {
    const persona: ResolvedPersona = {
      id: 'p-admin',
      handle: 'admin',
      roleLabel: 'admin',
      tenantRef: 'default',
      originAllowlist: ['http://app.local'],
      authKind: 'cookie',
      headerName: 'Cookie',
      secret: 'sid=0123456789abcdef0123456789abcdef',
      canaryMarkers: [],
      extraHeaders: custodyHeaderMap({
        'X-Forwarded-User': 'admin',
        'X-Platform-Tenant': 'default',
      }),
    }
    const routing = personaRoutingHeaders(persona)
    assert.deepEqual(routing, {
      'x-forwarded-user': identityExtra('admin'),
      'x-platform-tenant': identityExtra('default'),
    })
    const names = ['x-forwarded-user', 'x-platform-tenant']
    const out = attestedAnonReplayHeaders(
      { Accept: '*/*' },
      {
        wireCredentialProvenance: provenance(names),
        requestHeaders: {
          cookie: `sid=${PLACEHOLDER}`,
          'x-forwarded-user': 'admin',
          'x-platform-tenant': 'default',
          accept: '*/*',
        },
      },
      AUTH_OR_BYPASS_HEADER_RE,
      routing,
    )
    // The non-bypass identity-valued routing selector still rides; the identity carrier never does.
    assert.deepEqual(out.headers, { Accept: '*/*', 'x-platform-tenant': 'default' })
  })
})
