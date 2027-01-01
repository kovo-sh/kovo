/**
 * The broker's wire fingerprint drops the persona label beside a credential, so everything that tells two principals
 * apart must be in the hash: the whole `Cookie` value (never the clipped prefix), and the vault's selector headers when
 * the only credential is a cookie the app set in the jar. Twins: one principal behind two labels still reads as one.
 *
 * Defensive QA verification only: pure in-process host primitives, no network.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HEADER_VALUE_CEILING_CHARS } from '../src/server/boundary/egress/gateway-types.ts'
import { scrubOutboundRequestPlane } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'
import { buildWireCredentialProvenance } from '../src/server/boundary/transport/broker-types.ts'

interface Hop {
  readonly persona: string
  readonly jar?: Readonly<Record<string, string>>
  readonly vault?: Readonly<Record<string, string>>
  readonly vaultHeaders?: Readonly<Record<string, string>>
}

/** The fingerprint of one hop, jar cookies ahead of vault cookies as the broker merges them. */
function fingerprintOf({ persona, jar = {}, vault = {}, vaultHeaders = {} }: Hop): string {
  const cookies = { ...jar, ...vault }
  const cookie = Object.entries(cookies)
    .map(([k, v]) => `${k}=${v}`)
    .join('; ')
  const outboundHeaders = { accept: 'text/html', ...vaultHeaders, ...(cookie ? { cookie } : {}) }
  const { credentialFingerprint } = scrubOutboundRequestPlane({
    outboundHeaders,
    effectiveSecrets: [],
    injectedCsrfHeaderName: undefined,
    personaHandle: persona,
    provenance: buildWireCredentialProvenance({
      outboundHeaders,
      vaultHeaderNames: Object.keys(vaultHeaders),
      vaultCookieNames: Object.keys(vault),
      jarCookieNames: Object.keys(jar),
      mergedCookieNames: Object.keys(cookies),
      personaHandle: persona,
      session: null,
      authMutated: false,
    }),
  })
  assert.ok(credentialFingerprint)
  return credentialFingerprint
}

describe('wire fingerprint: cookies longer than the header ceiling', () => {
  const jar = { consent: 'c'.repeat(HEADER_VALUE_CEILING_CHARS) }

  it('keeps two vault sessions behind one long shared cookie prefix apart', () => {
    assert.notEqual(
      fingerprintOf({ persona: 'alice', jar, vault: { sid: 'alice-1' } }),
      fingerprintOf({ persona: 'bob', jar, vault: { sid: 'bob-1' } }),
    )
  })

  it('twin: two labels on one session behind that prefix are one principal', () => {
    assert.equal(
      fingerprintOf({ persona: 'alice', jar, vault: { sid: 'shared-1' } }),
      fingerprintOf({ persona: 'bob', jar, vault: { sid: 'shared-1' } }),
    )
  })
})

describe('wire fingerprint: personas the vault tells apart by a selector header', () => {
  const jar = { locale: 'en' }

  for (const name of ['x-tenant-id', 'x-role', 'x-impersonate-user']) {
    it(`keeps them apart when both jars hold the same app cookie (${name})`, () => {
      assert.notEqual(
        fingerprintOf({ persona: 'alice', jar, vaultHeaders: { [name]: 'a' } }),
        fingerprintOf({ persona: 'bob', jar, vaultHeaders: { [name]: 'b' } }),
      )
    })
  }

  it('twin: two labels sending the same selector and cookie are one principal', () => {
    const vaultHeaders = { 'x-tenant-id': 't-a' }
    assert.equal(
      fingerprintOf({ persona: 'alice', jar, vaultHeaders }),
      fingerprintOf({ persona: 'bob', jar, vaultHeaders }),
    )
  })

  it('twin: one vault session or token used in two tenants is one principal', () => {
    const inTenant = (persona: string, tenant: string, own: Partial<Hop>): string =>
      fingerprintOf({
        ...{ persona, jar, ...own },
        vaultHeaders: { 'x-tenant-id': tenant, ...own.vaultHeaders },
      })
    for (const own of [
      { vault: { sid: 'shared-1' } },
      { vaultHeaders: { authorization: 'Bearer shared-1' } },
    ])
      assert.equal(inTenant('alice', 't-a', own), inTenant('bob', 't-b', own))
  })

  it('twin: a rotating vault anti-forgery header never splits one jar session', () => {
    const withToken = (token: string): string =>
      fingerprintOf({
        ...{ persona: 'alice', jar: { sid: 'alice-1' } },
        vaultHeaders: { 'x-csrf-token': token },
      })
    assert.equal(withToken('token-1'), withToken('token-2'))
  })
})
