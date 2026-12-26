/**
 * Persona extra headers: every operator extra-header value is a primary exact-secret needle (fail closed; neither the
 * header name nor the value shape decides). A tenant / platform routing selector is exempt only when the operator
 * declares it as persona identity (`tenantRef`). Non-credential routing headers are not stripped from anonymous
 * controls; credential extra headers stay stripped fail-closed.
 *
 * Regressions: an operator `Finapp-Platform-TenantId: default` routing header scrubbed every `default` in LLM
 * output (the declared tenant is exempt), and pmr-1d0c1f3fdf0b: a name/shape filter left a short operator credential
 * under a non-auth-named header (`X-Partner-Pin: 4821`) unregistered and in plaintext.
 */
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'

import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import {
  createSecretNeedleBuilder,
  personaRoutingHeaders,
} from '../src/server/boundary/custody/vault-secret-needles.ts'
import { redactSecrets } from '../src/server/boundary/egress/sanitizer.ts'
import { attestedAnonReplayHeaders } from '../src/server/boundary/transport/broker-request-send.ts'
import type { WireCredentialProvenance } from '../src/server/core/ports/kernel-host-ports.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../src/server/proof-kernel/reflection.ts'

const hex = (n: number) => randomBytes(n).toString('hex')
const TENANT = 'Finapp-Platform-TenantId'
const PLACEHOLDER = '[persona:admin:secret]'
const identityExtra = (value: string) => ({ source: 'identity_extra', value }) as const

function persona(
  authKind: ResolvedPersona['authKind'],
  secret: string,
  extra: Record<string, string>,
  tenantRef: string | null = null,
): ResolvedPersona {
  return {
    id: `p-admin-${authKind}`,
    handle: 'admin',
    roleLabel: 'admin',
    originAllowlist: ['http://app.local'],
    authKind,
    headerName: authKind === 'cookie' ? 'Cookie' : null,
    secret,
    canaryMarkers: [],
    extraHeaders: custodyHeaderMap(extra),
    tenantRef,
  }
}

function needleValues(p: ResolvedPersona): string[] {
  const builder = createSecretNeedleBuilder()
  builder.addPersona(p, { refreshFromDisk: false })
  return builder.values()
}

describe('persona extra-header needle registration', () => {
  const bearer = `tok_${hex(16)}`
  const apiKey = `ak_${hex(16)}`
  const sid = hex(16)
  const partnerRef = `Zp${hex(12)}Q`
  const extras = {
    [TENANT]: 'default',
    Authorization: `Bearer ${bearer}`,
    'X-Api-Key': apiKey,
    'X-Partner-Ref': partnerRef,
  }
  const declared = persona('cookie', `sid=${sid}`, extras, 'default')

  it('a routing value the operator declared as the persona tenant never scrubs the common word', () => {
    assert.ok(!needleValues(declared).includes('default'), 'declared tenant registered as a needle')
    const builder = createSecretNeedleBuilder()
    builder.addPersona(declared, { refreshFromDisk: false })
    const text = 'use the default tenant; pageSize=default'
    assert.equal(redactSecrets(text, builder.build()), text)
  })

  it('an undeclared routing value stays a primary needle (fail closed)', () => {
    assert.ok(needleValues(persona('cookie', `sid=${sid}`, extras)).includes('default'))
  })

  it('a short credential under a non-auth-named header is a needle and is scrubbed', () => {
    for (const authKind of ['cookie', 'bearer', 'header', 'login'] as const) {
      const pin = String(1000 + (randomBytes(2).readUInt16BE() % 9000))
      const p = persona(
        authKind,
        `sec-${hex(8)}`,
        { 'X-Partner-Pin': pin, [TENANT]: 'default' },
        'default',
      )
      assert.ok(
        needleValues(p).includes(pin),
        `${authKind}: short extra-header credential not registered`,
      )
      const builder = createSecretNeedleBuilder()
      builder.addPersona(p, { refreshFromDisk: false })
      assert.ok(
        !redactSecrets(`pin=${pin}`, builder.build()).includes(pin),
        `${authKind}: pin leaked`,
      )
    }
  })

  it('credential extra headers and high-entropy values stay primary needles', () => {
    const values = needleValues(declared)
    for (const secret of [bearer, apiKey, sid, partnerRef]) {
      assert.ok(values.includes(secret), 'credential extra-header value missing from needles')
    }
    const builder = createSecretNeedleBuilder()
    builder.addPersona(declared, { refreshFromDisk: false })
    const scrubbed = redactSecrets(`key=${apiKey} auth=${bearer}`, builder.build())
    assert.ok(!scrubbed.includes(apiKey) && !scrubbed.includes(bearer))
  })

  it('a short Cookie extra header on a bearer persona stays a primary needle', () => {
    const cookieVal = hex(3)
    const values = needleValues(
      persona(
        'bearer',
        `tok_${hex(16)}`,
        { Cookie: `s=${cookieVal}`, [TENANT]: 'default' },
        'default',
      ),
    )
    assert.ok(values.includes(cookieVal))
    assert.ok(!values.includes('default'))
  })

  it('login personas: declared-tenant routing template is not a needle, a credential template is', () => {
    const authToken = hex(16)
    const values = needleValues(
      persona(
        'login',
        `pw-${hex(8)}`,
        { [TENANT]: 'default', 'X-Auth-Token': authToken },
        'default',
      ),
    )
    assert.ok(values.includes(authToken))
    assert.ok(!values.includes('default'))
  })
})

describe('anonymous control replay of persona extra headers', () => {
  const provenance: WireCredentialProvenance = {
    authenticated: true,
    source: 'persona_vault',
    sources: ['persona_vault'],
    personaHandle: 'admin',
    session: null,
    headerNames: ['authorization', 'finapp-platform-tenantid', 'x-api-key'],
    cookieNames: ['sid'],
    vaultCookieNames: ['sid'],
    jarCookieNames: [],
    vaultHeaderNames: ['authorization', 'finapp-platform-tenantid', 'x-api-key'],
    callerAuthHeaderNames: [],
    authMutated: false,
  }
  const redactedWire = {
    authorization: PLACEHOLDER,
    'x-api-key': PLACEHOLDER,
    cookie: `sid=${PLACEHOLDER}`,
    'finapp-platform-tenantid': 'default',
    accept: 'application/json',
  }
  const credentials = ['Authorization', 'X-Api-Key', 'Cookie']
  // The vault's routing attestation for this persona (what `resolvePersonas` stamps on its prove persona info).
  const routing = { 'finapp-platform-tenantid': identityExtra('default') }

  it('keeps the routing header the script sent and strips every credential header', () => {
    const probe = {
      [TENANT]: 'default',
      Authorization: 'Bearer script',
      'X-Api-Key': 'script-key',
      Cookie: 'sid=script',
      Accept: 'application/json',
    }
    const out = attestedAnonReplayHeaders(
      probe,
      { wireCredentialProvenance: provenance, requestHeaders: redactedWire },
      AUTH_OR_BYPASS_HEADER_RE,
      routing,
    )
    assert.equal(out.attested, true)
    assert.equal(out.headers[TENANT], 'default')
    assert.equal(out.headers['Accept'], 'application/json')
    for (const k of credentials) assert.ok(!(k in out.headers), `${k} replayed on anon control`)
  })

  it('restores a broker-injected routing header the script never sent', () => {
    const out = attestedAnonReplayHeaders(
      { Accept: 'application/json' },
      { wireCredentialProvenance: provenance, requestHeaders: redactedWire },
      AUTH_OR_BYPASS_HEADER_RE,
      routing,
    )
    assert.equal(out.headers['finapp-platform-tenantid'], 'default')
    assert.deepEqual(Object.keys(out.headers).sort(), ['Accept', 'finapp-platform-tenantid'])
  })

  it('never replays a redacted or credential-equal routing value', () => {
    const redacted = attestedAnonReplayHeaders(
      { [TENANT]: 'tenant-secretish-value' },
      {
        wireCredentialProvenance: provenance,
        requestHeaders: { ...redactedWire, 'finapp-platform-tenantid': PLACEHOLDER },
      },
      AUTH_OR_BYPASS_HEADER_RE,
      routing,
    )
    assert.deepEqual(redacted.headers, {})
    // Raw-recording transport: the credential value itself is a needle for every replayed value.
    const rawKey = `ak_${hex(16)}`
    const raw = attestedAnonReplayHeaders(
      { 'X-Trace-Note': `n:${rawKey}` },
      {
        wireCredentialProvenance: provenance,
        requestHeaders: { 'x-api-key': rawKey, 'finapp-platform-tenantid': rawKey },
      },
      AUTH_OR_BYPASS_HEADER_RE,
      { 'finapp-platform-tenantid': identityExtra(rawKey) },
    )
    assert.deepEqual(raw.headers, {})
  })

  it('unattested fact: static credential strip still applies, routing header kept', () => {
    const out = attestedAnonReplayHeaders(
      { [TENANT]: 'default', Authorization: 'Bearer x', 'X-Api-Key': 'k', Cookie: 'a=b' },
      undefined,
      AUTH_OR_BYPASS_HEADER_RE,
      routing,
    )
    assert.equal(out.attested, false)
    assert.deepEqual(out.headers, { [TENANT]: 'default' })
  })

  // pmr-3071e4896d40: a header-auth persona's primary credential under an operator-chosen name that matches no
  // credential keyword (short, so never a redaction needle) was replayed on the anonymous control.
  const CUSTOM = 'X-Customer-Ref'
  const customProvenance: WireCredentialProvenance = {
    ...provenance,
    headerNames: ['finapp-platform-tenantid', 'x-customer-ref'],
    cookieNames: [],
    vaultCookieNames: [],
    vaultHeaderNames: ['finapp-platform-tenantid', 'x-customer-ref'],
  }
  const customPersona: ResolvedPersona = {
    ...persona('header', 'c7', { [TENANT]: 'default' }, 'default'),
    headerName: CUSTOM,
  }

  it('the vault never attests a primary credential header as routing, whatever its name', () => {
    assert.deepEqual(personaRoutingHeaders(customPersona), {
      'finapp-platform-tenantid': identityExtra('default'),
    })
    const extras = {
      [TENANT]: 'default',
      Authorization: `Bearer ${hex(16)}`,
      'X-Partner-Ref': `Zp${hex(12)}Q`,
    }
    const cookiePersona = persona('cookie', `sid=${hex(16)}`, extras, 'default')
    assert.deepEqual(personaRoutingHeaders(cookiePersona), {
      'finapp-platform-tenantid': identityExtra('default'),
    })
    // pmr-1d0c1f3fdf0b parity: an undeclared routing value is a needle, so the vault never attests it.
    assert.deepEqual(personaRoutingHeaders(persona('cookie', `sid=${hex(16)}`, extras)), {})
    // A short non-keyword-named operator credential is never attested, whatever its shape.
    const pinned = persona(
      'header',
      'c7',
      { 'X-Partner-Pin': '4821', [TENANT]: 'default' },
      'default',
    )
    assert.deepEqual(personaRoutingHeaders(pinned), {
      'finapp-platform-tenantid': identityExtra('default'),
    })
  })

  it('strips an unredacted primary credential under a non-keyword attested name', () => {
    const wire = { 'x-customer-ref': 'c7', 'finapp-platform-tenantid': 'default', accept: '*/*' }
    const probes: Record<string, string>[] = [{ Accept: '*/*' }, { Accept: '*/*', [CUSTOM]: 'c7' }]
    for (const probe of probes) {
      const out = attestedAnonReplayHeaders(
        probe,
        { wireCredentialProvenance: customProvenance, requestHeaders: wire },
        AUTH_OR_BYPASS_HEADER_RE,
        personaRoutingHeaders(customPersona),
      )
      assert.deepEqual(out.headers, { Accept: '*/*', 'finapp-platform-tenantid': 'default' })
    }
  })

  it('an attested routing name whose wire value is not the declared value is stripped', () => {
    const out = attestedAnonReplayHeaders(
      { Accept: '*/*' },
      {
        wireCredentialProvenance: customProvenance,
        requestHeaders: { 'x-customer-ref': 'c7', 'finapp-platform-tenantid': 'c8' },
      },
      AUTH_OR_BYPASS_HEADER_RE,
      personaRoutingHeaders(customPersona),
    )
    assert.deepEqual(out.headers, { Accept: '*/*' })
  })
})
