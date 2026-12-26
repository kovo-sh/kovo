import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import assert from 'node:assert/strict'
import test from 'node:test'

import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { redactExactValues } from '../src/server/redact.ts'

// Synthetic benign fixture values only.
const BEARER = 'kovo-test-bearer-3f9a7c21d4e8'
const COOKIE_SID = 'kovo-test-sid-91be47c0aa52'

function persona(overrides: Partial<ResolvedPersona>): ResolvedPersona {
  return {
    id: `p-${overrides.handle ?? 'x'}`,
    handle: 'principal_a',
    roleLabel: 'admin',
    originAllowlist: ['http://127.0.0.1:1'],
    authKind: 'bearer',
    headerName: null,
    secret: BEARER,
    canaryMarkers: [],
    ...overrides,
  }
}

function needlesFor(...personas: ResolvedPersona[]) {
  const builder = createSecretNeedleBuilder()
  for (const p of personas) builder.addPersona(p, { refreshFromDisk: false })
  return builder.build()
}

test('persona role labels stay readable while real credentials are scrubbed', () => {
  const secrets = needlesFor(
    persona({
      extraHeaders: custodyHeaderMap({ 'X-Role': 'admin', 'x-api-key': 'kovo-test-key-55d1e0' }),
    }),
    persona({
      handle: 'principal_b',
      roleLabel: 'viewer',
      authKind: 'cookie',
      secret: `role=viewer; sid=${COOKIE_SID}`,
    }),
  )
  const values = secrets.map(s => s.value)
  for (const label of ['admin', 'viewer', 'principal_a', 'principal_b']) {
    assert.ok(!values.includes(label), `identity label ${label} must not be an exact needle`)
  }

  const text = `principal_a has role admin (Bearer ${BEARER}); principal_b role viewer sid=${COOKIE_SID}; key kovo-test-key-55d1e0`
  const once = redactExactValues(text, secrets)
  assert.match(once, /principal_a has role admin/)
  assert.match(once, /principal_b role viewer/)
  for (const secret of [BEARER, COOKIE_SID, 'kovo-test-key-55d1e0']) {
    assert.ok(!once.includes(secret), 'credential value leaked')
  }
  assert.ok(once.includes('[persona:principal_a:secret]'))
  assert.ok(once.includes('[persona:principal_b:secret]'))
  assert.equal(redactExactValues(once, secrets), once)
})

test('redaction never re-wraps an emitted persona placeholder', () => {
  // Primary credentials that are substrings of the default placeholder grammar.
  for (const secret of ['principal', 'secret', 'persona', 'cipal_a:s']) {
    const secrets = needlesFor(persona({ secret, roleLabel: 'member' }))
    const text = `login used ${secret} then echoed ${secret} back`
    const once = redactExactValues(text, secrets)
    const twice = redactExactValues(once, secrets)
    assert.equal(twice, once, `not idempotent for needle ${secret}`)
    assert.ok(!/\[persona:\[persona:/.test(twice), 'nested persona placeholder')
    assert.ok(!once.includes(secret), 'credential must still be scrubbed (fail closed)')
    for (const { placeholder } of secrets) {
      assert.ok(
        !placeholder.includes(secret),
        `placeholder ${placeholder} discloses the credential`,
      )
    }
  }
})

test('a credential equal to the persona handle never re-wraps a literal placeholder', () => {
  const secrets = needlesFor(persona({ secret: 'principal_a', roleLabel: 'admin' }))
  const text = 'Cookie: [persona:principal_a:secret] for principal_a (admin)'
  const once = redactExactValues(text, secrets)
  assert.equal(once, text)
  assert.equal(redactExactValues(once, secrets), once)
})

test('non-colliding personas keep the handle-bearing placeholder', () => {
  const secrets = needlesFor(persona({}))
  assert.deepEqual([...new Set(secrets.map(s => s.placeholder))], ['[persona:principal_a:secret]'])
})

test('a credential of any auth-scheme scrubs its bare token, never only Bearer', () => {
  const token = 'kovo-test-token-8c2e51f0b7a4'
  const apiKey = 'kovo-test-apikey-d93a06e1c5f2'
  const param = 'kovo-test-param-47b1e9a0c3d6'
  const secrets = needlesFor(
    persona({
      authKind: 'header',
      headerName: 'Authorization',
      secret: `Token ${token}`,
      extraHeaders: custodyHeaderMap({
        'X-Upstream-Auth': `ApiKey ${apiKey}`,
        'X-Proxy-Auth': `Token token="${param}"`,
      }),
    }),
  )
  const echoed = JSON.stringify({ token, apiKey, param })
  const out = redactExactValues(echoed, secrets)
  for (const bare of [token, apiKey, param])
    assert.ok(!out.includes(bare), `bare credential ${bare} leaked: ${out}`)
})

test('a credential with surrounding whitespace scrubs the OWS-trimmed wire form', () => {
  const secret = 'kovo-test-padded-6e0d2a9b41f7'
  const secrets = needlesFor(
    persona({ authKind: 'header', headerName: 'X-Api-Key', secret: `  ${secret}  ` }),
  )
  assert.ok(!redactExactValues(`key=${secret};`, secrets).includes(secret))
})
