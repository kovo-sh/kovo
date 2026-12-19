/**
 * Wave-9a custody / egress / ledger / canary-broker ADTs: isolated-session and cloned-persona custody headers, the
 * browser bundle's observed headers, raw HTTP/1 egress options, operation-intent decoding, canary hits, the persona
 * session sentinel and sibling-mint escrow all read the shared `HeaderBag` plane (case-insensitive reads go through
 * the shared `headerCI`); an inbound canary callback's headers are the branded `InboundCallbackHeaders` plane minted
 * only by `normalizeIncomingHeaders`. The scanner pin keeps the burned shapes gone.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { scanSource } from '../scripts/check-adt-primitive-debt.mts'
import { decodeOperationIntent } from '../src/server/boundary/ledger/operation-ledger.ts'
import { normalizeIncomingHeaders } from '../src/server/boundary/transport/canary-broker-callback.ts'
import { siblingMintedCredential } from '../src/server/boundary/transport/persona-sibling-escrow.ts'

test('decodeOperationIntent reads a mixed-case Content-Type through the shared header plane', () => {
  const boundary = 'w9aBoundary'
  const body = [
    `--${boundary}`,
    'Content-Disposition: form-data; name="avatar"; filename="a.png"',
    'Content-Type: image/png',
    '',
    'PNG',
    `--${boundary}`,
    'Content-Disposition: form-data; name="caption"',
    '',
    'hello',
    `--${boundary}--`,
    '',
  ].join('\r\n')
  const intent = decodeOperationIntent({
    url: new URL('http://127.0.0.1:13192/uploads'),
    method: 'POST',
    headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}` },
    body,
    secrets: [],
  })
  const slots = intent.bodyShape.filter(s => s.location === 'body')
  assert.deepEqual(
    slots.map(s => [s.name, s.valueType]),
    [
      ['avatar', 'file'],
      ['caption', 'string'],
    ],
  )
})

test('normalizeIncomingHeaders mints a lowercase, joined, credential-redacted callback plane', () => {
  const plane = normalizeIncomingHeaders({
    'content-encoding': 'gzip',
    'x-forwarded-for': ['10.0.0.1', '10.0.0.2'],
    authorization: 'Bearer w9a-canary-secret-token-value',
  })
  assert.equal(plane['content-encoding'], 'gzip')
  assert.equal(plane['x-forwarded-for'], '10.0.0.1, 10.0.0.2')
  assert.ok(!String(plane.authorization).includes('w9a-canary-secret-token-value'))
  delete plane['x-forwarded-for']
  assert.equal(plane['x-forwarded-for'], undefined)
})

test('siblingMintedCredential reads the carrier header case-insensitively via headerCI', () => {
  const carrier = {
    kind: 'header',
    header: 'X-Session-Key',
    bearer: false,
    current: 'old',
    adopt: () => {},
  } as const
  assert.equal(siblingMintedCredential(carrier, { 'x-session-KEY': '  k9  ' }), 'k9')
  assert.equal(siblingMintedCredential(carrier, { 'x-session-key': '   ' }), null)
})

test('scanner pin: the wave-9a header records stay burned', () => {
  const burned: Record<string, string[]> = {
    'src/server/boundary/custody/principal.ts': ['RegisterIsolatedSessionInput.headers'],
    'src/server/boundary/custody/vault-browser-session.ts': [
      'normalizeBrowserStorageBundle(extraObservedHeaders)',
    ],
    'src/server/boundary/egress/gateway.ts': ['EgressRawHttp1Options.headers'],
    'src/server/boundary/ledger/operation-ledger.ts': ['decodeOperationIntent(headers)'],
    'src/server/boundary/transport/canary-broker-callback.ts': ['normalizeIncomingHeaders()'],
    'src/server/boundary/transport/canary-broker-types.ts': ['CanaryHit.headers'],
    'src/server/boundary/transport/persona-session-sentinel.ts': [
      'PersonaSessionSentinel.personaHeaders',
    ],
    'src/server/boundary/transport/persona-sibling-escrow.ts': [
      'siblingMintedCredential(mintedHeaders)',
    ],
  }
  for (const [rel, symbols] of Object.entries(burned)) {
    const hits = scanSource(rel, readFileSync(rel, 'utf8'))
    for (const symbol of symbols)
      assert.ok(
        !hits.some(h => h.symbol === symbol),
        `${rel}: ${symbol} regressed to a primitive shape`,
      )
    assert.deepEqual(hits, [], `${rel}: no primitive-debt hits remain`)
  }
})
