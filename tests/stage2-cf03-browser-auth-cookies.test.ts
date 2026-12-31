/**
 * Browser sign-in cookie custody without a browser: which recorded `Set-Cookie` lines attest a jar cookie's issued
 * `SameSite`, and which claims never do. The real sign-in driver runs in
 * `tests/ui/stage2-cf03-browser-auth-cookies-real-browser.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import {
  attestIssuedSameSite,
  cookiesIssuedBy,
} from '../src/server/boundary/auth/issued-same-site.ts'
import { scopeToPersona, decodeCapture } from '../src/server/boundary/custody/vault.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault.ts'

describe('wire attestation fails closed', () => {
  const jar = {
    name: 'sid',
    value: 'v1',
    domain: 'app-a.test',
    path: '/',
    sameSite: 'Lax' as const,
  }
  const issuing = (...lines: string[]): CapturedExchange => ({
    requestBody: { kind: 'empty' },
    method: 'POST',
    url: 'https://app-a.test/login',
    requestHeaders: {},
    status: 200,
    responseHeaders: { 'set-cookie': lines.join('\n') },
  })
  const attested = (
    exchanges: CapturedExchange[],
    prior: Parameters<typeof attestIssuedSameSite>[2] = [],
  ) =>
    attestIssuedSameSite<PersonaCookieRecord>([jar], cookiesIssuedBy(exchanges), prior)[0]
      ?.issuedSameSite

  test('only an exact, unanimous, jar-consistent issue attests', () => {
    assert.equal(attested([issuing('sid=v1; Path=/')]), 'omitted')
    assert.equal(attested([]), undefined)
    assert.equal(attested([issuing('sid=v0; Path=/')]), undefined, 'another value')
    assert.equal(attested([issuing('sid=v1; Path=/admin')]), undefined, 'another slot')
    assert.equal(
      attested([issuing('sid=v1; Path=/; Domain=app-a.test')]),
      undefined,
      'another scope',
    )
    assert.equal(
      attested([issuing('sid=v1; Path=/', 'sid=v1; Path=/; SameSite=Lax')]),
      undefined,
      'diverging',
    )
    assert.equal(
      attested([issuing('sid=v1; Path=/; SameSite=Strict')]),
      undefined,
      'the jar says Lax',
    )
  })

  test('a refresh keeps the login attestation of an unchanged cookie only', () => {
    const prior = { ...jar, issuedSameSite: 'Lax' as const }
    assert.equal(attested([], [prior]), 'Lax')
    assert.equal(attested([], [{ ...prior, value: 'v0' }]), undefined)
    assert.equal(attested([issuing('sid=v1; Path=/')], [prior]), undefined)
  })

  test('an imported storageState cannot claim an attestation; a host capture keeps its own', () => {
    const origin = 'https://app-a.test'
    const claimed = {
      kind: 'browser_session',
      targetOrigin: origin,
      storageState: { cookies: [{ ...jar, expires: -1, issuedSameSite: 'None' }], origins: [] },
    }
    const issuedOf = (bundle: unknown) =>
      scopeToPersona(decodeCapture(bundle), [origin]).bundle?.cookies?.[0]?.issuedSameSite
    assert.equal(issuedOf(claimed), undefined)
    const custodyManifest = {
      ...{ v: 1, capturedAt: 1, refreshTuples: [], loginEntryRoutes: [], sessionEndRoutes: [] },
      truncated: false,
    }
    assert.equal(issuedOf({ ...claimed, custodyManifest }), 'None')
  })
})
