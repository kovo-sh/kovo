/**
 * A configured `tokenJsonPath` is authoritative for JSON login: when the login response body is non-JSON or
 * empty (the caller hands `assembleJsonLoginSession` a `null` body), the session must fail closed with
 * AUTH_FAILED rather than silently minting a cookie-only session from the response's Set-Cookie headers.
 * Control: the same response with a JSON body carrying the configured path still mints a bearer session.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { assembleJsonLoginSession } from '../src/server/boundary/auth/persona-auth-json-bundle.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import type { JsonLoginReplayProbe } from '../src/server/boundary/auth/persona-auth-json-bundle.ts'

const LOGIN_URL = new URL('http://127.0.0.1:8080/api/login')

function loginResponse(): Response {
  const headers = new Headers()
  headers.append('set-cookie', 'sid=cookie-sess-41f0; Path=/; HttpOnly')
  return new Response(null, { status: 200, headers })
}

function inputs(tokenJsonPath: string | undefined, probe: JsonLoginReplayProbe | null = null) {
  return {
    loginUrl: LOGIN_URL,
    csrfCookies: [],
    tokenJsonPath,
    tokenCarrier: undefined,
    refreshToken: null,
    submittedSecrets: [],
    probe,
  }
}

test('configured tokenJsonPath with a non-JSON body fails closed instead of minting a cookie session', async () => {
  await assert.rejects(
    assembleJsonLoginSession(loginResponse(), null, inputs('data.accessToken')),
    (err: unknown) =>
      err instanceof PersonaAuthError &&
      err.code === 'AUTH_FAILED' &&
      err.message.includes('"data.accessToken"') &&
      err.message.includes('non-JSON or empty body'),
  )
})

test('configured tokenJsonPath missing from a JSON body still fails closed', async () => {
  await assert.rejects(
    assembleJsonLoginSession(loginResponse(), { ok: true }, inputs('data.accessToken')),
    (err: unknown) => err instanceof PersonaAuthError && err.code === 'AUTH_FAILED',
  )
})

test('configured tokenJsonPath present in a JSON body mints a bearer session (control)', async () => {
  const body = { data: { accessToken: 'tok-configured-path-7d3e' } }
  const { session, tokenSource } = await assembleJsonLoginSession(
    loginResponse(),
    body,
    inputs('data.accessToken'),
  )
  assert.equal(session.headerType, 'bearer')
  assert.equal(session.value, 'tok-configured-path-7d3e')
  assert.deepEqual(tokenSource, { kind: 'json_path', path: 'data.accessToken' })
})

test('without a configured tokenJsonPath, a non-JSON body with Set-Cookie keeps the cookie session', async () => {
  const { session, tokenSource } = await assembleJsonLoginSession(
    loginResponse(),
    null,
    inputs(undefined, async (_credential, cookies) => ({
      status: cookies ? 200 : 401,
      body: '',
      wwwAuthenticate: null,
      redirectTo: null,
    })),
  )
  assert.equal(session.headerType, 'cookie')
  assert.deepEqual(tokenSource, { kind: 'cookie_only' })
})
