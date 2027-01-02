/**
 * `signInErrorResponses`: the error answers a browser sign-in got to what it typed, with their owner (app or
 * registered identity provider), the status and the provider's own codes and message from standard JSON error
 * envelopes; never an answer to a request that carried no typed value, never an unrelated origin, never a secret.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import { signInErrorResponses } from '../src/server/boundary/auth/login-observation.ts'
import type { SignInResponder } from '../src/server/boundary/auth/sign-in-seen.ts'

const APP = 'http://app-a-web:3000'
const IDP = 'https://app-a.idp.example'
const EMAIL = 'ada@app-a.test'
const PASSWORD = 'error-answer-pass-51'

const responderOf = (origin: string): SignInResponder | null =>
  origin === APP ? 'app' : origin === IDP ? 'identity_provider' : null

function exchange(
  url: string,
  status: number,
  requestBody: string,
  responseBody: unknown,
  contentType = 'application/json',
): CapturedExchange {
  return {
    method: 'POST',
    url,
    requestHeaders: { 'content-type': contentType },
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: typeof responseBody === 'string' ? responseBody : JSON.stringify(responseBody),
    requestBody: { kind: 'text', text: requestBody },
  }
}

const errorsOf = (exchanges: CapturedExchange[]) =>
  signInErrorResponses({
    exchanges,
    typed: [EMAIL, PASSWORD],
    responderOf,
    secrets: [PASSWORD],
  })

test("an identity provider's errors[] refusal of the typed identifier names the provider, its codes and message", () => {
  const body = new URLSearchParams({ identifier: EMAIL }).toString()
  const refusal = {
    errors: [
      {
        code: 'action_blocked',
        message: 'Action blocked',
        long_message: 'This app uses an outdated SDK version',
        meta: { kind: 'sdk_outdated' },
      },
    ],
  }
  assert.deepEqual(
    errorsOf([
      exchange(
        `${IDP}/v1/client/sign_ins?trace=1`,
        403,
        body,
        refusal,
        'application/x-www-form-urlencoded',
      ),
    ]),
    [
      {
        responder: 'identity_provider',
        method: 'POST',
        url: `${IDP}/v1/client/sign_ins`,
        status: 403,
        codes: ['action_blocked', 'sdk_outdated'],
        message: 'This app uses an outdated SDK version',
      },
    ],
  )
})

test('OAuth, nested error object and flat envelopes each yield the code and message', () => {
  const typed = JSON.stringify({ email: EMAIL, password: PASSWORD })
  const answers = errorsOf([
    exchange(`${APP}/oauth/token`, 400, typed, {
      error: 'invalid_grant',
      error_description: 'Bad credentials',
    }),
    exchange(`${APP}/api/login`, 429, typed, {
      error: { code: 'rate_limited', message: 'Slow down' },
    }),
    exchange(`${APP}/api/session`, 401, typed, { code: 401, message: 'Unauthorized' }),
    exchange(`${APP}/api/other`, 500, typed, '<html>oops</html>'),
  ])
  assert.deepEqual(
    answers.map(a => {
      assert.ok(a.responder !== 'kovo_proxy')
      return [a.status, a.codes, a.message]
    }),
    [
      [400, ['invalid_grant'], 'Bad credentials'],
      [429, ['rate_limited'], 'Slow down'],
      [401, ['401'], 'Unauthorized'],
      [500, [], null],
    ],
  )
})

test('answers to untyped requests, successes and unregistered origins are never reported', () => {
  const typed = JSON.stringify({ identifier: EMAIL })
  assert.deepEqual(
    errorsOf([
      exchange(`${APP}/api/me`, 401, JSON.stringify({ probe: true }), { error: 'unauthenticated' }),
      exchange(`${APP}/api/sign-in`, 200, typed, { ok: true }),
      exchange('https://cdn.example/collect', 403, typed, { error: 'forbidden' }),
    ]),
    [],
  )
})

test("a vault secret echoed in the provider's words is redacted", () => {
  const [answer] = errorsOf([
    exchange(`${APP}/api/sign-in`, 401, JSON.stringify({ password: PASSWORD }), {
      code: `bad_${PASSWORD}`,
      message: `Password ${PASSWORD} is wrong`,
    }),
  ])
  assert.ok(answer && answer.responder !== 'kovo_proxy')
  assert.deepEqual(answer.codes, ['bad_[redacted]'])
  assert.equal(answer.message, 'Password [redacted] is wrong')
})
