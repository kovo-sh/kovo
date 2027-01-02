/** An app says in several ways that a sign-in has ended; the refused session check names the way this app said it. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { checkBrowserSessionLive } from '../src/server/boundary/auth/browser-session-auth-document.ts'
import {
  describeSessionLivenessRefusal,
  type UnprovenSession,
} from '../src/server/boundary/auth/session-liveness-refusal.ts'
import { isErr } from '../src/server/core/fx/result.ts'
import { sanitizeErrorText } from '../src/server/boundary/auth/auth-credential-codec.ts'

const APP = 'https://app.example.test'
const PAGE = `${APP}/dashboard`
const EXPIRED = { 'www-authenticate': 'Bearer error="invalid_token"' }

interface Answer {
  readonly status: number
  readonly headers?: Record<string, string>
  /** What the page answers without a session, when that was recorded. */
  readonly signedOut?: number
}

async function refusalOf({ status, headers = {}, signedOut }: Answer): Promise<UnprovenSession> {
  const checked = await checkBrowserSessionLive({
    page: { url: () => PAGE },
    navResponse: {
      url: () => PAGE,
      status: () => status,
      headers: () => headers,
      text: async () => '<main>No</main>',
    },
    verifyPath: '/dashboard',
    signature: {
      requestOrigin: APP,
      ...(signedOut === undefined ? {} : { expectedStatus: 200, anonymousStatus: signedOut }),
    },
  })
  assert.ok(isErr(checked), 'the check refuses the session')
  return checked.error
}

const ended: ReadonlyArray<readonly [string, Answer, string]> = [
  ['419', { status: 419 }, 'http_419'],
  ['440', { status: 440 }, 'http_440'],
  [
    'a 403 that calls the token invalid',
    { status: 403, headers: EXPIRED },
    'http_403_session_expired',
  ],
  [
    'such a 403 that signed-out visitors get too',
    { status: 403, headers: EXPIRED, signedOut: 403 },
    'http_403_session_expired',
  ],
  ['401', { status: 401 }, 'unauthorized_status'],
  ['401 that calls the token invalid', { status: 401, headers: EXPIRED }, 'unauthorized_status'],
  // It says nothing of an expiry: the page only treats the account as signed out.
  ['a 403 as for signed-out visitors', { status: 403, signedOut: 403 }, 'unauthorized_status'],
]

for (const [name, answer, reason] of ended) {
  test(`${name} ends the session as ${reason}`, async () => {
    const failure = await refusalOf(answer)
    assert.ok(failure.kind === 'session_ended', failure.kind)
    assert.equal(failure.reason, reason)
    const said = `Browser session refresh refused: liveness probe dead (${reason}).`
    assert.equal(failure.message, said)
    assert.equal(sanitizeErrorText(failure.message, []), said, 'the run event keeps the reason')
    assert.equal(
      describeSessionLivenessRefusal(failure),
      'Session expired — re-capture this browser session.' +
        ` Verify page landed on ${PAGE} (HTTP ${answer.status}).`,
    )
  })
}

test('a plain 403 is not an ended session', async () => {
  for (const [answer, reason] of [
    [{ status: 403 }, 'unexpected_status'],
    [{ status: 403, signedOut: 302 }, 'privilege_drift'],
  ] as const) {
    const failure = await refusalOf(answer)
    assert.equal(failure.kind, 'session_undecided')
    assert.equal(
      failure.message,
      `Browser session refresh refused: liveness probe inconclusive (${reason}).`,
    )
  }
})
