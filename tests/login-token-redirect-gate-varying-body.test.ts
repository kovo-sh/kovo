/**
 * A target that sends every visitor it does not know to its login page, with a fresh `state` in each redirect body. The
 * status alone tells the login's bearer from a made-up one, so the varying body must not veto it; when the status tells
 * nothing apart, the varying body must still never confirm a bearer.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { test } from 'node:test'
import {
  discoverLoginTokenCandidates,
  selectLoginToken,
} from '../src/server/boundary/auth/persona-token-discovery.ts'

const BEARER = `${randomBytes(30).toString('base64url')}a1B`

/** 16 hex digits: shorter than the runs the document comparison leaves out. */
const toLogin = () => ({
  status: 302,
  body: `<a href="/login?state=${randomBytes(8).toString('hex')}">Found</a>`,
})
const home = () => ({ status: 200, body: '{"me":"member"}' })

type Answer = { status: number; body: string }

function select(
  answer: (bearer: string | null, withCookieSession: boolean, call: number) => Answer,
  hasCookieSession = false,
) {
  let call = 0
  return selectLoginToken(discoverLoginTokenCandidates({ session: BEARER }), {
    hasCookieSession,
    probe: async (bearer, withCookieSession) => answer(bearer, withCookieSession, call++),
  })
}

test('a login redirect whose body varies per response keeps the bearer that gets 200', async () => {
  const verdict = await select(bearer => (bearer === BEARER ? home() : toLogin()))
  assert.equal(verdict.verdict, 'confirmed')
  assert.equal(verdict.token?.value, BEARER)
})

for (const varying of [1, 3]) {
  test(`the bearer is kept when only the ${varying === 1 ? 'first' : 'second'} decoy's body varies`, async () => {
    const verdict = await select((bearer, _cookie, call) => {
      if (bearer === BEARER) return home()
      return call === varying ? toLogin() : { status: 302, body: 'Found' }
    })
    assert.equal(verdict.token?.value, BEARER)
  })
}

test('the cookie-session pass keeps the bearer over a varying redirect too', async () => {
  const verdict = await select((bearer, withCookieSession) => {
    if (!withCookieSession) return { status: 401, body: 'denied' }
    return bearer === BEARER ? home() : toLogin()
  }, true)
  assert.equal(verdict.token?.value, BEARER)
})

test('clean twin: a target that takes any bearer confirms none', async () => {
  const verdict = await select(bearer => (bearer === null ? toLogin() : home()))
  assert.equal(verdict.verdict, 'ambiguous')
})

test('clean twin: a target that redirects every bearer confirms none', async () => {
  const verdict = await select(toLogin)
  assert.equal(verdict.verdict, 'ambiguous')
})

test('clean twin: a page that varies for everyone at one status confirms none', async () => {
  const verdict = await select(() => ({ ...toLogin(), status: 200 }))
  assert.equal(verdict.verdict, 'ambiguous')
})

test('clean twin: a target that starts to answer 200 to anyone as the candidate is sent confirms none', async () => {
  const verdict = await select((_bearer, _cookie, call) => (call < 2 ? toLogin() : home()))
  assert.equal(verdict.verdict, 'ambiguous')
  assert.match(verdict.verdict === 'ambiguous' ? verdict.reason : '', /drifted/)
})

test('clean twin: a failing target with a varying body confirms none', async () => {
  const verdict = await select(bearer =>
    bearer === BEARER ? home() : { ...toLogin(), status: 503 },
  )
  assert.equal(verdict.verdict, 'ambiguous')
})
