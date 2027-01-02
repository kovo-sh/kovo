/**
 * The session cookie a sign-in proof rides: a retest records it as the scan does.
 * The app is the only stand-in (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import { roundEphemeralJarSessionKey } from '../src/server/broker-session-isolation.ts'
import { headerCI } from '../src/server/core/http/header-read.ts'
import { EMAIL, PASSWORD, REQUEST_LIMIT, scanOf } from './helpers/verify-fix-scan.ts'

/** Sign in as a guest and open the account page, as the host does in a login proof: the cookie the app got, and the one recorded. */
async function readAccount(t: TestContext, by: 'scan' | 'retest') {
  const { app, confirm, sendersOf } = await scanOf(t)
  // Any saved proof will do: a sender takes only the address of the app from it, and this one is quick to confirm.
  const { send, factLog } = sendersOf(await confirm(REQUEST_LIMIT))[by]
  const round = `round-${randomBytes(8).toString('hex')}`
  const hop = {
    session: roundEphemeralJarSessionKey(round, 'closure'),
    hopCustody: 'isolated_prove',
    round: { kind: 'round', session: round },
  } as const
  const body = new URLSearchParams({ email: EMAIL, password: PASSWORD }).toString()
  const headers = { 'content-type': 'application/x-www-form-urlencoded' }
  const signal = AbortSignal.timeout(4_000)
  const login = { ...hop, method: 'POST', url: `${app.origin}/login`, headers, body }
  assert.equal((await send('anonymous', login, signal)).status, 302)
  const read = { ...hop, method: 'GET', url: `${app.origin}/account` }
  const hostCookieCustody = { kind: 'raw_cookie' } as const
  assert.equal((await send('anonymous', { ...read, hostCookieCustody }, signal)).status, 200)
  const fact = factLog.orderedExchanges().findLast(f => f.pathAndQuery === '/account')
  return { got: app.hits.at(-1)?.cookie, recorded: headerCI(fact?.requestHeaders, 'cookie') }
}

test('a retest of a login proof records the session cookie that the app got', async t => {
  const { got, recorded } = await readAccount(t, 'retest')
  assert.equal(recorded, got)
})

test('works: the scan records the session cookie that the app got', async t => {
  const { got, recorded } = await readAccount(t, 'scan')
  assert.match(got ?? '', /^sid=[0-9a-f]{32}$/)
  assert.equal(recorded, got)
})
