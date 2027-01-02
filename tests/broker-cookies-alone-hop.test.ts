/**
 * `BrokerHttpRequest.hostCookiesAlone`: of the user's sign-in the request carries the cookies and no header the host adds.
 * Its refusal may be about the missing header, so it is no sign that the session ended. A user with nothing to leave out,
 * or with no cookie, is sent as in every other request. Real broker, custody and jar over an in-process app.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { LAB_ORIGIN, labPersona, personaBrokerLab, tick } from './helpers/persona-broker-lab.ts'

const COMPANION = 'x-app-companion'
const ALONE = { hostCookiesAlone: true } as const

const cookie = labPersona('cookie', 'cookie', 'sid=vault-sid-0001')
/** The app's own pages send a header beside the cookie, which the sign-in recorded. */
const companion: ResolvedPersona = {
  ...labPersona('companion', 'cookie', 'sid=vault-sid-0002'),
  session: {
    headers: {},
    headerCustody: {
      ...{ minted: {}, retired: [] },
      companions: { [LAB_ORIGIN]: { [COMPANION]: 'c-1' } },
    },
  } as unknown as NonNullable<ResolvedPersona['session']>,
}
const bearer = labPersona('bearer', 'bearer', 'tok_cookiesalone01')

/** `/write` refuses everybody with a `401`; the other pages serve whoever signs in. */
function lab(t: TestContext) {
  const app = { logins: 0 }
  const l = personaBrokerLab(t, {
    personas: [cookie, companion, bearer],
    route: ({ pathname, cookie: sent, authorization }) => ({
      status: pathname !== '/write' && (sent || authorization) ? 200 : 401,
    }),
    reauth: async () => {
      app.logins += 1
      return { kind: 'refreshed' }
    },
  })
  const namesOf = async (...args: Parameters<typeof l.send>) =>
    Object.keys((await l.send(...args)).reqHeaders).map(name => name.toLowerCase())
  return { ...l, app, namesOf }
}

test('the request leaves out a header the sign-in recorded, and every other one carries it', async t => {
  const l = lab(t)
  const alone = await l.namesOf('companion', 'GET', '/page', ALONE)
  assert.ok(alone.includes('cookie') && !alone.includes(COMPANION), alone.join())
  const whole = await l.namesOf('companion', 'GET', '/page')
  assert.ok(whole.includes('cookie') && whole.includes(COMPANION), whole.join())
})

test('a refusal of a request that left a header out asks for no new sign-in', async t => {
  const l = lab(t)
  await l.send('companion', 'GET', '/page')
  await tick()
  assert.equal((await l.send('companion', 'POST', '/write', ALONE)).status, 401)
  assert.equal(l.app.logins, 0)
  assert.equal((await l.send('companion', 'POST', '/write')).status, 401)
  assert.equal(l.app.logins, 1, 'the same refusal of the whole sign-in does')
})

test('a user with nothing to leave out signs in again after a refusal, as in every other request', async t => {
  const l = lab(t)
  await l.send('cookie', 'GET', '/page')
  await tick()
  assert.equal((await l.send('cookie', 'POST', '/write', ALONE)).status, 401)
  assert.equal(l.app.logins, 1)
})

test('a user without a cookie keeps the header that signs them in', async t => {
  const l = lab(t)
  assert.equal((await l.send('bearer', 'GET', '/page', ALONE)).status, 200)
  assert.equal(l.wire.at(-1)?.authorization, 'Bearer tok_cookiesalone01')
})
