/**
 * An answer that clears the cookie of an isolated login after another one has replaced it says nothing of the new login.
 * Twin: an answer that clears the cookie of the login in use ends it, and the account signs in once more.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { labPersona, personaBrokerLab } from './helpers/persona-broker-lab.ts'

async function isolatedRun(t: TestContext) {
  const live = new Set<string>()
  const departed = Promise.withResolvers<void>()
  const answer = Promise.withResolvers<void>()
  let logins = 0
  const lab = personaBrokerLab(t, {
    personas: [labPersona('alice', 'cookie', 'sid=opaque-shared-0123456789')],
    route: async ({ pathname, cookie }) => {
      if (pathname !== '/bye') return { status: live.has(cookie) ? 200 : 401 }
      departed.resolve()
      await answer.promise
      return { status: 200, headers: { 'set-cookie': 'sid=; Path=/; Max-Age=0' } }
    },
    mintIsolatedSession: async () => {
      const cookie = `sid=opaque-isolated-${(logins += 1)}-0123456789`
      live.add(cookie)
      return mintedLogin({ headers: { Cookie: cookie } })
    },
  })
  const get = async (path: string) => {
    lab.advance(10)
    const { status, evidenceInvalid } = await lab.send('alice', 'GET', path, {
      session: brokerSessionHandle('r1:1'),
    })
    return [status, evidenceInvalid ?? 'counts'].join(' ')
  }
  assert.equal(await get('/api/me'), '200 counts')
  const bye = get('/bye')
  await departed.promise
  return { lab, live, get, bye, answer: answer.resolve, logins: () => logins }
}

test('an answer to the login before leaves the new one alone', async t => {
  const { lab, live, get, bye, answer, logins } = await isolatedRun(t)
  live.clear()
  lab.advance(10_000)
  assert.equal(await get('/api/me'), '200 counts')
  assert.equal(logins(), 2, 'signed in again')
  answer()
  assert.equal(await bye, '200 stale_generation')
  assert.equal(await get('/api/me'), '200 counts')
  assert.equal(logins(), 2)
})

test('twin: an answer that clears the cookie of the login in use ends it', async t => {
  const { lab, get, bye, answer, logins } = await isolatedRun(t)
  answer()
  assert.equal(await bye, '200 stale_generation')
  lab.advance(10_000)
  assert.equal(await get('/api/me'), '200 counts')
  assert.equal(logins(), 2)
})
