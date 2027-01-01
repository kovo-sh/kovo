/**
 * UI tier (real Chromium): logins of two rounds that never send the password, by the production driver, CDP gate and
 * egress proxy. The app's ledger tells what reached it. The gate alone: `tests/sign-in-account-opening.test.ts`.
 */
import assert from 'node:assert/strict'
import { before, describe, test } from 'node:test'
import { chromium } from 'playwright-core'
import { FORM, LANDED, ON_SUBMIT, SESSION, signInAt } from '../helpers/form-login-driver.ts'
import { signInFlowApp, type FlowRoute } from '../helpers/sign-in-flow-app.ts'

before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

const JSON_POST = `const post = (path, value) =>
    write(path, JSON.stringify(value), { 'content-type': 'application/json' })
  const username = fields.get('username')
  const hashWith = async salt => {
    const bytes = new TextEncoder().encode(salt + fields.get('password'))
    const digest = await crypto.subtle.digest('SHA-256', bytes)
    return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('')
  }`
const signedIn = { json: { ok: true }, headers: SESSION }

const page = (run: string, routes: Readonly<Record<string, FlowRoute>>) => ({
  'GET /login': { body: FORM + ON_SUBMIT(`${JSON_POST}\n${run}`) },
  'POST /login': LANDED,
  ...routes,
})
const session = async (origin: string): Promise<string> => {
  const result = await signInAt(origin)
  return result instanceof Error ? `${result.name}: ${result.message}` : JSON.stringify(result)
}

describe('a login of two rounds', () => {
  test('Q16a: a salt asked for by name, then a hash, signs in; the page writes nothing after', async t => {
    const run = `const { salt } = await (await post('/api/prelogin', { username })).json()
      await post('/api/login', { username, hash: await hashWith(salt) })
      await say('orders', post('/api/orders', { username })); form.remove()`
    const app = await signInFlowApp(
      t,
      page(run, {
        'POST /api/prelogin': { json: { salt: 's4lt' } },
        'POST /api/login': signedIn,
      }),
    )
    assert.match(await session(app.origin), /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /api/prelogin', 'POST /api/login'])
    assert.deepEqual(app.seen, ['orders=refused'])
  })

  test('Q16b: a proof with the session id of a first round that only named the account signs in', async t => {
    const run = `const { id, salt } = await (await post('/api/srp/init', { username })).json()
      await post('/api/srp/verify', { id, proof: await hashWith(salt) })
      await say('orders', post('/api/orders', { id })); form.remove()`
    const app = await signInFlowApp(
      t,
      page(run, {
        'POST /api/srp/init': { json: { id: 'srp-session-1', salt: 's4lt' } },
        'POST /api/srp/verify': signedIn,
      }),
    )
    assert.match(await session(app.origin), /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /api/srp/init', 'POST /api/srp/verify'])
    assert.deepEqual(app.seen, ['orders=refused'])
  })

  test('the token of a login by name and hash still signs no write', async t => {
    const run = `const { token } = await (
        await post('/api/login', { username, hash: await hashWith('') })).json()
      await say('orders', post('/api/orders', { token, username })); form.remove()`
    const app = await signInFlowApp(
      t,
      page(run, { 'POST /api/login': { json: { token: 't0k3nabc9876' } } }),
    )
    await session(app.origin)
    assert.deepEqual(app.writes, ['POST /api/login'])
    assert.deepEqual(app.seen, ['orders=refused'])
  })
})
