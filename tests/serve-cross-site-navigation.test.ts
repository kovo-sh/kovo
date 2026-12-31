/**
 * Requests that another site starts, against the real local server: a link in Slack or an email opens a Kovo page, and
 * every other cross-site request stays rejected.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { rmSync } from 'node:fs'
import { request } from 'node:http'
import type { IncomingMessage } from 'node:http'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { createKovoLocalServer } from '../scripts/serve.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { activateLicense } from '../src/server/license.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'
import { licensePublicKeys, mintLicense } from './helpers/license-keys.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const LINK_CLICK = {
  'sec-fetch-site': 'cross-site',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-dest': 'document',
}
const RUN_PAGE = '/runs/run_1?view=findings'

async function server(t: TestContext) {
  const store = openPrimedStore(storeScratchDir('kovo-cross-site-'))
  t.after(() => {
    store.close()
    rmSync(store.directory, { recursive: true, force: true })
  })
  const reached: string[] = []
  const { local, origin } = await listenOnFreePort(port =>
    createKovoLocalServer({
      app: {
        fetch: async (req: Request) => {
          reached.push(`${req.method} ${new URL(req.url).pathname}`)
          return new Response('page', { headers: { 'content-type': 'text/html' } })
        },
      },
      directory: store.directory,
      port,
      store,
      killSwitch: new GlobalKillSwitch(),
      teamAuth: { licensePublicKeys },
    }),
  )
  t.after(() => {
    local.server.closeAllConnections()
    local.server.close()
  })
  // `fetch` overwrites Sec-Fetch-Mode, so the browser's headers go through `node:http`.
  const send = async (method: string, path: string, headers: Record<string, string>) => {
    const req = request(`${origin}${path}`, { method, headers })
    req.end()
    const [res] = (await once(req, 'response')) as [IncomingMessage]
    let text = ''
    for await (const chunk of res.setEncoding('utf8')) text += chunk
    return { status: res.statusCode, text, headers: res.headers }
  }
  const bootstrap = await send('GET', `/?bootstrap=${local.bootstrapSecret}`, {})
  const setCookie = String(bootstrap.headers['set-cookie'])
  return { store, origin, send, reached, setCookie, cookie: setCookie.split(';')[0]! }
}

test('a link on another site opens a Kovo page with the SameSite=Lax session', async t => {
  const { send, reached, setCookie, cookie } = await server(t)
  assert.match(setCookie, /^kovo_local=[0-9a-f]+; Path=\/; HttpOnly; SameSite=Lax$/)

  for (const site of ['cross-site', 'same-site']) {
    const opened = await send('GET', RUN_PAGE, { ...LINK_CLICK, 'sec-fetch-site': site, cookie })
    assert.deepEqual([opened.status, opened.text], [200, 'page'], site)
  }
  assert.equal((await send('HEAD', RUN_PAGE, { ...LINK_CLICK, cookie })).status, 200)
  assert.deepEqual(reached, ['GET /runs/run_1', 'GET /runs/run_1', 'HEAD /runs/run_1'])

  const signedOut = await send('GET', RUN_PAGE, LINK_CLICK)
  assert.equal(signedOut.status, 401)
  assert.match(signedOut.text, /Sign in to Kovo/)
})

test('every other cross-site request is rejected, even with a valid session', async t => {
  const { origin, send, reached, cookie } = await server(t)
  const refused = async (method: string, path: string, headers: Record<string, string>) => {
    const { status } = await send(method, path, { ...LINK_CLICK, cookie, ...headers })
    assert.equal(status, 403, `${method} ${path} ${JSON.stringify(headers)}`)
  }
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'])
    for (const path of [RUN_PAGE, '/_serverFn/abc', '/api/ops/kill-switch']) {
      await refused(method, path, { origin: 'https://slack.example' })
      await refused(method, path, { origin })
    }
  for (const path of [
    '/api',
    '/api/runs/run_1/events',
    '/api/ops/kill-switch',
    '/_serverFn/abc?payload=1',
    '/_kovo/auth/status',
    '/_kovo/qa/anomalies',
    // Other spellings of the same paths.
    '/API/runs/run_1/events',
    '/%61pi/runs/run_1/events',
    '/api%2Fruns/run_1/events',
    '/%2Fapi/runs/run_1/events',
    '/%zz',
  ])
    await refused('GET', path, {})
  const notLinkClicks: Record<string, string>[] = [
    { 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' },
    { 'sec-fetch-mode': 'no-cors', 'sec-fetch-dest': 'image' },
    { 'sec-fetch-dest': 'iframe' },
    { 'sec-fetch-mode': 'no-cors' },
    { 'sec-fetch-mode': '', 'sec-fetch-dest': '' },
  ]
  for (const headers of notLinkClicks) await refused('GET', RUN_PAGE, headers)
  assert.deepEqual(reached, [])
})

test('a team member who follows a link is reloaded from Kovo before being asked to sign in', async t => {
  const { store, origin, send, cookie } = await server(t)
  const now = Date.now()
  store.teamAuth.signIn({ githubUserId: 1, githubLogin: 'acme-owner' }, now)
  const { userId } = store.teamAuth.listMembers()[0]!
  const member = `${cookie}; kovo_user=${store.teamAuth.createSession(userId, now, now + 60_000)}`
  const nowSec = Math.floor(now / 1000)
  activateLicense(store, mintLicense(nowSec), { publicKeys: licensePublicKeys, nowSec })

  // The browser withholds a member cookie issued as SameSite=Strict from the click itself.
  const click = await send('GET', RUN_PAGE, { ...LINK_CLICK, cookie })
  assert.equal(click.status, 200)
  assert.ok(click.text.includes(`content="0;url=${origin}${RUN_PAGE}"`), click.text)

  const reload = { ...LINK_CLICK, 'sec-fetch-site': 'same-origin' }
  assert.equal((await send('GET', RUN_PAGE, { ...reload, cookie: member })).text, 'page')
  const signedOut = await send('GET', RUN_PAGE, { ...reload, cookie })
  assert.equal(signedOut.status, 401)
  assert.match(signedOut.text, /Sign in with GitHub/)

  // The team session alone opens the link too, and nothing else another site starts.
  const teamOnly = { ...LINK_CLICK, cookie: member.split('; ')[1]! }
  assert.equal((await send('GET', RUN_PAGE, teamOnly)).text, 'page')
  const refused: [string, string, Record<string, string>][] = [
    ['GET', '/api/ops/kill-switch', {}],
    ['GET', '/_serverFn/abc?payload=1', {}],
    ['GET', RUN_PAGE, { 'sec-fetch-dest': 'iframe' }],
    ['POST', '/_serverFn/abc', { origin }],
    ['POST', '/_kovo/auth/team/start', { origin }],
    [
      'POST',
      '/_kovo/auth/team/start',
      { origin: 'https://slack.example', 'sec-fetch-site': 'same-origin' },
    ],
  ]
  for (const [method, path, headers] of refused)
    assert.equal((await send(method, path, { ...teamOnly, ...headers })).status, 403, path)
})
