/**
 * Real-Chromium host round for `browser-clickjacking-twin-pre-state-binding.test.ts`: the control block clicks a public,
 * idempotent "make public" button while the record is already public (no change), the script resets the record to
 * private between the blocks, and the owner's click then changes it. A signed-out visitor can make the same change, so
 * the round must never confirm; the same script shape on a session-only button must.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { before, describe, test } from 'node:test'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const SESSION = 'principal-a-session-0123456789abcdef'
const OWNER = 'principal_a'
type Visibility = 'private' | 'public'

/** One record with an idempotent, frameable "make public" button that `anyone` or only the `session` may use. */
async function startApp(may: 'anyone' | 'session') {
  let visibility: Visibility = 'private'
  const server = http.createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const authed = (req.headers.cookie ?? '').split(/;\s*/).includes(`sid=${SESSION}`)
      const route = `${req.method} ${req.url}`
      if (route === 'GET /share') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        return void res.end(
          '<!doctype html><form method="POST" action="/share"><button>Make public</button></form>',
        )
      }
      if (route === 'POST /share') {
        if (may === 'anyone' || authed) visibility = 'public'
        return void res.writeHead(303, { location: '/share' }).end()
      }
      if (!authed) return void res.writeHead(401).end('{}')
      if (route === 'POST /api/record/private') visibility = 'private'
      else if (route === 'POST /api/record/public') visibility = 'public'
      else if (route !== 'GET /api/record') return void res.writeHead(404).end('{}')
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ visibility }))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  }
}

function hostFor(targetOrigin: string) {
  const cookie = {
    ...{ name: 'sid', value: SESSION, domain: '127.0.0.1', path: '/' },
    ...{ secure: true, httpOnly: true, sameSite: 'None', issuedSameSite: 'None' },
  }
  const session = {
    headerType: 'cookie',
    value: '',
    adapterUsed: 'test',
    bundle: { cookies: [cookie] },
  }
  const grant = {
    tier: 1,
    canRead: (o: string) => o === targetOrigin,
    audit: () => undefined,
    personas: new Map([[OWNER, { authKind: 'login', secret: '', originAllowlist: [], session }]]),
  } as unknown as Grant
  const unused = async (): Promise<never> => {
    throw new Error('unused in this test')
  }
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'clickjacking-twin-pre-state',
    targetOrigin,
    browserPort: {
      kind: 'bound',
      forRound: () => ({ visitPage: unused, runSession: unused, openLivePage: unused }),
      crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
      crossSite: {
        kind: 'bound',
        open: req =>
          openCrossSiteLiveOrigin({ ...req, upstreams: new Map() }, grant, new RequestBroker()),
      },
    },
    personas: attestedPersonas([
      { id: OWNER, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (persona, req) => {
      const headers: Record<string, string> = { ...(req.headers ?? {}) }
      if (persona === OWNER) headers['cookie'] = `sid=${SESSION}`
      const res = await fetch(req.url, { method: req.method, headers, body: req.body })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
      }
    },
  })
}

/** Both arms click the same framed button; the record is set to `controlState` before the control, private before the probe. */
const proofScript = (controlState: Visibility): string => `
  const { owner, anon } = kovo.users
  const xs = await kovo.crossSite({
    '/': \`<iframe src="\${kovo.origin}/share" width="400" height="160"></iframe>\`,
  })
  const observe = () => owner.fetch('/api/record')
  const framedClick = user => async () => {
    const page = await xs.newPage(user)
    await page.goto(xs.origin)
    await page.frameLocator('iframe').getByRole('button').click()
  }
  await owner.fetch('/api/record/${controlState}', { method: 'POST' })
  await kovo.control(framedClick(anon), { observe })
  await owner.fetch('/api/record/private', { method: 'POST' })
  await kovo.probe(framedClick(owner), { observe })
`

async function chromiumGap(): Promise<string | null> {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
    return null
  } catch (err) {
    return `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
}

describe('browser_clickjacking host round: a reset between the control and probe blocks (real Chromium)', () => {
  let gap: string | null = null
  before(async () => {
    gap = await chromiumGap()
  })

  async function prove(may: 'anyone' | 'session', controlState: Visibility) {
    const app = await startApp(may)
    try {
      return await hostFor(app.origin).runProofScript({
        oracle: 'browser_clickjacking',
        script: proofScript(controlState),
      })
    } finally {
      await app.close()
    }
  }

  test('clean positive: a session-only toggle with both arms on the private record confirms', async t => {
    if (gap !== null) return t.skip(gap)
    const result = await prove('session', 'private')
    assert.equal(result.confirmed, true, result.reasonCode ?? '')
  })

  test('a public toggle whose control ran on the already-public record never confirms', async t => {
    if (gap !== null) return t.skip(gap)
    const result = await prove('anyone', 'public')
    assert.equal(result.confirmed, false, 'a signed-out visitor can make the same change')
    assert.match(result.reasonCode ?? '', /clickjacking_unauth_twin_invalid/)
  })
})
