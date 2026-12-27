/**
 * Real-Chromium SSO login CSRF against an app whose signed-in account page embeds a sandboxed `srcdoc` preview frame.
 * Chromium runs such a frame before the witness can instrument it, so the victim's wire log has a hole that opened after
 * the callback. That hole can hide no pre-callback cookie: the flaw still confirms and the state-bound clean twin still
 * rejects. Holes that could hide one: `browser-witness-cdp-redirects-iframes.test.ts`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { before, describe, test } from 'node:test'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import type { CrossSiteOriginPageSession } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { CrossSiteWireLog } from '../src/server/core/ports/browser-witness.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const SESSION = 'principal-a-session-0123456789abcdef'
const PRINCIPAL_A = 'principal_a'
const PREVIEW = '<iframe sandbox srcdoc="<p>preview</p>"></iframe>'
const mint = (): string => randomBytes(16).toString('hex')

const cookieOf = (req: http.IncomingMessage, name: string): string | undefined =>
  (req.headers.cookie ?? '')
    .split('; ')
    .find(c => c.startsWith(`${name}=`))
    ?.slice(name.length + 1)

/** `stateBound`: the callback requires `state` to match the cookie of the browser that started the sign-in. */
async function startApp(stateBound: boolean) {
  const sessions = new Map([[SESSION, PRINCIPAL_A]])
  const codes = new Map<string, { user: string; state: string }>()
  const notes = new Map<string, string>()
  const server = http.createServer((req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const user = sessions.get(cookieOf(req, 'sid') ?? '')
      const html = (status: number, text: string, headers: Record<string, string> = {}) =>
        void res
          .writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
          .end(`<!doctype html><main>${text}</main>`)
      if (url.pathname === '/profile/note' && user !== undefined) {
        notes.set(user, String((JSON.parse(body) as { note: unknown }).note))
        return html(200, 'saved')
      }
      if (url.pathname === '/sso/start' && user !== undefined) {
        const [code, state] = [mint(), mint()]
        codes.set(code, { user, state })
        return html(302, '', {
          location: `/sso/callback?code=${code}&state=${state}`,
          'set-cookie': `oauth_state=${state}; Path=/sso; HttpOnly; SameSite=Lax`,
        })
      }
      if (url.pathname === '/sso/callback') {
        const grant = codes.get(url.searchParams.get('code') ?? '')
        if (grant === undefined) return html(400, 'invalid callback')
        if (stateBound && cookieOf(req, 'oauth_state') !== grant.state)
          return html(400, 'state mismatch')
        const sid = mint()
        sessions.set(sid, grant.user)
        return html(200, 'signed in', {
          'set-cookie': `sid=${sid}; Path=/; HttpOnly; SameSite=Lax`,
        })
      }
      if (url.pathname === '/account') {
        const preview = user === undefined ? '' : PREVIEW
        const who = user === undefined ? 'signed out' : `${user} ${notes.get(user) ?? ''}`
        return html(200, `<p id="who">${who}</p>${preview}`)
      }
      html(404, 'not found')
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

const SCRIPT = `
  const { owner, anon } = kovo.users
  const canary = kovo.mint('victimCanary')
  await owner.fetch('/profile/note', { method: 'POST', json: { note: canary } })
  const start = await owner.fetch('/sso/start')
  const callbackUrl = new URL(start.headers.get('location'), kovo.origin).href
  const tamperedUrl = callbackUrl.replace(/code=[^&]+/, 'code=tampered-invalid-code')
  const xs = await kovo.crossSite({
    '/victim': \`<script>location.assign(\${JSON.stringify(callbackUrl)})</script>\`,
    '/control': \`<script>location.assign(\${JSON.stringify(tamperedUrl)})</script>\`,
  })
  for (const path of ['/victim', '/control']) {
    const page = await xs.newPage(anon)
    await page.goto(\`\${kovo.origin}/account\`)
    await page.goto(\`\${xs.origin}\${path}\`)
    await page.waitForURL(u => u.origin === kovo.origin)
    await page.goto(\`\${kovo.origin}/account\`)
    await page.close()
  }
`

async function prove(stateBound: boolean) {
  const app = await startApp(stateBound)
  const sessions: CrossSiteOriginPageSession[] = []
  const grant = {
    tier: 1,
    canRead: (o: string) => o === app.origin,
    audit: () => undefined,
    personas: new Map(),
  } as unknown as Grant
  const unused = async () => {
    throw new Error('unused in this test')
  }
  const browserPort: ProveBrowserBinding = {
    kind: 'bound',
    forRound: () => ({ visitPage: unused, runSession: unused, openLivePage: unused }),
    crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
    crossSite: {
      kind: 'bound',
      open: async req => {
        const xs = await openCrossSiteLiveOrigin(
          { ...req, upstreams: new Map() },
          grant,
          new RequestBroker(),
        )
        if (xs.kind !== 'open') return xs
        const newPage: typeof xs.newPage = async (...args) => {
          const session = await xs.newPage(...args)
          sessions.push(session)
          return session
        }
        return { ...xs, newPage }
      },
    },
  }
  try {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'sso-preview-frame',
      targetOrigin: app.origin,
      browserPort,
      personas: attestedPersonas([
        { id: PRINCIPAL_A, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: async (persona, req) => {
        const headers: Record<string, string> = { ...(req.headers ?? {}) }
        if (persona === PRINCIPAL_A) headers['cookie'] = `sid=${SESSION}`
        const { method, body } = req
        const res = await fetch(req.url, { method, headers, body, redirect: 'manual' })
        return {
          status: res.status,
          headers: Object.fromEntries(res.headers.entries()),
          body: await res.text(),
          headerCustody: {
            locationCount: res.headers.has('location') ? 1 : 0,
            headerTruncated: false,
          },
        }
      },
    })
    const result = await host.runProofScript({ oracle: 'sso_login_csrf', script: SCRIPT })
    const victimLog = sessions[0]?.wireLog()
    assert.ok(victimLog !== undefined, JSON.stringify(result, null, 2))
    return { result, victimLog }
  } finally {
    await app.close()
  }
}

const gapTargets = (log: CrossSiteWireLog) =>
  log.kind === 'incomplete' ? log.gaps.map(g => g.kind === 'attach_failed' && g.target) : []

describe('sso_login_csrf with a preview frame Chromium runs before the witness', () => {
  let chromiumGap: string | null = null
  before(async () => {
    try {
      const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await browser.close()
    } catch (err) {
      chromiumGap = `no Playwright Chromium on this node: ${String(err)}`
    }
  })

  test('a frame of the signed-in page only: the unbound callback confirms', async t => {
    if (chromiumGap !== null) return t.skip(chromiumGap)
    const { result, victimLog } = await prove(false)
    assert.deepEqual(gapTargets(victimLog), ['oopif'], 'the frame really left a hole')
    assert.equal(result.confirmed, true, JSON.stringify(result, null, 2))
  })

  test('clean twin: a state-bound callback never confirms (0 FP)', async t => {
    if (chromiumGap !== null) return t.skip(chromiumGap)
    const { result } = await prove(true)
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /sso_no_session_swap/)
  })
})
