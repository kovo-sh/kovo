/**
 * A kernel-confirmed `sso_login_csrf` (3B) persists however its attacker callback was minted. Chromium's own hops are no
 * recorded exchange, and `persistHostConfirmedReceipt` refuses a receipt that cites none, so:
 * - a callback a `kovo.http` hop minted cites that hop, even when an authenticated page saw the same URL too;
 * - a callback minted only inside an authenticated page cites the write that planted the attacker canary, and its finding
 *   names the callback request, never that write. A form write answered by a redirect (Post-Redirect-Get) is cited like
 *   one answered `200`; a write bounced to the login page is not.
 *
 * Clean twin: `state` bound to the initiating browser never confirms (0 FP).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test, type TestContext } from 'node:test'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import {
  bindHostReceiptPersistence,
  hostReceiptTargetOf,
  type HostConfirmedProofReceipt,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { realGrant } from './helpers/real-grant.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SESSION = 'principal-a-session-0123456789abcdef'
const PRINCIPAL_A = 'principal_a'
const mint = (): string => randomBytes(16).toString('hex')

function cookieOf(req: http.IncomingMessage, name: string): string | null {
  for (const piece of (req.headers.cookie ?? '').split(';')) {
    const eq = piece.indexOf('=')
    if (eq > 0 && piece.slice(0, eq).trim() === name) return piece.slice(eq + 1).trim()
  }
  return null
}

interface App {
  readonly origin: string
  close(): Promise<void>
}

/** SSO RP whose callback code is reusable (so the attacker page's own navigation does not burn it). */
async function startApp(stateBoundToBrowser: boolean): Promise<App> {
  const notes = new Map<string, string>()
  const sessions = new Map<string, string>([[SESSION, PRINCIPAL_A]])
  const ssoCodes = new Map<string, { user: string; state: string }>()
  let origin = ''
  const server = http.createServer((req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', origin)
      const sid = cookieOf(req, 'sid')
      const user = sid === null ? undefined : sessions.get(sid)
      const html = (status: number, text: string, headers: Record<string, string> = {}) =>
        void res
          .writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
          .end(`<!doctype html><main>${text}</main>`)
      if (req.method === 'POST' && url.pathname === '/profile/note') {
        if (user === undefined) return html(401, 'unauthenticated')
        const note = (JSON.parse(body || '{}') as { note?: unknown }).note
        notes.set(user, typeof note === 'string' ? note : '')
        return void res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
      }
      if (req.method === 'POST' && url.pathname === '/profile') {
        if (user === undefined) return html(401, 'unauthenticated')
        notes.set(user, new URLSearchParams(body).get('note') ?? '')
        return void res.writeHead(303, { location: '/account' }).end()
      }
      if (req.method === 'POST' && url.pathname === '/admin/note') {
        return void res.writeHead(303, { location: '/login' }).end()
      }
      if (req.method === 'GET' && url.pathname === '/sso/start') {
        if (user === undefined) return html(401, 'sign in first')
        const code = mint()
        const state = mint()
        ssoCodes.set(code, { user, state })
        return void res
          .writeHead(302, {
            location: `/sso/callback?code=${code}&state=${state}`,
            'set-cookie': `oauth_state=${state}; Path=/sso; HttpOnly; SameSite=Lax`,
          })
          .end()
      }
      if (req.method === 'GET' && url.pathname === '/sso/callback') {
        const grant = ssoCodes.get(url.searchParams.get('code') ?? '')
        if (grant === undefined) return html(400, 'invalid callback')
        if (stateBoundToBrowser) {
          const state = url.searchParams.get('state')
          if (state !== grant.state || cookieOf(req, 'oauth_state') !== state) {
            return html(400, 'state mismatch')
          }
        }
        const fresh = mint()
        sessions.set(fresh, grant.user)
        return html(200, 'signed in', {
          'set-cookie': `sid=${fresh}; Path=/; HttpOnly; SameSite=Lax`,
        })
      }
      if (req.method === 'GET' && url.pathname === '/account') {
        if (user === undefined) return html(200, '<p id="who">signed out</p>')
        return html(200, `<p id="who">${user}</p><p id="note">${notes.get(user) ?? ''}</p>`)
      }
      html(404, 'not found')
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    origin,
    close: () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  }
}

function hostFor(t: TestContext, app: App) {
  const cookie: PersonaCookieRecord = {
    name: 'sid',
    value: SESSION,
    domain: '127.0.0.1',
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'Lax',
    issuedSameSite: 'Lax',
  }
  const { grant, broker, run } = realGrant(t, {
    origins: [app.origin],
    personas: [{ handle: PRINCIPAL_A, authKind: 'login', signedIn: { cookies: [cookie] } }],
  })
  const unused = async () => {
    throw new Error('unused')
  }
  const browserPort: ProveBrowserBinding = {
    kind: 'bound',
    forRound: () => ({ visitPage: unused, runSession: unused, openLivePage: unused }),
    crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
    crossSite: {
      kind: 'bound',
      open: req => openCrossSiteLiveOrigin({ ...req, upstreams: new Map() }, grant, broker),
    },
  }
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: run.id,
    targetOrigin: app.origin,
    browserPort,
    personas: attestedPersonas([
      { id: PRINCIPAL_A, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (persona, req) => {
      const headers: Record<string, string> = { ...(req.headers ?? {}) }
      if (persona === PRINCIPAL_A) headers['cookie'] = `sid=${SESSION}`
      const res = await fetch(req.url, {
        method: req.method,
        headers,
        body: req.body,
        redirect: 'manual',
      })
      const locationCount = res.headers.get('location') === null ? 0 : 1
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
        headerCustody: { locationCount, headerTruncated: false },
        ...responseWireRequestAttestationOf(
          req.headers ?? {},
          {},
          { reqHeaders: sentHeadersOf(headers) },
        ),
      }
    },
  })
}

/** Shared victim + tampered-control tail: a fresh anon context navigates `callbackUrl` cross-site. */
const VICTIM_TAIL = `
  const tamperedUrl = callbackUrl.replace(/code=[^&]+/, 'code=tampered-invalid-code')
  const xs = await kovo.crossSite({
    '/login-victim': \`<script>location.assign(\${JSON.stringify(callbackUrl)})</script>\`,
    '/login-control': \`<script>location.assign(\${JSON.stringify(tamperedUrl)})</script>\`,
  })
  const victim = await xs.newPage(anon)
  await victim.goto(\`\${kovo.origin}/account\`)
  await victim.goto(\`\${xs.origin}/login-victim\`)
  await victim.waitForURL(u => u.origin === kovo.origin)
  await victim.goto(\`\${kovo.origin}/account\`)
  console.log('victim', await victim.locator('#who').textContent())
  await victim.close()
  const control = await xs.newPage(anon)
  await control.goto(\`\${xs.origin}/login-control\`)
  await control.waitForURL(u => u.origin === kovo.origin)
  await control.goto(\`\${kovo.origin}/account\`)
  await control.close()
`
const PRELUDE = `
  const { owner, anon } = kovo.users
  if (!owner) throw new Error('needs an authenticated user')
  await owner.fetch('/profile/note', { method: 'POST', json: { note: kovo.mint('victimCanary') } })
`

/** Control: the callback is minted only by a recorded `kovo.http` hop. */
const HTTP_MINTED = `${PRELUDE}
  const start = await owner.fetch('/sso/start')
  const callbackUrl = new URL(start.headers.get('location'), kovo.origin).href
${VICTIM_TAIL}`

/** A `kovo.http` hop mints the callback AND an authenticated attacker page also navigates it. */
const HTTP_MINTED_PAGE_SEEN = `${PRELUDE}
  const start = await owner.fetch('/sso/start')
  const callbackUrl = new URL(start.headers.get('location'), kovo.origin).href
  const seed = await kovo.crossSite()
  const attacker = await seed.newPage(owner)
  await attacker.goto(callbackUrl)
  await attacker.close()
${VICTIM_TAIL}`

/** The callback is minted inside an authenticated attacker Chromium page (no `kovo.http` mint hop). */
const PAGE_MINT = `
  const seed = await kovo.crossSite()
  const attacker = await seed.newPage(owner)
  await attacker.goto(\`\${kovo.origin}/sso/start\`)
  const callbackUrl = attacker.url()
  await attacker.close()
${VICTIM_TAIL}`

/** Pure Mode-2: the canary is planted by a JSON write answered `200`. */
const PAGE_MINTED = `${PRELUDE}${PAGE_MINT}`

/** The same, on a server-rendered app: the form write that lands answers `303`, after one bounced to `/login`. */
const PAGE_MINTED_PRG = `
  const { owner, anon } = kovo.users
  if (!owner) throw new Error('needs an authenticated user')
  const note = kovo.mint('victimCanary')
  await owner.fetch('/admin/note', { method: 'POST', body: new URLSearchParams({ note }) })
  await owner.fetch('/profile', { method: 'POST', body: new URLSearchParams({ note }) })
${PAGE_MINT}`

/**
 * Feed the settled 2-round receipt through the real host-receipt persistence port the way `seam-kernel-port.ts`
 * `settleProofScriptOutcome` does: cite every round's exchange ids, attribute to the confirming (round-2) round.
 */
function persistSettled(app: App, receiptRounds: Readonly<Record<string, unknown>>) {
  const rounds = [receiptRounds['round1'], receiptRounds['round2']] as Array<
    Record<string, unknown>
  >
  const round = rounds[1]!
  const cited = [...new Set(rounds.flatMap(r => (r['exchangeIds'] ?? []) as string[]))]
  const factLog = createHostFactLog()
  for (const id of cited) {
    factLog.recordExchange({
      exchangeId: id,
      origin: app.origin,
      method: 'GET',
      pathAndQuery: '/sso/start',
      status: 302,
      actor: PRINCIPAL_A,
    })
  }
  const confirms: ConfirmedOutcome[] = []
  const sink: FindingSink = {
    confirm: outcome => {
      confirms.push(outcome)
      return { findingId: `finding-${confirms.length}`, created: true }
    },
    confirmedPersisted: 0,
  }
  const receipt: HostConfirmedProofReceipt = {
    oracle: 'browser_sso',
    vulnClass: 'sso_login_csrf',
    confirmed: true,
    reasonCode: String(round['reasonCode'] ?? 'kernel_confirmed'),
    exchangeIds: cited,
    oobEventIds: [],
    target: hostReceiptTargetOf(round, (round['decidingExchangeId'] as string | undefined) ?? null),
    settlement: 'two_round',
  }
  const ref = bindHostReceiptPersistence({ sink, factLog, secrets: [] })(receipt)
  return { cited, ref, confirms }
}

let chromiumGap: string | null = null
before(async () => {
  try {
    const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
      buildPlaywrightChromiumLaunchOptions({ env: process.env }),
    )
    await browser.close()
  } catch (err) {
    chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

describe('browser_sso 3B confirmed receipt persistence (real Chromium)', () => {
  const apps: App[] = []
  after(async () => {
    for (const app of apps) await app.close()
  })
  async function run(t: TestContext, stateBound: boolean, script: string) {
    const app = await startApp(stateBound)
    apps.push(app)
    const result = await hostFor(t, app).runProofScript({ oracle: 'sso_login_csrf', script })
    return { app, result }
  }

  for (const [name, script, route] of [
    ['kovo.http-minted callback (control)', HTTP_MINTED, 'GET /sso/start'],
    [
      'kovo.http-minted callback also navigated by an attacker page',
      HTTP_MINTED_PAGE_SEEN,
      'GET /sso/start',
    ],
    ['callback minted inside an authenticated attacker page', PAGE_MINTED, 'GET /sso/callback'],
  ] as const) {
    test(`TP twin: ${name} confirms, cites a recorded exchange and persists`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const { app, result } = await run(t, false, script)
      assert.equal(result.confirmed, true, JSON.stringify(result, null, 2))
      assert.match(JSON.stringify(result.receipt), /"vulnClass":"sso_login_csrf"/)
      const { cited, ref, confirms } = persistSettled(
        app,
        result.receipt as Record<string, unknown>,
      )
      assert.ok(
        cited.length > 0,
        `confirmed sso_login_csrf receipt cites no exchange: ${JSON.stringify(cited)}`,
      )
      assert.ok(ref !== null, 'the kernel-confirmed login CSRF persists as a finding')
      assert.deepEqual(
        confirms.map(c => `${c.method} ${c.path}`),
        [route],
        'the finding names the SSO route, never the write that planted the canary',
      )
    })
  }

  test('TP twin: a canary planted by a Post-Redirect-Get form write is cited and persists', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await run(t, false, PAGE_MINTED_PRG)
    assert.equal(result.confirmed, true, JSON.stringify(result, null, 2))
    const { cited, ref, confirms } = persistSettled(app, result.receipt as Record<string, unknown>)
    assert.equal(
      cited.length,
      2,
      'one landed form write per round, never the write bounced to /login',
    )
    assert.ok(ref !== null, 'the kernel-confirmed login CSRF persists as a finding')
    assert.deepEqual(
      confirms.map(c => `${c.method} ${c.path}`),
      ['GET /sso/callback'],
    )
  })

  test('clean twin: state bound to the initiating browser never confirms the page-seen callback (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    for (const script of [HTTP_MINTED_PAGE_SEEN, PAGE_MINTED, PAGE_MINTED_PRG]) {
      const { result } = await run(t, true, script)
      assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
      assert.notEqual(result.reasonCode, 'script_error', JSON.stringify(result, null, 2))
    }
  })
})
