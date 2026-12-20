/**
 * DJ-SSM S2: post-submit `open_redirect` rounds settle on their script pages first.
 *
 *  - Routing: a round whose root script pages navigated is judged on its script pages (`settleOpenRedirectScriptPages`)
 *    before the host would arm its planned HTTP twin, and a script-page pairing gap rejects under its own typed code.
 *  - Loopback Chromium over the real prove seam (zero outbound non-loopback packets): a 2-page post-submit
 *    `location = next` confirms; same-origin, external non-canary and failed (401) submit clean twins reject.
 *  - `submitNavCueOf` cues from typed wire facts only, relayed in an HTTP-arm rejection hint as `submit_nav_cue: <cue>`.
 *  - Reject lattice: the live-nav and script-page codes are `flash_suppliable` (never refuted, never a lead).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { LiveNavCustody } from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { settleHeaderContract } from '../src/server/verify/coding-prove/oracles/header-contract.settle.ts'
import { submitNavCueOf } from '../src/server/verify/coding-prove/prove-header-contract-settlement.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { mintCanaryOrigin } from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import { roundLiveEntry } from '../src/server/verify/coding-prove/prove-live-nav-arms.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { createSeamScanRuntime, type SeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ORIGIN = 'https://qa-host.invalid'
const FORM = { 'content-type': 'text/plain', origin: 'null' }

interface ArmShape {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
}

const exchangeOf = (
  id: string,
  role: 'variant' | 'control',
  seq: number,
  next: string,
  arm: ArmShape,
) => {
  const body = `next=${encodeURIComponent(next)}`
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'POST',
    path: '/go',
    pathAndQuery: '/go',
    query: {},
    rawRequestUrl: `${ORIGIN}/go`,
    rawRequestHeaders: FORM,
    rawRequestBody: body,
    requestHeaders: FORM,
    requestBody: body,
    requestJson: null,
    status: arm.status,
    responseHeaders: arm.headers,
    responseBody: arm.body,
    responseJson: null,
    actorPersona: 'anonymous',
    actorTenant: '',
    actorRole: '',
    credentialFingerprint: '',
    roleTag: role,
    usedHandles: [] as string[],
  }
}

/** A script page lease whose entry never commits (no pairing, but the round's pages still navigated). */
const uncommitted = { brokeredEntry: () => null } as unknown as LiveNavCustody

/** One `kovo.http`-arm round on a fake core; `control: null` leaves the control to the host planner. */
async function settleHttpRound(opts: {
  readonly sidePages: number
  readonly variant: (canary: string) => ArmShape
  readonly control: ArmShape | null
}) {
  const state = {
    round: 1,
    exchanges: [] as unknown[],
    canaries: [],
    mints: new Map(),
    deferred: [] as (() => void)[],
    seq: 0,
  } as unknown as RoundState
  const canary = mintCanaryOrigin(state, 'redirectCanary')
  const enter = roundLiveEntry(state)
  for (let i = 0; i < opts.sidePages; i++)
    await enter('anonymous', uncommitted, async () => undefined)
  const exchanges: unknown[] = [
    exchangeOf('redir-variant', 'variant', 1, `${canary}/x`, opts.variant(canary)),
  ]
  if (opts.control) exchanges.push(exchangeOf('redir-control', 'control', 2, '/home', opts.control))
  ;(state as unknown as { exchanges: unknown[] }).exchanges = exchanges
  // No send ports: a planner HTTP twin armed in this round would throw before it ever reached the kernel.
  const core = {
    runId: 'run-dj-ssm-s2',
    targetOrigin: ORIGIN,
    evidence: { kind: 'unbound', reason: 'test' },
    kernelSnapshots: { kind: 'unbound', reason: 'test' },
    onCounter: () => undefined,
  } as unknown as ProveHostCore
  const out = await settleHeaderContract(core, state, {
    oracle: 'header_contract',
    mode: 'open_redirect',
    script: '',
  })
  return { out, sent: state.exchanges.length - exchanges.length }
}

const REDIRECT_302 = (canary: string): ArmShape => ({
  status: 302,
  headers: { location: `${canary}/x` },
  body: '',
})

describe('DJ-SSM S2 routing: script pages before the HTTP-twin planner', () => {
  it('TP: kovo.http arms with no script page still confirm', async () => {
    const { out } = await settleHttpRound({
      sidePages: 0,
      variant: REDIRECT_302,
      control: { status: 302, headers: { location: '/home' }, body: '' },
    })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })

  it('clean twin: a scripted round with a lone kovo.http variant never arms the planner twin', async () => {
    const { out, sent } = await settleHttpRound({
      sidePages: 1,
      variant: REDIRECT_302,
      control: null,
    })
    assert.equal(sent, 0)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'redirect_http_arms_side_page', JSON.stringify(out))
  })

  it('clean twin: a JSON answer to a form POST echoing the canary relays submit_nav_cue answer_echoes_canary', async () => {
    const json = { 'content-type': 'application/json' }
    const { out } = await settleHttpRound({
      sidePages: 0,
      variant: canary => ({
        status: 200,
        headers: json,
        body: JSON.stringify({ next: `${canary}/x` }),
      }),
      control: { status: 200, headers: json, body: '{"next":"/home"}' },
    })
    assert.equal(out.confirmed, false)
    assert.ok(out.reasonCode?.startsWith('redirect_'), JSON.stringify(out))
    assert.match(out.hint ?? '', /submit_nav_cue: answer_echoes_canary/)
  })
})

describe('DJ-SSM S2 submitNavCueOf (typed wire facts only)', () => {
  const canaryOrigin = 'https://kovo-canary-5e81d2.invalid'
  const html = { 'content-type': 'text/html; charset=utf-8' }
  const json = { 'content-type': 'application/json' }
  const cue = (
    rejectedBy: string | null,
    v: { method: string; status: number; headers: object; body: string },
  ) =>
    submitNavCueOf({
      rejectedBy,
      canaryOrigin,
      variant: {
        method: v.method,
        status: v.status,
        responseHeaders: v.headers as Record<string, string>,
        responseBody: v.body,
      },
    })

  it('render_no_input_navigation: a rendered 2xx HTML variant that never navigated', () => {
    const doc = { method: 'GET', status: 200, headers: html, body: '<form></form>' }
    assert.equal(cue('redirect_browser_variant_no_navigation', doc), 'render_no_input_navigation')
    assert.equal(cue('redirect_browser_nav_not_canary_origin', doc), null)
    assert.equal(cue('redirect_browser_variant_no_navigation', { ...doc, headers: json }), null)
  })

  it('answer_echoes_canary: a non-3xx, non-document answer to an unsafe method echoing the canary host', () => {
    const answer = {
      method: 'POST',
      status: 200,
      headers: json,
      body: `{"next":"${canaryOrigin}/landing"}`,
    }
    assert.equal(cue('redirect_variant_not_3xx', answer), 'answer_echoes_canary')
    assert.equal(cue('redirect_variant_not_3xx', { ...answer, method: 'GET' }), null)
    assert.equal(cue('redirect_variant_not_3xx', { ...answer, body: '{"next":"/home"}' }), null)
    assert.equal(cue('redirect_variant_not_3xx', { ...answer, status: 302 }), null)
    assert.equal(cue(null, answer), null)
  })
})

describe('DJ-SSM S2 reject lattice', () => {
  it('live-nav and script-page codes are flash_suppliable (never refuted, never a lead)', () => {
    for (const code of [
      'redirect_browser_variant_no_navigation',
      'redirect_browser_control_navigates_to_canary',
      'redirect_browser_nav_not_canary_origin',
      'redirect_browser_nav_document_unreadable',
      'redirect_variant_not_3xx',
      'redirect_live_script_side_page',
      'redirect_live_script_control_page_missing',
      'redirect_live_script_entry_unsealed',
    ])
      assert.equal(classifyKernelRejectCode(code), 'flash_suppliable', code)
  })
})

/** A `fetch()` login form whose 2xx answer runs `after`; `api` is the login endpoint. */
const loginPage = (after: string, api = '/api/login') =>
  '<!doctype html><title>Sign in</title>' +
  '<form id="f"><label>Email <input name="email"></label><button>Sign in</button></form>' +
  '<script>const next = new URLSearchParams(location.search).get("next");' +
  'f.onsubmit = async e => { e.preventDefault();' +
  `const r = await fetch("${api}", { method: "POST", headers: { "content-type": "application/json" },` +
  ' body: JSON.stringify({ email: f.email.value }) });' +
  `if (r.ok) { ${after} } else { location = next } }</script>`

const PAGES: Readonly<Record<string, string>> = {
  // Vulnerable: the 2xx login answer runs `location = next`.
  '/login': loginPage('location = next'),
  // Clean twins: same-origin landing, an external host that is not the canary, a 401 submit.
  '/login-home': loginPage('location = "/home"'),
  '/login-external': loginPage('location = "http://elsewhere.invalid/landing"'),
  '/login-denied': loginPage('location = next', '/api/login-denied'),
  '/home': '<!doctype html><title>Home</title><p>Home</p>',
}

interface LoopbackApp {
  readonly origin: string
  readonly hosts: string[]
  close(): Promise<void>
}

async function startApp(): Promise<LoopbackApp> {
  const hosts: string[] = []
  const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
    hosts.push(req.headers.host ?? '')
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (req.method === 'POST' && url.pathname.startsWith('/api/login')) {
      req.resume()
      const denied = url.pathname === '/api/login-denied'
      res.writeHead(denied ? 401 : 200, { 'content-type': 'application/json' })
      return res.end(denied ? '{"error":"unauthorized"}' : '{"ok":true}')
    }
    const page = PAGES[url.pathname]
    res.writeHead(page === undefined ? 404 : 200, { 'content-type': 'text/html; charset=utf-8' })
    res.end(page ?? '<!doctype html><p>not found</p>')
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    hosts,
    close: () => {
      srv.closeAllConnections()
      return new Promise<void>(r => srv.close(() => r()))
    },
  }
}

describe('DJ-SSM S2 post-submit script pages over the real prove seam (loopback Chromium)', () => {
  let app: LoopbackApp | null = null
  let rt: SeamScanRuntime | null = null
  let gap: string | null = null
  before(async () => {
    try {
      const probe = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await probe.close()
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
      return
    }
    app = await startApp()
    rt = await createSeamScanRuntime({ target: app.origin, browser: true, personas: {} })
  })
  after(async () => {
    await rt?.dispose()
    await app?.close()
  })

  /** The a01-open-redirect-submit.ts shape: canary-entry variant page, then the benign same-path control page. */
  const prove = (path: string, nexts = `[canary + '/landing', '/home']`) => {
    if (!rt) throw new Error('runtime unbound')
    const script = [
      `const canary = kovo.mint('redirectCanary')`,
      `for (const next of ${nexts}) {`,
      `  const page = await kovo.users.anon.newPage()`,
      `  await page.goto('${path}?next=' + encodeURIComponent(next))`,
      `  await page.getByLabel('Email').fill('qa@example.test')`,
      `  await Promise.all([page.waitForResponse('**/api/**'),`,
      `    page.getByRole('button', { name: 'Sign in' }).click()])`,
      `  await page.waitForURL(/\\/(home|landing)?$/, { timeout: 2000 }).catch(() => undefined)`,
      `  await page.close()`,
      `}`,
    ].join('\n')
    return rt.kernel.runProofScript({ oracle: 'header_contract', mode: 'open_redirect', script })
  }
  const assertLoopbackOnly = () => {
    const own = new URL(app!.origin).host
    assert.deepEqual(
      app!.hosts.filter(h => h !== own),
      [],
    )
  }

  it('TP: a 2-page post-submit `location = next` confirms from its live_submit_nav witness', async t => {
    if (gap) return t.skip(gap)
    const out = await prove('/login')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok((rt!.counters()['coding_prove.live_submit_nav.minted'] ?? 0) > 0)
    assertLoopbackOnly()
  })

  const cleanTwins: readonly (readonly [string, string, string])[] = [
    ['same-origin landing', '/login-home', 'redirect_browser_variant_no_navigation'],
    ['external non-canary landing', '/login-external', 'redirect_browser_nav_not_canary_origin'],
    ['failed 401 form submit', '/login-denied', 'redirect_live_submit_no_submit_response'],
  ]
  for (const [name, path, code] of cleanTwins) {
    it(`clean twin: ${name} rejects (${code})`, async t => {
      if (gap) return t.skip(gap)
      const out = await prove(path)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, code, JSON.stringify(out))
      assert.equal(classifyKernelRejectCode(code), 'flash_suppliable')
      assertLoopbackOnly()
    })
  }

  it('clean twin: a lone canary-entry page rejects under its typed pairing gap', async t => {
    if (gap) return t.skip(gap)
    const out = await prove('/login', `[canary + '/landing']`)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'redirect_live_script_control_page_missing', JSON.stringify(out))
    assertLoopbackOnly()
  })
})
