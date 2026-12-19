/**
 * `ScopedBrowserRuntime.openLivePage` end to end over REAL Chromium: `bindLiveSeamBrowser` -> `bindScopedBrowserGrant`
 * -> `ScopedBrowser.openLivePage` -> context-level WireTap -> real `RequestBroker` -> 127.0.0.1 app, plus the passive
 * `dialog_nonce_seen` observer (unit + real dialogs).
 *
 * Pins: persona custody (the broker attaches the persona's vault cookie; page text egress is scrubbed) and origin scope;
 * live locator chaining / actions / queries; `route.continue` falls through to the WireTap (exchange recorded, override
 * re-screened) while `route.fulfill` fails closed `route_fulfill_forbidden`; teardown on close / lease abort / owner
 * close releases the pool slot; a nonce-bearing dialog is diagnostic telemetry only (never C-8 attestation) and never
 * collides with a script `on('dialog')` listener.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import {
  attachPassiveDialogObserver,
  createHostExecutionAttestor,
  DIALOG_NONCE_SEEN_EVENT,
  NO_PRIOR_NONCES,
  type DialogNonceSeen,
  type ObservedDialog,
} from '../src/server/boundary/browser/scoped-browser-attestor.ts'
import {
  bindScopedBrowserGrant,
  type ScopedBrowserLivePageOptions,
  type ScopedBrowserRuntime,
} from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { RouteFulfillForbiddenError } from '../src/server/boundary/browser/scoped-browser-live-locator.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import { UNGUARDED_REQUESTS } from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker-types.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SESSION_SECRET = 'livePageSessionS3cretValue91'
const PERSONA_COOKIE = `appsession=${SESSION_SECRET}`
const NONCE = 'kovo_att_livePageDialogNonce0123456789'
const html = (body: string): string =>
  `<!doctype html><html><head><title>live</title></head><body>${body}</body></html>`

const HOME = html(
  '<p id="who">WHO</p><p id="raw">RAW</p>' +
    '<form onsubmit="return false"><label for="n">Name</label><input id="n" placeholder="Your name">' +
    '<input id="k" onkeydown="document.getElementById(\'key\').textContent = event.key"></form>' +
    '<p id="key"></p><button>Send</button><p data-testid="out"></p>' +
    '<iframe src="/inner"></iframe>' +
    '<script>document.querySelector("button").onclick = () => {' +
    "  const name = document.getElementById('n').value;" +
    "  fetch('/api/echo?name=' + encodeURIComponent(name)).then(r => r.json())" +
    "    .then(j => { document.querySelector('[data-testid=out]').textContent = 'echo:' + j.name })" +
    "    .catch(() => { document.querySelector('[data-testid=out]').textContent = 'failed' })" +
    '}</script>',
)

interface AppState {
  readonly seen: Array<{ path: string; cookie: string }>
}

function appHandler(state: AppState) {
  return (req: IncomingMessage, res: ServerResponse): unknown => {
    req.resume()
    const url = new URL(req.url ?? '/', 'http://app.local')
    const cookie = req.headers.cookie ?? ''
    state.seen.push({ path: `${url.pathname}${url.search}`, cookie })
    const send = (status: number, type: string, body: string) =>
      res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' }).end(body)
    const who = cookie.includes(PERSONA_COOKIE) ? 'persona:web' : 'anonymous'
    if (url.pathname === '/') {
      return send(200, 'text/html', HOME.replace('WHO', who).replace('RAW', `cookie=${cookie}`))
    }
    if (url.pathname === '/arm') {
      const v = url.searchParams.get('v') ?? ''
      return res
        .writeHead(200, { 'content-type': 'text/html', 'set-cookie': `arm=${v}; Path=/; HttpOnly` })
        .end(html(`<p>armed ${v}</p>`))
    }
    if (url.pathname === '/inner')
      return send(200, 'text/html', html('<span>inner frame text</span>'))
    if (url.pathname === '/api/echo') {
      return send(200, 'application/json', JSON.stringify({ name: url.searchParams.get('name') }))
    }
    if (url.pathname === '/dialog') {
      const kind = url.searchParams.get('kind') ?? 'alert'
      const msg = JSON.stringify(url.searchParams.get('msg') ?? '')
      const script =
        kind === 'alert'
          ? `alert(${msg}); document.title = 'after-alert'`
          : kind === 'confirm'
            ? `document.title = 'confirm:' + confirm(${msg})`
            : `document.title = 'prompt:' + prompt(${msg}, 'dflt')`
      return send(
        200,
        'text/html',
        html(`<p id="r"></p><script>${script};
        document.getElementById('r').textContent = document.title</script>`),
      )
    }
    return send(404, 'text/plain', 'nope')
  }
}

const persona = (origin: string) =>
  ({
    id: 'p_web',
    handle: 'web',
    roleLabel: 'web',
    tenantRef: 'org-a',
    privilege: 'owner',
    originAllowlist: [origin],
    canaryMarkers: [],
    authKind: 'cookie',
    headerName: 'Cookie',
    secret: PERSONA_COOKIE,
  }) as unknown as ResolvedPersona

function liveOptions(
  signal: AbortSignal,
  dialogNonces: readonly string[] = [],
): ScopedBrowserLivePageOptions {
  return {
    signal,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: UNGUARDED_REQUESTS,
    dialogNonces,
    entry: { kind: 'navigate' },
  }
}

/** Resolve within `ms` or fail (a torn-down page / released slot must settle promptly). */
async function within<T>(ms: number, p: Promise<T>, what: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timed out: ${what}`)), ms)
  })
  try {
    return await Promise.race([p, timeout])
  } finally {
    clearTimeout(timer)
  }
}

describe('passive dialog observer (unit)', () => {
  function fakeDialog(message: string) {
    const calls: string[] = []
    const dialog: ObservedDialog = {
      type: () => 'alert',
      message: () => message,
      defaultValue: () => '',
      accept: async text => void calls.push(`accept:${text ?? ''}`),
      dismiss: async () => void calls.push('dismiss'),
    }
    return { dialog, calls }
  }
  function fakePage() {
    const listeners: Array<(d: ObservedDialog) => void> = []
    return {
      on: (_event: 'dialog', l: (d: ObservedDialog) => void) => void listeners.push(l),
      fire: async (d: ObservedDialog) => {
        for (const l of listeners) l(d)
        await new Promise(resolve => setImmediate(resolve))
      },
      listeners,
    }
  }

  test('records dialog_nonce_seen and host-dismisses only when no script listener settled it', async () => {
    const page = fakePage()
    const seen: DialogNonceSeen[] = []
    const errors: unknown[] = []
    attachPassiveDialogObserver(page, {
      nonces: [NONCE],
      onNonceSeen: s => void seen.push(s),
      onListenerError: e => void errors.push(e),
    })
    assert.equal(page.listeners.length, 1, 'the observer is the ONE Playwright dialog listener')
    const hit = fakeDialog(`xss ${NONCE} fired`)
    await page.fire(hit.dialog)
    assert.deepEqual(
      seen.map(s => [s.kind, s.dialogType]),
      [['dialog_nonce_seen', 'alert']],
    )
    assert.deepEqual(hit.calls, ['dismiss'])
    const miss = fakeDialog('plain alert, no nonce')
    await page.fire(miss.dialog)
    assert.equal(seen.length, 1, 'a dialog without a watched nonce records nothing')
    assert.deepEqual(errors, [])
  })

  test('a script listener settles the dialog itself: the host never double-handles or races it', async () => {
    const page = fakePage()
    const errors: unknown[] = []
    const observer = attachPassiveDialogObserver(page, {
      nonces: [NONCE],
      onNonceSeen: () => undefined,
      onListenerError: e => void errors.push(e),
    })
    observer.addListener(async d => {
      await new Promise(resolve => setTimeout(resolve, 5))
      await d.accept('typed')
    })
    const d = fakeDialog(NONCE)
    await page.fire(d.dialog)
    await new Promise(resolve => setTimeout(resolve, 20))
    assert.deepEqual(
      d.calls,
      ['accept:typed'],
      'host waited for the listener and skipped its dismiss',
    )
    observer.addListener(() => {
      throw new Error('listener boom')
    })
    const failing = fakeDialog('x')
    await page.fire(failing.dialog)
    await new Promise(resolve => setTimeout(resolve, 20))
    assert.deepEqual(failing.calls, ['accept:typed'], 'the healthy listener still settled it')
    assert.match(
      String(errors[0]),
      /listener boom/,
      'a throwing listener is surfaced, never swallowed',
    )
  })

  test('dialog_nonce_seen never feeds the C-8 attestor (0 FP: no isolated_binding substitute)', async () => {
    const attestor = createHostExecutionAttestor({ nonce: NONCE, priorNonces: NO_PRIOR_NONCES })
    const page = fakePage()
    const seen: DialogNonceSeen[] = []
    attachPassiveDialogObserver(page, {
      nonces: [attestor.nonce],
      onNonceSeen: s => void seen.push(s),
      onListenerError: () => undefined,
    })
    await page.fire(fakeDialog(NONCE).dialog)
    assert.equal(seen.length, 1)
    const snap = attestor.snapshot()
    assert.equal(snap.verified, false)
    assert.equal(snap.callbackCount, 0)
    assert.deepEqual(attestor.verifySinks(), [])
  })
})

describe('ScopedBrowserRuntime.openLivePage (real Chromium, loopback app)', () => {
  const state: AppState = { seen: [] }
  const server = createServer(appHandler(state))
  const recorded: BrokerExchangeResult[] = []
  const events: Array<{ kind: string; detail: Record<string, unknown> | undefined }> = []
  let origin = ''
  let grant: Grant | null = null
  let scoped: ScopedBrowser | null = null
  let runtime: ScopedBrowserRuntime | null = null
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
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const storage = {
      event: (
        _runId: string | null,
        kind: string,
        _message: string,
        detail?: Record<string, unknown>,
      ) => void events.push({ kind, detail }),
    } as unknown as SecondOrderStore
    scoped = new ScopedBrowser(new RequestBroker({ rejectUnauthorized: false }), { storage })
    grant = makeLabGrant(origin, {
      tier: 3,
      personas: new Map([['web', persona(origin)]]),
    }) as unknown as Grant
    runtime = bindLiveSeamBrowser(scoped, grant, [origin], ex => {
      recorded.push(ex)
      return `ex_${recorded.length}`
    })
  })
  after(async () => {
    await scoped?.close()
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  const open = (
    who = 'web',
    signal = new AbortController().signal,
    nonces: readonly string[] = [],
  ) => {
    if (!runtime) throw new Error('runtime unbound')
    return runtime.openLivePage(who, liveOptions(signal, nonces))
  }

  test("per-arm jar fork: one arm's Set-Cookie rotation never reaches a sibling arm or the baseline", async t => {
    if (gap) return t.skip(gap)
    const cookieAt = (from: number) =>
      state.seen.slice(from).find(s => s.path === '/')?.cookie ?? ''
    const armA = await open('web')
    const armB = await open('web')
    try {
      await armA.goto(`${origin}/arm?v=A`)
      let mark = state.seen.length
      await armA.goto(`${origin}/`)
      assert.ok(
        cookieAt(mark).includes('arm=A'),
        'the arm keeps its own rotation in its forked jar',
      )
      mark = state.seen.length
      await armB.goto(`${origin}/`)
      const sibling = cookieAt(mark)
      assert.ok(sibling.includes(PERSONA_COOKIE), 'the sibling arm still carries persona custody')
      assert.ok(!sibling.includes('arm=A'), "the sibling arm never sees arm A's rotation")
    } finally {
      await armA.close()
      await armB.close()
    }
    const later = await open('web')
    try {
      const mark = state.seen.length
      await later.goto(`${origin}/`)
      assert.ok(
        !cookieAt(mark).includes('arm=A'),
        'a closed arm never leaked into the persona baseline',
      )
    } finally {
      await later.close()
    }
  })

  test('persona custody + origin scope: the broker carries the vault cookie, page egress is scrubbed', async t => {
    if (gap) return t.skip(gap)
    const page = await open('web')
    try {
      const response = await page.goto(`${origin}/`)
      assert.equal(response?.status, 200)
      assert.equal(response?.ok, true)
      assert.equal(await page.locator('#who').textContent(), 'persona:web')
      const raw = await page.locator('#raw').textContent()
      assert.ok(
        raw !== null && !raw.includes(SESSION_SECRET),
        'the persona secret never leaves the page unscrubbed',
      )
      assert.ok(!(await page.content()).includes(SESSION_SECRET))
      assert.ok(!(await response!.text()).includes(SESSION_SECRET))
      assert.ok(
        recorded.some(ex => ex.pathAndQuery === '/'),
        'the document exchange reached the run recorder',
      )
      await assert.rejects(page.goto('http://127.0.0.1:9/elsewhere'), BrokerDenied)
      await assert.rejects(page.goto('file:///etc/passwd'), BrokerDenied)
      assert.equal(page.url(), `${origin}/`)
    } finally {
      await page.close()
    }
    assert.equal(page.isClosed(), true)
    const anon = await open('anonymous')
    try {
      await anon.goto(`${origin}/`)
      assert.equal(
        await anon.locator('#who').textContent(),
        'anonymous',
        'zero credentials on the anonymous persona',
      )
    } finally {
      await anon.close()
    }
  })

  test('live locators: chaining, role/label/placeholder/testid/frame, actions, queries, waitForResponse, keyboard', async t => {
    if (gap) return t.skip(gap)
    const page = await open('web')
    try {
      await page.goto(`${origin}/`)
      const form = page.locator('form')
      await form.getByLabel('Name').fill('Ada')
      assert.equal(await page.getByPlaceholder('Your name').inputValue(), 'Ada')
      const [echo] = await Promise.all([
        page.waitForResponse(r => r.url.includes('/api/echo')),
        page.getByRole('button', { name: 'Send' }).click(),
      ])
      assert.deepEqual(await echo.json(), { name: 'Ada' })
      await page.getByText('echo:Ada').waitFor()
      assert.equal(await page.getByTestId('out').textContent(), 'echo:Ada')
      assert.equal(await page.locator('input').count(), 2)
      assert.equal(await page.locator('input').first().getAttribute('id'), 'n')
      assert.equal(await page.getByRole('button').isVisible(), true)
      await page.locator('#k').click()
      await page.keyboardPress('Enter')
      assert.equal(await page.locator('#key').innerText(), 'Enter')
      assert.equal(await page.frameLocator('iframe').getByText('inner frame text').count(), 1)
      assert.ok(
        recorded.some(ex => ex.pathAndQuery === '/api/echo?name=Ada'),
        'page fetch rode the broker',
      )
    } finally {
      await page.close()
    }
  })

  test('route.continue falls through to the host WireTap; route.fulfill fails closed route_fulfill_forbidden', async t => {
    if (gap) return t.skip(gap)
    const page = await open('web')
    try {
      await page.goto(`${origin}/`)
      let offScope: unknown = null
      await page.route('**/api/echo*', async route => {
        assert.equal(route.request().method(), 'GET')
        try {
          await route.continue({ url: 'http://127.0.0.1:9/api/echo?name=x' })
        } catch (err) {
          offScope = err
          await route.continue({ url: `${origin}/api/echo?name=overridden` })
        }
      })
      recorded.length = 0
      await page.getByPlaceholder('Your name').fill('Bob')
      await page.getByRole('button', { name: 'Send' }).click()
      await page.getByText('echo:overridden').waitFor()
      assert.ok(
        offScope instanceof BrokerDenied,
        'an off-scope continue override is refused before the wire',
      )
      const echoed = recorded.find(ex => ex.pathAndQuery.startsWith('/api/echo'))
      assert.equal(
        echoed?.pathAndQuery,
        '/api/echo?name=overridden',
        'continue rode the WireTap -> broker',
      )
      const hit = state.seen.findLast(s => s.path.startsWith('/api/echo'))
      assert.ok(hit?.cookie.includes(PERSONA_COOKIE), 'the WireTap hop carried the persona custody')

      const forged = await open('web')
      try {
        await forged.goto(`${origin}/`)
        await forged.route('**/api/echo*', route =>
          route.fulfill({ status: 200, body: '{"name":"forged"}' }),
        )
        recorded.length = 0
        // The latched handler failure surfaces from the script's next live call (the click or the wait after it).
        const drive = async () => {
          await forged.getByRole('button', { name: 'Send' }).click()
          await forged.getByText('failed').waitFor()
        }
        await assert.rejects(drive(), (err: unknown) => {
          assert.ok(err instanceof RouteFulfillForbiddenError)
          assert.match(String(err), /route_fulfill_forbidden/)
          return true
        })
        await forged.getByText('failed').waitFor()
        assert.equal(
          await forged.getByTestId('out').textContent(),
          'failed',
          'the request was aborted, never forged',
        )
        assert.ok(
          !recorded.some(ex => ex.pathAndQuery.startsWith('/api/echo')),
          'no forged exchange recorded',
        )
      } finally {
        await forged.close()
      }
    } finally {
      await page.close()
    }
  })

  test('dialogs: passive dialog_nonce_seen telemetry; script on(dialog) settles it without collision', async t => {
    if (gap) return t.skip(gap)
    const page = await open('web', new AbortController().signal, [NONCE])
    try {
      events.length = 0
      await page.goto(`${origin}/dialog?kind=alert&msg=${NONCE}`)
      await page.getByText('after-alert').waitFor()
      assert.deepEqual(
        events.filter(e => e.kind === DIALOG_NONCE_SEEN_EVENT).map(e => e.detail?.dialogType),
        ['alert'],
      )
      const handled: string[] = []
      page.on('dialog', async dialog => {
        handled.push(`${dialog.type()}:${dialog.message()}`)
        await (dialog.type() === 'prompt' ? dialog.accept('typed') : dialog.accept())
      })
      await page.goto(`${origin}/dialog?kind=confirm&msg=sure`)
      await page.getByText('confirm:true').waitFor()
      await page.goto(`${origin}/dialog?kind=prompt&msg=${NONCE}`)
      await page.getByText('prompt:typed').waitFor()
      assert.deepEqual(handled, ['confirm:sure', `prompt:${NONCE}`])
      assert.equal(events.filter(e => e.kind === DIALOG_NONCE_SEEN_EVENT).length, 2)
    } finally {
      await page.close()
    }
  })

  test('isolated visit: a nonce-bearing alert is telemetry only, never C-8 attestation (0 FP)', async t => {
    if (gap) return t.skip(gap)
    events.length = 0
    const r = await runtime!.visitPage('web', `${origin}/dialog?kind=alert&msg=${NONCE}`, {
      requestGuard: UNGUARDED_REQUESTS,
      attestationNonce: NONCE,
      timeoutMs: 15_000,
    })
    assert.equal(events.filter(e => e.kind === DIALOG_NONCE_SEEN_EVENT).length, 1)
    assert.equal(r.c8Attested, false, 'a dialog never substitutes for an isolated_binding callback')
    assert.equal(r.c8Attestation?.callbackCount, 0)
  })

  test('teardown: close / lease abort / owner close release the pool slot (no leaked Chromium)', async t => {
    if (gap || !grant || !scoped) return t.skip(gap ?? 'unbound')
    const local = new ScopedBrowser(new RequestBroker({ rejectUnauthorized: false }))
    const single = bindScopedBrowserGrant({
      port: createBrowserPort({
        openBrowser: async () => ({ browser: local, close: async () => undefined }),
      }),
      grant,
      allowedOrigins: [origin],
      maxConcurrent: 1,
    })
    try {
      const first = await single.openLivePage('web', liveOptions(new AbortController().signal))
      await first.close()
      const round = new AbortController()
      const second = await within(
        10_000,
        single.openLivePage('web', liveOptions(round.signal)),
        'slot after close',
      )
      await second.goto(`${origin}/`)
      round.abort(new Error('round closed'))
      const third = await within(
        10_000,
        single.openLivePage('web', liveOptions(new AbortController().signal)),
        'slot after abort',
      )
      assert.equal(second.isClosed(), true, 'the round abort tore the page down')
      await local.close()
      assert.equal(third.isClosed(), true, 'owner close tears down every live page')
      await assert.rejects(
        single.openLivePage('web', liveOptions(new AbortController().signal)),
        /closed/,
      )
    } finally {
      await local.close()
    }
  })
})
