/**
 * Rung-1 (<5s) guards for the SDK v2 live Playwright page surface (`prove-playwright-page.ts`) over a recording fake
 * `ScopedBrowserRuntime.openLivePage` port, driven through a real prove-host explore round:
 *   - `user.newPage()` opens a page bound to that user's persona, `user.pages()` lists it, `user.waitForEvent('page')`
 *     resolves on the next page (a popup included), and round teardown closes every root page;
 *   - chainable `KovoLocator` / `KovoPage` calls (`goto`, `fill`, `click`, `textContent`, `frameLocator`,
 *     `keyboard.press`, `waitForResponse`) delegate straight to the port;
 *   - mint handles resolve to plaintext only on the host (`goto` / `fill` / `setInputFiles`) and every string leaving
 *     the page is masked back to the handle; an off-scope `goto` fails closed before the port sees it;
 *   - `route.fulfill()` propagates `route_fulfill_forbidden`;
 *   - `Promise.all([page.waitForResponse(...), locator.click()])` settles with no `kovo.sync` barrier;
 *   - an unbound run browser rejects `user.newPage()` with `browser_unavailable`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'

import { NO_LIVE_LEASE } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { RouteFulfillForbiddenError } from '../src/server/boundary/browser/scoped-browser-live-locator.ts'
import type {
  LiveResponseMatcher,
  ScopedLiveFrameLocator,
  ScopedLiveLocator,
  ScopedLivePage,
  ScopedLiveResponse,
  ScopedLiveRouteHandler,
} from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { UNUSED_LOCATOR_MEMBERS, UNUSED_PAGE_MEMBERS } from './helpers/live-page-test-fakes.ts'

const ORIGIN = 'http://127.0.0.1:9'

interface Fake {
  /** Host-side record of every port call (what the page / wire would see: plaintext, never handles). */
  readonly log: string[]
  readonly pages: ScopedLivePage[]
  /** Each root lease's host action transcript (`navCustody.recordAction`), in open order. */
  readonly transcripts?: string[][]
  /** Wall-clock delay before `openLivePage` resolves, so a waiter must survive real macrotasks. */
  readonly openDelayMs?: number
}

function fakeResponse(url: string, body: string, method = 'GET'): ScopedLiveResponse {
  return {
    status: 200,
    ok: true,
    url,
    headers: () => ({ 'x-echo': url }),
    text: async () => body,
    json: async () => JSON.parse(body) as unknown,
    body: async () => Buffer.from(body),
    request: () => ({
      url: () => url,
      method: () => method,
      headers: () => ({ 'x-req': url }),
      postData: () => (method === 'GET' ? null : `posted ${url}`),
      postDataBuffer: () => (method === 'GET' ? null : Buffer.from(`posted ${url}`)),
      resourceType: () => 'fetch',
    }),
  }
}

function fakePage(persona: string, fake: Fake, root: boolean): ScopedLivePage {
  let url = 'about:blank'
  let closed = false
  const urlWaiters: Array<() => void> = []
  const closeWaiters: Array<() => void> = []
  const values = new Map<string, string>()
  const routes: ScopedLiveRouteHandler[] = []
  const waiters: Array<(r: ScopedLiveResponse) => void> = []
  const respond = async (r: ScopedLiveResponse) => {
    for (const w of waiters.splice(0)) w(r)
  }
  const locator = (sel: string): ScopedLiveLocator => {
    const self: ScopedLiveLocator = {
      ...factory(sel),
      ...UNUSED_LOCATOR_MEMBERS,
      first: () => locator(`${sel}>>first`),
      last: () => locator(`${sel}>>last`),
      nth: i => locator(`${sel}>>nth=${i}`),
      click: async () => {
        fake.log.push(`click ${sel}`)
        await respond(
          fakeResponse(
            `${ORIGIN}/api/clicked`,
            JSON.stringify({ saved: values.get('fill') ?? null }),
            'POST',
          ),
        )
      },
      fill: async v => {
        fake.log.push(`fill ${sel} ${v}`)
        values.set('fill', v)
      },
      hover: async () => void fake.log.push(`hover ${sel}`),
      check: async () => void fake.log.push(`check ${sel}`),
      press: async k => void fake.log.push(`press ${sel} ${k}`),
      selectOption: async v => [...v],
      setInputFiles: async files => void fake.log.push(`files ${sel} ${JSON.stringify(files)}`),
      textContent: async () => values.get('fill') ?? `text of ${sel}`,
      innerText: async () => `inner ${sel}`,
      inputValue: async () => values.get('fill') ?? '',
      getAttribute: async name => `${name}@${sel}`,
      count: async () => 1,
      isVisible: async () => true,
      waitFor: async () => undefined,
    }
    return self
  }
  const factory = (prefix: string): ScopedLiveFrameLocator => ({
    locator: s => locator(`${prefix} ${s}`.trim()),
    getByRole: (role, o) => locator(`${prefix} role=${role}[${o?.name ?? ''}]`.trim()),
    getByText: t => locator(`${prefix} text=${String(t)}`.trim()),
    getByLabel: t => locator(`${prefix} label=${String(t)}`.trim()),
    getByPlaceholder: t => locator(`${prefix} placeholder=${String(t)}`.trim()),
    getByTestId: t => locator(`${prefix} testid=${String(t)}`.trim()),
    frameLocator: s => factory(`${prefix} frame=${s}`.trim()),
  })
  const page: ScopedLivePage = {
    ...factory(''),
    ...UNUSED_PAGE_MEMBERS,
    goto: async target => {
      fake.log.push(`goto ${persona} ${target}`)
      for (const handler of routes) {
        await handler({
          request: () => ({
            url: () => target,
            method: () => 'GET',
            headers: () => ({}),
            postData: () => null,
            postDataBuffer: () => null,
            resourceType: () => 'document',
          }),
          continue: async () => void fake.log.push(`continue ${target}`),
          abort: async () => void fake.log.push(`abort ${target}`),
          fulfill: async () => {
            throw new RouteFulfillForbiddenError()
          },
        })
      }
      url = target
      for (const w of urlWaiters.splice(0)) w()
      return fakeResponse(target, `<h1>${target}</h1>`)
    },
    reload: async () => fakeResponse(url, ''),
    url: () => url,
    content: async () => `<html>${url}</html>`,
    // A synchronous predicate is tested on the current URL, then on every later navigation (Playwright semantics).
    waitForURL: async (matcher, o) => {
      fake.log.push(`waitForURL ${o?.waitUntil ?? 'load'}`)
      if (typeof matcher !== 'function') return
      const deadline = Date.now() + (o?.timeout || Infinity)
      while (!matcher(new URL(url))) {
        if (Date.now() >= deadline)
          throw new Error(`fake waitForURL: Timeout ${o?.timeout}ms exceeded.`)
        await new Promise<void>(r => {
          urlWaiters.push(r)
          if (deadline !== Infinity) setTimeout(r, deadline - Date.now())
        })
      }
    },
    waitForLoadState: async state => void fake.log.push(`waitForLoadState ${state ?? 'load'}`),
    waitForResponse: (matcher: LiveResponseMatcher) =>
      new Promise(resolve => {
        const check = async (r: ScopedLiveResponse) => {
          const hit = typeof matcher === 'function' ? await matcher(r) : true
          if (hit) resolve(r)
          else waiters.push(check)
        }
        waiters.push(r => void check(r))
      }),
    waitForRequest: async () => assert.fail('unused'),
    waitForEvent: async event => {
      if (event === 'popup') return fakePage(persona, fake, false)
      if (!closed) await new Promise<void>(r => closeWaiters.push(r))
      return page
    },
    keyboardPress: async key => void fake.log.push(`keyboard ${key}`),
    route: async (_pattern, handler) => void routes.push(handler),
    on: () => undefined,
    isClosed: () => closed,
    close: async () => {
      closed = true
      for (const w of closeWaiters.splice(0)) w()
      fake.log.push(`close ${persona}${root ? '' : ' popup'}`)
    },
  }
  if (root) fake.pages.push(page)
  return page
}

function fakeRuntime(fake: Fake): ScopedBrowserRuntime {
  const unused = async (): Promise<never> => {
    throw new Error('test: one-shot visits are not used here')
  }
  return {
    visitPage: unused,
    runSession: unused,
    openLivePage: async (persona, opts) => {
      opts.signal.throwIfAborted()
      if (fake.openDelayMs !== undefined) await new Promise(r => setTimeout(r, fake.openDelayMs))
      fake.log.push(`open ${persona}`)
      const actions: string[] = []
      fake.transcripts?.push(actions)
      return Object.assign(fakePage(persona, fake, true), {
        navCustody: {
          jarRef: `jar-${persona}`,
          entryExchangeRef: () => null,
          brokeredEntry: () => null,
          leaseExchangeRefs: () => [],
          rootNavAttempts: () => [],
          submitResponses: () => [],
          actions: () => [...actions],
          recordAction: (a: string) => void actions.push(a),
          execWitness: () => NO_LIVE_LEASE,
        },
      })
    },
  }
}

function host(fake: Fake | null, counters: string[] = []) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    ...(fake
      ? {
          browserPort: {
            kind: 'bound' as const,
            forRound: () => fakeRuntime(fake),
            crossOriginRead: { kind: 'unavailable' as const, reason: 'test_no_cors_reader' },
            crossSite: { kind: 'unavailable' as const, reason: 'test_no_cross_site' },
          },
        }
      : {}),
    runId: `playwright-page-${randomUUID()}`,
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: name => void counters.push(name),
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  })
}

describe('user.newPage(): live Playwright pages bound to a kovo.users persona', () => {
  it('binds pages to the persona, lists them, resolves waitForEvent("page") and closes them on round exit', async () => {
    const fake: Fake = { log: [], pages: [] }
    const out = await host(fake).runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner, outsider } = kovo.users
        const waited = owner.waitForEvent('page')
        const page = await owner.newPage()
        const first = await waited
        const other = await outsider.newPage()
        const nextPage = owner.waitForEvent('page')
        const popup = await page.waitForEvent('popup')
        const popped = await nextPage
        let bad = ''
        try { await owner.waitForEvent(['pop', 'up'].join('')) } catch (e) { bad = e.message }
        return [first === page, popped === popup, owner.pages().length, outsider.pages().length,
          owner.pages()[0] === page, other === page, /'page' only/.test(bad)].join('|')`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.returnValue, 'true|true|2|1|true|false|true')
    assert.deepEqual(
      fake.log.filter(l => l.startsWith('open')),
      ['open alice', 'open bob'],
    )
    assert.ok(
      fake.pages.every(p => p.isClosed()),
      'round teardown closed every root page',
    )
    assert.deepEqual(fake.log.filter(l => l.startsWith('close')).sort(), [
      'close alice',
      'close bob',
    ])
  })

  it('treats waitForEvent("page", { timeout: 0 }) as no timeout, as Playwright does', async () => {
    const fake: Fake = { log: [], pages: [], openDelayMs: 30 }
    const out = await host(fake).runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner } = kovo.users
        const waited = owner.waitForEvent('page', { timeout: 0 })
        const page = await owner.newPage()
        return (await waited) === page`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.returnValue, true)
  })

  it('delegates chainable locators and page calls straight to the live port', async () => {
    const fake: Fake = { log: [], pages: [], transcripts: [] }
    const out = await host(fake).runExploreScript({
      timeoutMs: 4_000,
      script: `
        const page = await kovo.users.owner.newPage()
        const res = await page.goto('/notes')
        await page.locator('form').getByRole('textbox', { name: 'Title' }).first().fill('hello')
        await page.frameLocator('#editor').getByText('Save').nth(1).click()
        await page.keyboard.press('Enter')
        const text = await page.getByTestId('title').textContent()
        return [res.status(), res.ok(), res.url(), await res.text(), text, page.url(), await page.content(),
          await page.locator('a').getAttribute('href')].join('|')`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(
      out.returnValue,
      [200, true, `${ORIGIN}/notes`, `<h1>${ORIGIN}/notes</h1>`, 'hello', `${ORIGIN}/notes`]
        .concat([`<html>${ORIGIN}/notes</html>`, 'href@a'])
        .join('|'),
    )
    assert.deepEqual(fake.log.slice(1), [
      `goto alice ${ORIGIN}/notes`,
      'fill form role=textbox[Title]>>first hello',
      'click frame=#editor text=Save>>nth=1',
      'keyboard Enter',
      'close alice',
    ])
    // The arm transcript: every non-entry action with its locator chain and host-resolved value (the entry goto and
    // read-only calls never record).
    assert.deepEqual(fake.transcripts, [
      [
        JSON.stringify([
          'page >> locator("form") >> getByRole("textbox",{"name":"Title"}) >> first()',
          'fill',
          ['hello'],
        ]),
        JSON.stringify([
          'page >> frameLocator("#editor") >> getByText("Save",null) >> nth(1)',
          'click',
          [],
        ]),
        JSON.stringify(['page', 'keyboard.press', ['Enter']]),
      ],
    ])
  })

  it('substitutes mint handles on the host only and masks plaintext in everything the page returns', async () => {
    const fake: Fake = { log: [], pages: [] }
    const out = await host(fake).runExploreScript({
      timeoutMs: 4_000,
      script: `
        const c = String(kovo.mint('victimCanary'))
        const page = await kovo.users.owner.newPage()
        const res = await page.goto('/notes/' + c)
        await page.locator('#t').fill('note ' + c)
        await page.locator('#f').setInputFiles({ name: 'a.txt', mimeType: 'text/plain', content: c, encoding: 'utf8' })
        let denied = ''
        try { await page.goto('https://elsewhere.invalid/x') } catch (e) { denied = e.message }
        return { c, url: page.url(), echo: res.headers()['x-echo'], text: await page.locator('#t').textContent(),
          value: await page.locator('#t').inputValue(), denied }`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const r = out.returnValue as Record<string, string>
    assert.match(r.c!, /__KOVO_MINT_/)
    assert.equal(r.url, `${ORIGIN}/notes/${r.c}`, 'page url masked back to the handle')
    assert.equal(r.echo, `${ORIGIN}/notes/${r.c}`)
    assert.equal(r.text, `note ${r.c}`)
    assert.equal(r.value, `note ${r.c}`)
    assert.match(r.denied!, /outside the approved scope/)
    const wire = fake.log.join('\n')
    assert.ok(!wire.includes('__KOVO_MINT_'), `the page saw only plaintext: ${wire}`)
    assert.ok(
      !fake.log.some(l => l.includes('elsewhere.invalid')),
      'off-scope goto never reached the port',
    )
    const plain = /goto alice http:\/\/127\.0\.0\.1:9\/notes\/(\S+)/.exec(wire)?.[1] ?? ''
    assert.ok(plain.length >= 4)
    assert.ok(fake.log.includes(`fill #t note ${plain}`))
    assert.ok(fake.log.some(l => l.startsWith('files #f') && l.includes(`"content":"${plain}"`)))
  })

  it('propagates route.fulfill() as route_fulfill_forbidden and lets route.continue() through', async () => {
    const fake: Fake = { log: [], pages: [] }
    const out = await host(fake).runExploreScript({
      timeoutMs: 4_000,
      script: `
        const page = await kovo.users.owner.newPage()
        let seen = ''
        await page.route('**/*', async route => {
          seen = route.request().url()
          try { await route.fulfill({ status: 200, body: 'forged' }) } catch (e) {
            seen += ' ' + e.reasonCode
            await route.continue()
          }
        })
        await page.goto('/a')
        return seen`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.returnValue, `${ORIGIN}/a route_fulfill_forbidden`)
    assert.ok(fake.log.includes(`continue ${ORIGIN}/a`))

    const thrown = await host({ log: [], pages: [] }).runExploreScript({
      timeoutMs: 4_000,
      script: `
        const page = await kovo.users.owner.newPage()
        await page.route('**/*', route => route.fulfill({ body: 'forged' }))
        await page.goto('/a')`,
    })
    assert.equal(thrown.ok, false)
    assert.match(JSON.stringify(thrown.error), /route_fulfill_forbidden/)
  })

  it('Promise.all([waitForResponse, click]) settles concurrently with no kovo.sync barrier', async () => {
    const fake: Fake = { log: [], pages: [] }
    const counters: string[] = []
    const out = await host(fake, counters).runExploreScript({
      timeoutMs: 4_000,
      script: `
        const page = await kovo.users.owner.newPage()
        await page.locator('#t').fill('v1')
        const [res] = await Promise.all([
          page.waitForResponse(r => r.url().endsWith('/api/clicked')),
          page.getByRole('button', { name: 'Save' }).click(),
        ])
        return [res.status(), (await res.json()).saved].join('|')`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.returnValue, '200|v1')
    assert.ok(!counters.some(c => c.startsWith('coding_prove.sync')), counters.join(','))
    assert.ok(counters.includes('coding_prove.live_page.opened'))
  })

  it('response.request(), waitForURL(predicate) and waitForEvent("close") follow Playwright semantics', async () => {
    const fake: Fake = { log: [], pages: [] }
    const out = await host(fake).runExploreScript({
      timeoutMs: 4_000,
      script: `
        const c = String(kovo.mint('victimCanary'))
        const page = await kovo.users.owner.newPage()
        const tested = []
        const reached = page.waitForURL(async url => {
          tested.push(url.pathname)
          return url instanceof URL && url.searchParams.get('code') === c
        }, { waitUntil: 'domcontentloaded' })
        await page.goto('/login')
        await page.goto('/cb?code=' + c)
        await reached
        const [res] = await Promise.all([page.waitForResponse('**/api/clicked'), page.locator('#go').click()])
        const req = res.request()
        const closed = page.waitForEvent('close')
        await page.close()
        const same = (await closed) === page
        let bad = ''
        try { await page.waitForEvent(['lo', 'ad'].join('')) } catch (e) { bad = e.reasonCode }
        return { tested, method: req.method(), url: req.url(), postData: req.postData(), same, bad, c }`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const r = out.returnValue as Record<string, unknown>
    assert.deepEqual(
      r.tested,
      ['blank', '/login', '/cb'],
      'the predicate is re-tested on each new URL',
    )
    assert.equal(r.method, 'POST')
    assert.equal(r.url, `${ORIGIN}/api/clicked`)
    assert.equal(r.postData, `posted ${ORIGIN}/api/clicked`)
    assert.equal(r.same, true, 'waitForEvent("close") resolves with the page itself')
    assert.equal(r.bad, 'sandbox_api_misuse')
    assert.ok(fake.log.includes('waitForLoadState domcontentloaded'), fake.log.join('\n'))
    assert.ok(!fake.log.join('\n').includes('__KOVO_MINT_'), 'the page saw only plaintext')
  })

  it('RegExp url matchers test the masked url host-side, never minted plaintext (no yes/no oracle)', async () => {
    const fake: Fake = { log: [], pages: [] }
    const out = await host(fake).runExploreScript({
      timeoutMs: 4_000,
      script: `
        const c = String(kovo.mint('victimCanary'))
        const page = await kovo.users.owner.newPage()
        await page.goto('/cb?code=' + c)
        const handle = /code=__KOVO_MINT_[0-9a-f]+__$/g
        handle.lastIndex = { valueOf() { throw new Error('valueOf ran host-side') } }
        await page.waitForURL(handle, { timeout: 50 })
        await page.waitForURL(handle, { timeout: 50 })
        let plaintext = 'matched'
        try { await page.waitForURL(/code=(?!__KOVO_MINT_)/, { timeout: 50 }) } catch (e) { plaintext = 'timeout' }
        const evil = /api\\/clicked$/
        evil.exec = () => { throw new Error('script exec ran host-side') }
        const [res] = await Promise.all([page.waitForResponse(evil), page.locator('#go').click()])
        return { plaintext, url: res.url() }`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, { plaintext: 'timeout', url: `${ORIGIN}/api/clicked` })
    assert.ok(!fake.log.join('\n').includes('__KOVO_MINT_'), 'the page saw only plaintext')
  })

  it('waitForURL(predicate) times out like Playwright when no URL ever matches', async () => {
    const out = await host({ log: [], pages: [] }).runExploreScript({
      timeoutMs: 4_000,
      script: `
        const page = await kovo.users.owner.newPage()
        await page.goto('/a')
        try { await page.waitForURL(() => false, { timeout: 50 }) } catch (e) { return e.message }`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.match(String(out.returnValue), /Timeout \d+ms exceeded/)
  })

  it('rejects user.newPage() with browser_unavailable when the run has no rendered browser', async () => {
    const counters: string[] = []
    const out = await host(null, counters).runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner } = kovo.users
        const listed = owner.pages().length
        try { await owner.newPage() } catch (e) { return listed + '|' + e.reasonCode }`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.returnValue, '0|browser_unavailable')
    assert.ok(counters.includes('coding_prove.browser.unavailable'))
  })
})
