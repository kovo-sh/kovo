/**
 * Rung-1 (<5s) guards for `owner.secret(slot)` inside `user.newPage()` fills (`prove-playwright-page-io.ts`), driven
 * through a real prove-host explore round over a recording fake `openLivePage` port (the fake log is what the page /
 * wire would see):
 *   - a same-origin login form `fill(owner.secret('password'))` types the real vault value, the post-login redirect
 *     lands, and every string the script reads back (input value, response body, url) carries only the label;
 *   - a fill on another in-scope origin (an IdP origin that is not the persona's login origin), inside a
 *     `frameLocator`, or a placeholder in a url / selector fails closed `secret_foreign_origin` with no value on the
 *     wire;
 *   - a page that leaves the login origin while the fill runs rejects the call; a fill error is masked;
 *   - the arm transcript records the label, and nothing the script returns holds the raw value;
 *   - Gap 2 (loopback): `owner.secret('username')` beside `'password'` submits both raw vault values to a real
 *     127.0.0.1 login endpoint, while the echoing response, console lines and arm transcript carry only their labels
 *     (placeholder custody is slot-agnostic: the test vault holds a `username` slot).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'

import { NO_LIVE_LEASE } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  ScopedLiveFrameLocator,
  ScopedLiveLocator,
  ScopedLivePage,
  ScopedLiveResponse,
} from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { UNUSED_LOCATOR_MEMBERS, UNUSED_PAGE_MEMBERS } from './helpers/live-page-test-fakes.ts'

const ORIGIN = 'http://127.0.0.1:9'
const IDP = 'http://127.0.0.1:10'
const SECRET = 'vault-Pa55word-7f3c'
const LABEL = '[redacted:kovo.secret:alice:password]'
const USERNAME = 'vault-alice-login-91d2'
const USER_LABEL = '[redacted:kovo.secret:alice:username]'

interface Fake {
  readonly origin: string
  readonly log: string[]
  readonly transcripts: string[][]
  /**
   * A real loopback login: the page posts every filled field to `${origin}/login` on click (default: none) and its
   * response's `request()` carries the POST body exactly as the loopback endpoint recorded it on the wire.
   */
  readonly submit?: (
    fields: URLSearchParams,
  ) => Promise<{ status: number; body: string; recordedBody: string }>
}

/** The request behind a response: a document GET, or the recorded login POST. */
type SentRequest = { readonly method: string; readonly postData: string | null }
const DOCUMENT_GET: SentRequest = { method: 'GET', postData: null }

function response(url: string, body: string, sent: SentRequest = DOCUMENT_GET): ScopedLiveResponse {
  return {
    status: 200,
    ok: true,
    url,
    headers: () => ({}),
    text: async () => body,
    json: async () => JSON.parse(body) as unknown,
    body: async () => Buffer.from(body),
    request: () => ({
      url: () => url,
      method: () => sent.method,
      headers: () => ({}),
      postData: () => sent.postData,
      postDataBuffer: () => (sent.postData === null ? null : Buffer.from(sent.postData)),
      resourceType: () => (sent.postData === null ? 'document' : 'fetch'),
    }),
  }
}

/** A login page: `#drift` navigates to the IdP mid-fill, `#broken` throws an error echoing the value. */
function fakePage(fake: Fake): ScopedLivePage {
  let url = 'about:blank'
  let typed = ''
  let served: string | null = null
  let posted: SentRequest = DOCUMENT_GET
  const fields = new URLSearchParams()
  const submitted = Promise.withResolvers<void>()
  const locator = (sel: string): ScopedLiveLocator => ({
    ...factory(sel),
    ...UNUSED_LOCATOR_MEMBERS,
    first: () => locator(sel),
    last: () => locator(sel),
    nth: () => locator(sel),
    click: async () => {
      fake.log.push(`click ${sel} ${url}`)
      if (url !== `${fake.origin}/login`) return
      if (fake.submit === undefined) {
        if (typed === SECRET) url = `${fake.origin}/dashboard`
        return
      }
      const res = await fake.submit(fields)
      served = res.body
      posted = { method: 'POST', postData: res.recordedBody }
      if (res.status === 200) url = `${fake.origin}/dashboard`
      submitted.resolve()
    },
    fill: async v => {
      if (sel.includes('#broken')) throw new Error(`cannot type "${v}" into ${sel}`)
      fake.log.push(`fill ${sel} ${v} @${url}`)
      typed = v
      fields.set(sel, v)
      if (sel.includes('#drift')) url = `${IDP}/consent`
    },
    hover: async () => undefined,
    check: async () => undefined,
    press: async () => undefined,
    selectOption: async v => [...v],
    setInputFiles: async () => undefined,
    textContent: async () => `welcome ${typed}`,
    innerText: async () => typed,
    inputValue: async () => typed,
    getAttribute: async () => typed,
    count: async () => 1,
    isVisible: async () => true,
    waitFor: async () => undefined,
  })
  const factory = (prefix: string): ScopedLiveFrameLocator => ({
    locator: s => locator(`${prefix} ${s}`.trim()),
    getByRole: role => locator(`${prefix} role=${role}`.trim()),
    getByText: t => locator(`${prefix} text=${String(t)}`.trim()),
    getByLabel: t => locator(`${prefix} label=${String(t)}`.trim()),
    getByPlaceholder: t => locator(`${prefix} placeholder=${String(t)}`.trim()),
    getByTestId: t => locator(`${prefix} testid=${String(t)}`.trim()),
    frameLocator: s => factory(`${prefix} frame=${s}`.trim()),
  })
  return {
    ...factory(''),
    ...UNUSED_PAGE_MEMBERS,
    goto: async target => {
      fake.log.push(`goto ${target}`)
      url = target
      return response(target, `<form>${target}</form>`)
    },
    reload: async () => response(url, ''),
    url: () => url,
    content: async () => `<input value="${typed}">`,
    waitForURL: async () => undefined,
    waitForLoadState: async () => undefined,
    waitForResponse: async () => {
      if (fake.submit !== undefined) await submitted.promise
      return response(url, served ?? JSON.stringify({ echoed: typed }), posted)
    },
    waitForRequest: async () => assert.fail('unused'),
    waitForEvent: async () => fakePage(fake),
    keyboardPress: async () => undefined,
    route: async () => undefined,
    on: () => undefined,
    isClosed: () => false,
    close: async () => undefined,
  }
}

function runtime(fake: Fake): ScopedBrowserRuntime {
  const unused = async (): Promise<never> => {
    throw new Error('test: one-shot visits are not used here')
  }
  return {
    visitPage: unused,
    runSession: unused,
    openLivePage: async () => {
      const actions: string[] = []
      fake.transcripts.push(actions)
      return Object.assign(fakePage(fake), {
        navCustody: {
          jarRef: 'jar-alice',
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

async function run(
  script: string,
  counters: string[] = [],
  loopback: Pick<Fake, 'origin' | 'submit'> = { origin: ORIGIN },
) {
  const fake: Fake = { ...loopback, log: [], transcripts: [] }
  const origin = fake.origin
  const vault: Readonly<Record<string, string>> = { password: SECRET, username: USERNAME }
  const out = await createCodingProveHost({
    ...proveHostTestPorts(),
    browserPort: {
      kind: 'bound',
      forRound: () => runtime(fake),
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    },
    credentialVault: {
      kind: 'bound',
      personaLoginUniverse: () => 'round_universe',
      loginPersona: async () => ({ kind: 'mint_fault', fault: 'test_unused' }),
      stepUpFactorCode: () => null,
      personaLoginOrigins: persona => new Set(persona === 'alice' ? [origin] : []),
      vaultSecret: (persona, slot) => (persona === 'alice' ? (vault[slot] ?? null) : null),
    },
    runId: `playwright-secrets-${randomUUID()}`,
    targetOrigin: origin,
    allowedOrigins: [origin, IDP],
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: name => void counters.push(name),
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  }).runExploreScript({ timeoutMs: 4_000, script })
  for (const raw of [SECRET, USERNAME])
    assert.ok(!JSON.stringify(out).includes(raw), `raw secret leaked: ${JSON.stringify(out)}`)
  return { out, fake }
}

describe('owner.secret(...) in user.newPage() fills', () => {
  it('types the vault value on the login origin, follows the redirect and masks every read back', async () => {
    const counters: string[] = []
    const { out, fake } = await run(
      `
      const { owner } = kovo.users
      const page = await owner.newPage()
      await page.goto('/login')
      await page.getByLabel('Password').fill(owner.secret('password'))
      const value = await page.getByLabel('Password').inputValue()
      const [res] = await Promise.all([page.waitForResponse(/./), page.getByRole('button').click()])
      return { value, body: await res.text(), url: page.url(), html: await page.content() }`,
      counters,
    )
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, {
      value: LABEL,
      body: JSON.stringify({ echoed: LABEL }),
      url: `${ORIGIN}/dashboard`,
      html: `<input value="${LABEL}">`,
    })
    assert.ok(
      fake.log.includes(`fill label=Password ${SECRET} @${ORIGIN}/login`),
      fake.log.join('\n'),
    )
    assert.ok(fake.log.includes(`click role=button ${ORIGIN}/login`))
    assert.deepEqual(fake.transcripts, [
      [
        JSON.stringify(['page >> getByLabel("Password",null)', 'fill', [LABEL]]),
        JSON.stringify(['page >> getByRole("button",null)', 'click', []]),
      ],
    ])
    assert.ok(counters.includes('coding_prove.live_page.secret_filled'))
  })

  it('fails closed on a foreign origin, inside a frame, and in a url or selector', async () => {
    const counters: string[] = []
    const { out, fake } = await run(
      `
      const { owner } = kovo.users
      const pw = owner.secret('password')
      const page = await owner.newPage()
      const codes = []
      const attempt = async op => { try { await op(); codes.push('ok') } catch (e) { codes.push(e.reasonCode) } }
      await page.goto('${IDP}/login')
      await attempt(() => page.getByLabel('Password').fill(pw))
      await page.goto('/login')
      await attempt(() => page.frameLocator('#sso').getByLabel('Password').fill(pw))
      await attempt(() => page.locator('#sso >> internal:control=enter-frame >> #pw').fill(pw))
      await attempt(() => page.locator('#form').locator('iframe >> internal:control=enter-frame').locator('#pw').fill(pw))
      await attempt(() => page.goto('/login?pw=' + pw))
      await attempt(async () => page.locator('#' + pw))
      await attempt(() => page.getByLabel('User').fill('alice'))
      return codes.join('|')`,
      counters,
    )
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const refused = 'secret_foreign_origin'
    assert.equal(
      out.returnValue,
      [refused, refused, refused, refused, refused, refused, 'ok'].join('|'),
    )
    assert.deepEqual(
      fake.log.filter(l => l.startsWith('fill')),
      [`fill label=User alice @${ORIGIN}/login`],
      'no refused fill reached the page',
    )
    assert.ok(!fake.log.some(l => l.includes('kovo-secret-')), 'no placeholder on the wire')
    for (const carrier of ['origin', 'frame', 'url', 'text'])
      assert.ok(counters.includes(`coding_prove.live_page.secret_refused.${carrier}`), carrier)
  })

  it('rejects a fill whose page left the login origin, and masks a fill error', async () => {
    const { out } = await run(`
      const { owner } = kovo.users
      const page = await owner.newPage()
      await page.goto('/login')
      const seen = []
      for (const sel of ['#broken', '#drift'])
        try { await page.locator(sel).fill(owner.secret('password')) } catch (e) { seen.push(e.reasonCode ?? '-', e.message) }
      seen.push(await page.locator('#x').textContent())
      return seen`)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const [, brokenMessage, driftCode, driftMessage, text] = out.returnValue as string[]
    assert.equal(driftCode, 'secret_foreign_origin')
    assert.match(driftMessage!, /left the login origin/)
    assert.match(
      brokenMessage!,
      /cannot type ".*redacted:kovo\.secret:alice:password.*" into #broken/,
    )
    assert.equal(text, `welcome ${LABEL}`)
  })

  it("injects owner.secret('username') and 'password' into a loopback login and masks every echo", async t => {
    const received: string[] = []
    const server = createServer((req, res) => {
      let body = ''
      req.on('data', (chunk: Buffer) => void (body += chunk.toString('utf8')))
      req.on('end', () => {
        received.push(`${req.method} ${req.url} ${body}`)
        const form = new URLSearchParams(body)
        const user = form.get('label=Username')
        const ok = user === USERNAME && form.get('label=Password') === SECRET
        res.writeHead(ok ? 200 : 401, { 'content-type': 'text/html' })
        res.end(`<p>welcome ${user ?? '-'}</p><input value="${form.get('label=Password') ?? ''}">`)
      })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    t.after(() => {
      server.closeAllConnections()
      server.close()
    })
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const submit = async (fields: URLSearchParams) => {
      const res = await fetch(`${origin}/login`, { method: 'POST', body: fields })
      const body = await res.text()
      // The broker POST body exactly as the loopback endpoint recorded it on the wire.
      const recordedBody = received.at(-1)!.split(' ').slice(2).join(' ')
      return { status: res.status, body, recordedBody }
    }
    const counters: string[] = []
    const { out, fake } = await run(
      `
      const { owner } = kovo.users
      const page = await owner.newPage()
      await page.goto('/login')
      await page.getByLabel('Username').fill(owner.secret('username'))
      await page.getByLabel('Password').fill(owner.secret('password'))
      const [res] = await Promise.all([page.waitForResponse(/./), page.getByRole('button').click()])
      const body = await res.text()
      console.log('BODY ' + body)
      const sent = res.request()
      console.log('SENT ' + sent.postData())
      return {
        body,
        url: page.url(),
        value: await page.getByLabel('Password').inputValue(),
        sent: { method: sent.method(), postData: sent.postData() },
      }`,
      counters,
      { origin, submit },
    )
    assert.equal(out.ok, true, JSON.stringify(out.error))
    // The loopback endpoint received both raw vault values exactly once (clean injection on the login origin).
    assert.equal(received.length, 1)
    const form = new URLSearchParams(received[0]!.split(' ').slice(2).join(' '))
    assert.ok(received[0]!.startsWith('POST /login '), received[0])
    assert.equal(form.get('label=Username'), USERNAME)
    assert.equal(form.get('label=Password'), SECRET)
    // Everything the script reads back, logs or returns carries only the stable labels.
    const echoed = `<p>welcome ${USER_LABEL}</p><input value="${LABEL}">`
    // The recorded broker POST body reads back with BOTH slots redacted (the wire held both raw values).
    const wire = (user: string, pass: string) => `label%3DUsername=${user}&label%3DPassword=${pass}`
    assert.equal(received[0], `POST /login ${wire(USERNAME, SECRET)}`)
    const sentBody = wire(USER_LABEL, LABEL)
    assert.deepEqual(out.returnValue, {
      body: echoed,
      url: `${origin}/dashboard`,
      value: LABEL,
      sent: { method: 'POST', postData: sentBody },
    })
    assert.ok(out.consoleLines.includes(`BODY ${echoed}`), out.consoleLines.join('\n'))
    assert.ok(out.consoleLines.includes(`SENT ${sentBody}`), out.consoleLines.join('\n'))
    assert.deepEqual(fake.transcripts, [
      [
        JSON.stringify(['page >> getByLabel("Username",null)', 'fill', [USER_LABEL]]),
        JSON.stringify(['page >> getByLabel("Password",null)', 'fill', [LABEL]]),
        JSON.stringify(['page >> getByRole("button",null)', 'click', []]),
      ],
    ])
    assert.ok(
      fake.log.includes(`fill label=Username ${USERNAME} @${origin}/login`),
      fake.log.join('\n'),
    )
    assert.ok(counters.includes('coding_prove.live_page.secret_filled'))
  })
})
