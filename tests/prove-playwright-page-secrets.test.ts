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
 *   - the arm transcript records the label, and nothing the script returns holds the raw value.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'

import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  ScopedLiveFrameLocator,
  ScopedLiveLocator,
  ScopedLivePage,
  ScopedLiveResponse,
} from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const IDP = 'http://127.0.0.1:10'
const SECRET = 'vault-Pa55word-7f3c'
const LABEL = '[redacted:kovo.secret:alice:password]'

interface Fake {
  readonly log: string[]
  readonly transcripts: string[][]
}

function response(url: string, body: string): ScopedLiveResponse {
  return {
    status: 200,
    ok: true,
    url,
    headers: () => ({}),
    text: async () => body,
    json: async () => JSON.parse(body) as unknown,
    request: () => ({
      url: () => url,
      method: () => 'GET',
      headers: () => ({}),
      postData: () => null,
      resourceType: () => 'document',
    }),
  }
}

/** A login page: `#drift` navigates to the IdP mid-fill, `#broken` throws an error echoing the value. */
function fakePage(fake: Fake): ScopedLivePage {
  let url = 'about:blank'
  let typed = ''
  const locator = (sel: string): ScopedLiveLocator => ({
    ...factory(sel),
    first: () => locator(sel),
    last: () => locator(sel),
    nth: () => locator(sel),
    click: async () => {
      fake.log.push(`click ${sel} ${url}`)
      if (url === `${ORIGIN}/login` && typed === SECRET) url = `${ORIGIN}/dashboard`
    },
    fill: async v => {
      if (sel.includes('#broken')) throw new Error(`cannot type "${v}" into ${sel}`)
      fake.log.push(`fill ${sel} ${v} @${url}`)
      typed = v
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
    waitForResponse: async () => response(url, JSON.stringify({ echoed: typed })),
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
          rootNavAttempts: () => [],
          submitResponses: () => [],
          actions: () => [...actions],
          recordAction: (a: string) => void actions.push(a),
        },
      })
    },
  }
}

async function run(script: string, counters: string[] = []) {
  const fake: Fake = { log: [], transcripts: [] }
  const out = await createCodingProveHost({
    ...proveHostTestPorts(),
    browserPort: {
      kind: 'bound',
      forRound: () => runtime(fake),
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
    },
    credentialVault: {
      kind: 'bound',
      loginPersona: async () => ({ kind: 'mint_fault', fault: 'test_unused' }),
      personaLoginOrigins: persona => new Set(persona === 'alice' ? [ORIGIN] : []),
      vaultSecret: (persona, slot) => (persona === 'alice' && slot === 'password' ? SECRET : null),
    },
    runId: `playwright-secrets-${randomUUID()}`,
    targetOrigin: ORIGIN,
    allowedOrigins: [ORIGIN, IDP],
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: name => void counters.push(name),
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  }).runExploreScript({ timeoutMs: 4_000, script })
  assert.ok(!JSON.stringify(out).includes(SECRET), `raw secret leaked: ${JSON.stringify(out)}`)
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
      await attempt(() => page.goto('/login?pw=' + pw))
      await attempt(async () => page.locator('#' + pw))
      await attempt(() => page.getByLabel('User').fill('alice'))
      return codes.join('|')`,
      counters,
    )
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const refused = 'secret_foreign_origin'
    assert.equal(out.returnValue, [refused, refused, refused, refused, 'ok'].join('|'))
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
})
