/**
 * Rung-1 (<5s) contract of the page-level Playwright shorthands and of the calls a page refuses, through a real
 * prove-host explore round over a recording fake `openLivePage` port (its log is what the browser would see):
 *   - `fill`, `click`, `textContent`, `innerText`, `getAttribute` and `waitForSelector` are on `KovoPage` and in
 *     `kovo.d.ts`, act on the selector's first match and leave the locator's own action transcript;
 *   - `page.fill` keeps the custody of `locator.fill`: a `user.secret` typed on a foreign origin or through a frame
 *     selector throws `secret_foreign_origin` and never reaches the page;
 *   - page code, forged responses and unmaskable reads stay refused, each with a one-line replacement;
 *   - the worked page examples pass the `kovo-run` type check; an upload is Playwright's `{ name, mimeType, buffer }` only.
 * Real Chromium runs the same shorthands in `psdk2-w0-page-parity.test.ts`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { NO_LIVE_LEASE } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import { RouteFulfillForbiddenError } from '../src/server/boundary/browser/scoped-browser-live-locator.ts'
import type {
  ScopedLiveLocator,
  ScopedLiveLocatorFactory,
  ScopedLivePage,
  ScopedLiveRequest,
  ScopedLiveResponse,
  ScopedLiveRouteHandler,
} from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { KOVO_SDK_EXAMPLE_DOCS } from '../src/server/verify/coding-prove/kovo-sdk-examples.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  deniedPageMethodMessage,
  KOVO_PAGE_POLICY,
} from '../src/server/verify/coding-prove/prove-page-policy.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import { strictTypeDiagnostics } from '../scripts/lib/flash-dx-eval-graders.mts'
import { UNUSED_LOCATOR_MEMBERS, UNUSED_PAGE_MEMBERS } from './helpers/live-page-test-fakes.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const IDP = 'http://127.0.0.1:10'
const SECRET = 'vault-pw-shorthand-5d21'
const SHORTHANDS = [
  'fill',
  'click',
  'textContent',
  'innerText',
  'getAttribute',
  'waitForSelector',
] as const
const DENIED = [
  'evaluate',
  'evaluateHandle',
  'addInitScript',
  'exposeFunction',
  'exposeBinding',
  'setContent',
  'context',
  'request',
  'screenshot',
  'waitForFunction',
  'route.fulfill',
] as const

function livePage(log: string[]): ScopedLivePage {
  let url = 'about:blank'
  const routes: ScopedLiveRouteHandler[] = []
  const unused = async (): Promise<never> => assert.fail('unused')
  const factory = (prefix: string): ScopedLiveLocatorFactory => ({
    locator: s => locator(`${prefix} ${s}`.trim()),
    getByRole: unusedFactory,
    getByText: unusedFactory,
    getByLabel: unusedFactory,
    getByPlaceholder: unusedFactory,
    getByTestId: unusedFactory,
    frameLocator: unusedFactory,
  })
  const unusedFactory = (): never => assert.fail('unused')
  const locator = (sel: string): ScopedLiveLocator => ({
    ...factory(sel),
    ...UNUSED_LOCATOR_MEMBERS,
    first: () => locator(`${sel}>>first`),
    last: unusedFactory,
    nth: unusedFactory,
    click: async o => void log.push(`click ${sel} ${JSON.stringify(o)}`),
    fill: async v => void log.push(`fill ${sel} ${v}`),
    hover: unused,
    check: unused,
    press: unused,
    selectOption: unused,
    setInputFiles: unused,
    textContent: async () => `text ${sel}`,
    innerText: async () => `inner ${sel}`,
    inputValue: unused,
    getAttribute: async name => `${name}@${sel}`,
    count: async () => 1,
    isVisible: unused,
    waitFor: async o => void log.push(`waitFor ${sel} ${o?.state ?? 'visible'}`),
  })
  const request: ScopedLiveRequest = {
    url: () => url,
    method: () => 'GET',
    headers: () => ({}),
    postData: () => null,
    postDataBuffer: () => null,
    resourceType: () => 'document',
  }
  const response = (): ScopedLiveResponse => ({
    status: 200,
    ok: true,
    url,
    headers: () => ({}),
    text: async () => '',
    json: async () => null,
    body: async () => Buffer.from(''),
    request: () => request,
  })
  return {
    ...factory(''),
    ...UNUSED_PAGE_MEMBERS,
    goto: async target => {
      url = target
      for (const handler of routes)
        await handler({
          request: () => request,
          continue: async () => undefined,
          abort: async () => undefined,
          fulfill: async () => {
            throw new RouteFulfillForbiddenError()
          },
        })
      return response()
    },
    reload: unused,
    url: () => url,
    content: async () => '',
    waitForURL: unused,
    waitForLoadState: unused,
    waitForResponse: unused,
    waitForRequest: unused,
    waitForEvent: unused,
    keyboardPress: unused,
    route: async (_pattern, handler) => void routes.push(handler),
    on: () => undefined,
    isClosed: () => false,
    close: async () => undefined,
  }
}

async function explore(script: string) {
  const log: string[] = []
  const actions: string[] = []
  const unused = async (): Promise<never> => assert.fail('one-shot visits are not used here')
  const runtime: ScopedBrowserRuntime = {
    visitPage: unused,
    runSession: unused,
    openLivePage: async () =>
      Object.assign(livePage(log), {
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
      }),
  }
  const out = await createCodingProveHost({
    ...proveHostTestPorts(),
    browserPort: {
      kind: 'bound',
      forRound: () => runtime,
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    },
    credentialVault: {
      kind: 'bound',
      personaLoginUniverse: () => 'round_universe',
      loginPersona: async () => ({ kind: 'mint_fault', fault: 'test_unused' }),
      stepUpFactorCode: () => null,
      personaLoginOrigins: () => new Set([ORIGIN]),
      vaultSecret: (_persona, slot) => (slot === 'password' ? SECRET : null),
    },
    runId: `page-shorthands-${randomUUID()}`,
    targetOrigin: ORIGIN,
    allowedOrigins: [ORIGIN, IDP],
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  }).runExploreScript({ timeoutMs: 4_000, script })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  assert.ok(
    !JSON.stringify([out, actions]).includes(SECRET),
    'the vault value never leaves the host',
  )
  return { value: out.returnValue, log, actions }
}

const check = (script: string) =>
  checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface())

describe('page-level Playwright shorthands', () => {
  it('are declared on KovoPage in kovo.d.ts and pass the type check', () => {
    const page = /^interface KovoPage extends KovoLocatorFactory \{\n([^]*?)^\}/m.exec(
      renderKovoSdkDts(),
    )?.[1]
    assert.ok(page)
    for (const name of SHORTHANDS) {
      assert.match(page, new RegExp(`^  ${name}\\(selector: string`, 'm'), name)
      assert.equal(KOVO_PAGE_POLICY[name]?.deny, undefined, name)
    }
    const out = check(`const page = await kovo.users.owner!.newPage()
await page.fill('#a', 'b', { timeout: 5 }); await page.click('#b', { noWaitAfter: true })
const texts: (string | null)[] = [await page.textContent('p'), await page.getAttribute('a', 'href')]
const inner: string = await page.innerText('p')
await (await page.waitForSelector('#c', { state: 'attached' })).click(); console.log(texts, inner)`)
    assert.deepEqual(out.hardErrors, [])
  })

  it('act on the first match and record the actions of that locator', async () => {
    const { value, log, actions } = await explore(`
      const page = await kovo.users.owner.newPage()
      await page.goto('/form')
      await page.fill('#a', 'hello')
      await page.click('#b', { noWaitAfter: true })
      const row = await page.waitForSelector('li', { state: 'attached' })
      let bad = ''
      await page.click(7).catch(e => { bad = e.message })
      return [await page.textContent('p'), await page.innerText('p'), await page.getAttribute('a', 'href'),
        await row.textContent(), bad]`)
    const [text, inner, href, row, bad] = value as string[]
    assert.deepEqual(
      [text, inner, href, row],
      ['text p>>first', 'inner p>>first', 'href@a>>first', 'text li>>first'],
    )
    assert.match(bad!, /selector must be a string/, 'a bad selector rejects, never throws')
    assert.deepEqual(log, [
      'fill #a>>first hello',
      'click #b>>first {"noWaitAfter":true}',
      'waitFor li>>first attached',
    ])
    assert.deepEqual(actions, [
      JSON.stringify(['page >> locator("#a") >> first()', 'fill', ['hello']]),
      JSON.stringify(['page >> locator("#b") >> first()', 'click', []]),
    ])
  })

  it('page.fill types a secret on the login origin only', async () => {
    const { value, log } = await explore(`
      const { owner } = kovo.users
      const pw = owner.secret('password')
      const page = await owner.newPage()
      const codes = []
      const attempt = async op => { try { await op(); codes.push('ok') } catch (e) { codes.push(e.reasonCode) } }
      await page.goto('${IDP}/login')
      await attempt(() => page.fill('#pw', pw))
      await page.goto('/login')
      await attempt(() => page.fill('iframe >> internal:control=enter-frame >> #pw', pw))
      await attempt(() => page.textContent('#' + pw))
      await attempt(() => page.fill('#pw', pw))
      return codes`)
    const refused = 'secret_foreign_origin'
    assert.deepEqual(value, [refused, refused, refused, 'ok'])
    assert.deepEqual(log, [`fill #pw>>first ${SECRET}`], 'no refused fill reached the page')
  })
})

describe('the calls a page refuses', () => {
  it('all eleven stay refused, each with a one-line runnable replacement', () => {
    for (const name of DENIED) {
      const message = deniedPageMethodMessage(name)
      assert.ok(message !== null, name)
      assert.match(message, /`[^`]+`/, name)
      assert.ok(!message.includes('\n'), name)
    }
  })

  it('refuse at run time, past any type check', async () => {
    const { value, log } = await explore(`
      const page = await kovo.users.owner.newPage()
      const refused = {}
      for (const name of ${JSON.stringify(DENIED.filter(n => !n.includes('.')))})
        try { await page[name](() => 1); refused[name] = 'RAN' } catch (e) { refused[name] = e.message }
      await page.route('**/*', async r => {
        try { await r.fulfill({ body: 'x' }); refused['route.fulfill'] = 'RAN' }
        catch (e) { refused['route.fulfill'] = e.reasonCode }
      })
      await page.goto('/x')
      return refused`)
    const { 'route.fulfill': fulfill, ...rest } = value as Record<string, string>
    assert.equal(fulfill, 'route_fulfill_forbidden')
    assert.equal(Object.keys(rest).length, DENIED.length - 1)
    for (const [name, message] of Object.entries(rest))
      assert.match(message, /is not available in proof scripts: .*`[^`]+`/, name)
    assert.deepEqual(log, [])
  })

  it('are refused by the type check with the same replacement', () => {
    for (const name of DENIED.filter(n => !n.includes('.'))) {
      const out = check(`const page = await kovo.users.owner!.newPage()\nawait page.${name}()`)
      const text = out.hardErrors.map(e => e.message).join('\n')
      assert.ok(text.includes(deniedPageMethodMessage(name)!), `${name}: ${text}`)
    }
  })
})

describe('worked page examples', () => {
  const opensPage = (script: string): boolean => script.includes('newPage(')
  it('the shipped examples and route examples that open a page pass the type check', () => {
    const scripts = [
      ...Object.entries(KOVO_SDK_EXAMPLE_DOCS)
        .filter(([file]) => file.endsWith('.ts'))
        .map(([file, render]) => [file, render()] as const),
      ...ROUTE_ORACLE_SPECS.flatMap(s =>
        s.modes.map(m => [`${s.canonicalName}/${m.mode}`, m.exampleScript] as const),
      ),
    ].filter(([, script]) => opensPage(script))
    assert.ok(scripts.some(([name]) => name === 'xss_stored/attested_visit'))
    for (const [name, script] of scripts) assert.deepEqual(check(script).hardErrors, [], name)
  })

  it('every page script of the browser topic passes it too', () => {
    const doc = renderProveSdkDocs().find(d => d.file === '07-browser-playwright.md')!.markdown
    const fences = [...doc.matchAll(/```ts\n([^]*?)```/g)].map(m => m[1]!).filter(opensPage)
    assert.ok(fences.length >= 3)
    for (const script of fences) {
      const bound = /\{[^}]*\bowner\b[^}]*\} = kovo\.users/.test(script)
      const users = bound
        ? ''
        : 'const owner = kovo.users.owner!, outsider = kovo.users.outsider!\n'
      assert.deepEqual(check(users + script).hardErrors, [], script)
    }
  })

  it('an upload is { name, mimeType, buffer } only', () => {
    const upload = (file: string) =>
      strictTypeDiagnostics(
        `const page = await kovo.users.owner!.newPage()\nawait page.locator('#f').setInputFiles(${file})`,
      )
    assert.deepEqual(upload(`{ name: 'a', mimeType: 'text/plain', buffer: Buffer.from('a') }`), [])
    const old = upload(`{ name: 'a', mimeType: 'text/plain', content: 'a', encoding: 'utf8' }`)
    assert.match(old.join('\n'), /'content' does not exist/)
  })
})
