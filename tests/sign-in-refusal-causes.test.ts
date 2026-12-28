/**
 * Each request Kovo refuses in a sign-in keeps the rule that refused it: a redirect refused for its address is not blamed on
 * the rule for what a page may write, and the advice (`kovo persona test`) follows. The production CDP gate, write gate and
 * recorder; the test says what CDP says. One case runs the production sign-in browser (skipped, with the launch error, when
 * this node has no Playwright Chromium).
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import type {
  AuthBrowserContext,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import { SignInCustodyGate } from '../src/server/boundary/auth/form-login-write-guard.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import {
  blockedSignInReason,
  createSignInBlockRecorder,
} from '../src/server/boundary/auth/sign-in-blocked-requests.ts'
import { attachSignInCdpGate } from '../src/server/boundary/auth/sign-in-cdp-gate.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { FORM, signInAt } from './helpers/form-login-driver.ts'
import { signInFlowApp } from './helpers/sign-in-flow-app.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const cli: any = await import(
  pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src/persona-sign-in-observed.mjs'))
    .href
)
const APP = 'http://app-a:3000'
const ELSEWHERE = 'https://other.example.test/welcome'
const WHY = '"https://other.example.test" is no origin the sign-in may navigate to'

interface Hop {
  readonly url: string
  readonly method?: string
  readonly type?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly redirectedFrom?: string
}

/** A sign-in browser whose page announces what it sends, and refuses every redirect to {@link ELSEWHERE}. */
async function gatedBrowser() {
  const blocks = createSignInBlockRecorder()
  let announce: (request: unknown) => void = () => undefined
  blocks.attach({
    on: (_event: string, listener: typeof announce) => void (announce = listener),
  } as unknown as AuthBrowserPage)
  let onPaused: (hop: unknown) => void = () => undefined
  const told = new Map<string, (how: string) => void>()
  const session = {
    send: async (method: string, { requestId = '' }: { requestId?: string } = {}) =>
      told.get(requestId)?.(method),
    on: (event: string, listener: typeof onPaused) => {
      if (event === 'Fetch.requestPaused') onPaused = listener
    },
    detach: async () => undefined,
  }
  const context = {
    browser: () => ({ newBrowserCDPSession: async () => session }),
    newCDPSession: async () => session,
    cookies: async () => [{ name: 'sid', value: 'held-1' }],
  } as unknown as AuthBrowserContext
  const writes = new SignInCustodyGate({ allowLocalLab: true })
  await attachSignInCdpGate(context, {
    ...{ writes, timeoutMs: 1_000 },
    destinationOf: url => (url.origin === APP ? 'exact' : 'other'),
    refusesHop: async ({ url }) => (url.href === ELSEWHERE ? WHY : null),
    declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
    observeRefusedWrite: () => undefined,
    onRefusedWrite: blocks.onRefusedWrite,
  })
  let hops = 0
  const ask = async ({ url, method = 'GET', type = 'Document', headers = {}, ...hop }: Hop) => {
    const requestId = `hop-${++hops}`
    announce({ url: () => url, resourceType: () => type.toLowerCase() })
    const { promise, resolve: answer } = Promise.withResolvers<string>()
    told.set(requestId, answer)
    onPaused({
      ...{ requestId, networkId: requestId, frameId: 'main', resourceType: type },
      ...(hop.redirectedFrom === undefined ? {} : { redirectedRequestId: hop.redirectedFrom }),
      request: { url, method, headers },
    })
    return await promise
  }
  return { ask, blocks, writes }
}

/** What `kovo persona test` advises for these refusals. */
const adviceFor = (blockedRequests: unknown): string => {
  const seen = cli.parseSignInObservation({ step: 'completion', blockedRequests })
  const update = cli.blockedByKovo(seen) ? { kind: 'current' } : null
  return cli.signInObservationFix(seen, ['ada'], 'project-1', update)[0].text
}

test('a redirect refused for its address says so, and its advice is about that address', async () => {
  const { ask, blocks } = await gatedBrowser()
  assert.equal(await ask({ url: ELSEWHERE, redirectedFrom: 'job-0' }), 'Fetch.failRequest')
  const blocked = blocks.blockedRequests([])
  assert.deepEqual(
    blocked.map(({ url, refusedBy, reason, needed }) => ({ url, refusedBy, reason, needed })),
    [{ url: ELSEWHERE, refusedBy: 'redirect_address', reason: WHY, needed: true }],
  )
  const said = blockedSignInReason(blocked, []) ?? ''
  assert.match(
    said,
    /^Kovo did not follow a redirect of the sign-in to https:\/\/other\.example\.test\/welcome /,
  )
  assert.ok(said.includes(WHY), said)
  assert.doesNotMatch(said, /credentials|Kovo problem/)
  const advice = adviceFor(blocked)
  assert.match(advice, /redirect.*https:\/\/other\.example\.test.*--origin/)
  assert.doesNotMatch(advice, /what a sign-in page may send/)
})

test('a refused write stays the write rule, also beside a refused redirect to the same address', async () => {
  const { ask, blocks, writes } = await gatedBrowser()
  const order = { url: `${APP}/api/orders`, type: 'Fetch' }
  await writes.withSubmit({ kind: 'handoff' }, 5, async () => {
    const signed = { ...order, method: 'POST', headers: { 'x-api-key': 'k-1' } }
    assert.equal(await ask(signed), 'Fetch.failRequest')
  })
  const [refused, ...more] = blocks.blockedRequests([])
  assert.deepEqual([refused?.refusedBy, refused?.needed, more.length], ['write_gate', true, 0])
  assert.match(adviceFor([refused]), /what a sign-in page may send/)
  // Two rules about one address are two refusals.
  blocks.onRefusedWrite({ kind: 'redirect_address', url: new URL(order.url), reason: WHY })
  assert.deepEqual(
    blocks.blockedRequests([]).map(({ refusedBy }) => refusedBy),
    ['write_gate', 'redirect_address'],
  )
})

test("a worker's script is refused by neither rule", async () => {
  const { ask, blocks } = await gatedBrowser()
  const headers = { 'sec-fetch-dest': 'serviceworker' }
  await ask({ url: `${APP}/sw.js`, type: 'Script', headers })
  const [refused] = blocks.blockedRequests([])
  assert.deepEqual([refused?.refusedBy, refused?.needed], ['kovo', false])
})

test('in Chromium, an app that sends its signed-in page elsewhere is told where', async (t: TestContext) => {
  try {
    const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
      buildPlaywrightChromiumLaunchOptions(),
    )
    await browser.close()
  } catch (err) {
    return t.skip(`no Playwright Chromium on this node: ${String(err)}`)
  }
  const app = await signInFlowApp(t, {
    'GET /login': { body: FORM },
    'POST /login': { status: 303, headers: { location: ELSEWHERE } },
  })
  const failed = await signInAt(app.origin)
  assert.ok(failed instanceof PersonaAuthError, String(failed))
  assert.match(
    failed.message,
    /^Kovo did not follow a redirect of the sign-in to https:\/\/other\./,
  )
  const refused = failed.observation?.blockedRequests.map(({ refusedBy }) => refusedBy)
  assert.deepEqual(refused, ['redirect_address'])
})
