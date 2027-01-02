/**
 * A request of the sign-in that Chromium drops because the network of the computer changed, as when containers start. The
 * first cases run the production sign-in in real Chromium, each in a network namespace of its own where an interface appears
 * just then (skipped, with the reason, where no such namespace or no Playwright Chromium is to be had). The others say what
 * the browser says.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import { err, ok } from '../src/server/core/fx/result.ts'
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { SignInCustodyGate } from '../src/server/boundary/auth/form-login-write-guard.ts'
import { attachSignInCdpGate } from '../src/server/boundary/auth/sign-in-cdp-gate.ts'
import type { SignInAnswer } from '../src/server/boundary/auth/form-login-write-guard.ts'
import { ListedHostGate } from '../src/server/boundary/auth/sign-in-listed-hosts.ts'
import { SignInNetwork } from '../src/server/boundary/auth/sign-in-network-change.ts'
import {
  readSignInRequest,
  type SignInRequest,
} from '../src/server/boundary/auth/sign-in-write-surface.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { ownNetworkGap, signInWhileNetworkChanges } from './helpers/changing-network.ts'
import { chromiumGap } from './helpers/real-sign-in-browser.ts'
import {
  cdpSessionStandIn,
  pageStandIn,
  standInEvents,
} from './helpers/sign-in-browser-stand-in.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const SKIP = ownNetworkGap() ?? (await chromiumGap())
const onChangingNetwork = async (
  t: TestContext,
  scene: Parameters<typeof signInWhileNetworkChanges>[1],
) => {
  if (SKIP !== null) return void t.skip(SKIP)
  const seen = await signInWhileNetworkChanges(t, scene)
  assert.ok(seen.changed, 'the request met the change')
  return seen
}

for (const [what, scene, asked] of [
  ['page', 'page_dropped', ['GET /login', 'POST /login']],
  // The first opening got the page, and never its script.
  ['script', 'script_dropped', ['GET /login', 'GET /login', 'GET /form.js', 'POST /login']],
] as const)
  test(`a sign-in ${what} that the browser dropped before anything was typed is opened again`, async t => {
    const seen = await onChangingNetwork(t, scene)
    if (seen === undefined) return
    assert.deepEqual(seen.ended, { kind: 'signed_in' })
    assert.deepEqual(seen.asked, asked)
  })

for (const [when, scene] of [
  ['in the middle of typing', 'dropped_while_typing'],
  ['after the sign-in was sent', 'dropped_after_sending'],
] as const)
  test(`a change ${when} is told as that, and nothing is repeated`, async t => {
    const seen = await onChangingNetwork(t, scene)
    if (seen === undefined) return
    assert.deepEqual([seen.asked, seen.writes, seen.passwords], [['GET /login'], [], 0])
    const { ended } = seen
    assert.ok(ended.kind === 'failed')
    assert.deepEqual([ended.code, ended.cause], ['not_completed', 'network_changed'])
    assert.match(
      ended.message,
      /^The network of this computer changed during the sign-in .* Try again\./,
    )
    assert.doesNotMatch(ended.message, /blocked|refused|reject|password|credential/i)
  })

test("a true refusal of Kovo's gate is told as that, also after the page was opened again", async t => {
  const seen = await onChangingNetwork(t, 'refused_after_drop')
  if (seen === undefined) return
  assert.deepEqual(seen.asked, ['GET /login'], 'the refusal opens nothing again')
  const { ended } = seen
  assert.ok(ended.kind === 'failed')
  assert.equal(ended.cause, 'redirect_not_allowed')
  assert.match(ended.message, /^Kovo did not follow a redirect of the sign-in to https:\/\/other\./)
  assert.doesNotMatch(ended.message, /network/)
})

test('a password the app refuses after the change is told as refused', async t => {
  const seen = await onChangingNetwork(t, 'password_refused_after_drop')
  if (seen === undefined) return
  assert.deepEqual([seen.asked, seen.writes], [['GET /login', 'POST /login'], ['POST /login']])
  const { ended } = seen
  assert.ok(ended.kind === 'failed')
  assert.deepEqual([ended.code, ended.cause], ['credentials_refused', 'error_answer'])
  assert.doesNotMatch(ended.message, /network/)
})

// Each point at which the network can change while a password is on its way, and the one before it, where Kovo sends the address.
for (const [when, scene, asked] of [
  [
    'before the page shows its password field, just as Kovo presses for the address',
    'password_field_at_press',
    ['GET /login', 'POST /login'],
  ],
  [
    'while the app has the password',
    'change_with_password_in_the_app',
    ['GET /login', 'GET /one', 'GET /two', 'POST /login'],
  ],
  [
    'after the app answered and before the page has the answer',
    'change_before_the_page_has_the_answer',
    ['GET /login', 'GET /one', 'GET /two', 'POST /login'],
  ],
] as const)
  test(`a refused password reaches the app once when the network changes ${when}`, async t => {
    const seen = await onChangingNetwork(t, scene)
    if (seen === undefined) return
    assert.deepEqual([[...seen.asked].sort(), seen.passwords], [asked, 1])
    const { ended } = seen
    assert.ok(ended.kind === 'failed')
    assert.deepEqual([ended.code, ended.cause], ['credentials_refused', 'error_answer'])
  })

test('a form that the app refuses for a token the page lost to the change says nothing of the password', async t => {
  const seen = await onChangingNetwork(t, 'token_dropped')
  if (seen === undefined) return
  assert.deepEqual(seen.asked, ['GET /login', 'POST /login'])
  const { ended } = seen
  assert.ok(ended.kind === 'failed')
  assert.deepEqual([ended.code, ended.cause], ['not_completed', 'network_changed'])
  assert.match(ended.message, /^The network of this computer changed .* Try again\.$/)
})

for (const [what, scene, asked] of [
  ['in an answer that names it', 'token_dropped_password_named', ['GET /login', 'POST /login']],
  // The change cost the page only its first sending.
  ['when the page sends it once more', 'password_sent_again', ['GET /login', 'POST /login']],
] as const)
  test(`a password that the app refuses ${what} is told as refused`, async t => {
    const seen = await onChangingNetwork(t, scene)
    if (seen === undefined) return
    assert.deepEqual(seen.asked, asked)
    const { ended } = seen
    assert.ok(ended.kind === 'failed')
    assert.deepEqual([ended.code, ended.cause], ['credentials_refused', 'error_answer'])
    assert.doesNotMatch(ended.message, /network/)
  })

test('a step that stopped is started over after a lost network, and its stop comes out without one', async () => {
  const stop = { kind: 'covered', message: 'A window lies over the form.' } as const
  const ended = async (errorText: string) => {
    const network = new SignInNetwork(
      () => true,
      () => [],
    )
    let opened = 0
    const result = await network.whileItHolds(
      async () => {
        const { on, tell } = standInEvents()
        network.attach({ on }, () => undefined)
        if (opened++ > 0) return ok('signed in')
        tell('requestfailed', { failure: () => ({ errorText }), resourceType: () => 'script' })
        return err(stop)
      },
      () => undefined,
    )
    return { opened, result }
  }
  assert.deepEqual(await ended('net::ERR_NETWORK_CHANGED'), { opened: 2, result: ok('signed in') })
  assert.deepEqual(await ended('net::ERR_FAILED'), { opened: 1, result: err(stop) })
})

/** A sign-in whose every opening of the page loses a request for the next reason of `reasons`, and at last none. */
async function openings(
  reasons: readonly string[],
  { resourceType = 'script', nothingDone = true } = {},
): Promise<{ readonly opened: number; readonly network: SignInNetwork }> {
  const network = new SignInNetwork(
    () => nothingDone,
    () => [],
  )
  let opened = 0
  await network.whileItHolds(
    async () => {
      const { on, tell } = standInEvents()
      network.attach({ on }, () => undefined)
      const errorText = reasons[opened++]
      if (errorText !== undefined)
        tell('requestfailed', {
          failure: () => ({ errorText }),
          resourceType: () => resourceType,
        })
    },
    () => undefined,
  )
  return { opened, network }
}
const CHANGED = 'net::ERR_NETWORK_CHANGED'

test('each further opening of the page needs a further change of the network', async () => {
  assert.equal((await openings([CHANGED])).opened, 2)
  assert.equal((await openings([CHANGED, CHANGED, CHANGED])).opened, 4)
  assert.equal((await openings([CHANGED, 'net::ERR_FAILED', CHANGED])).opened, 2)
})

test('a refusal, a closed connection and a page that gave up are no change of the network', async () => {
  for (const reason of ['BLOCKED_BY_CLIENT', 'FAILED', 'ABORTED', 'CONNECTION_RESET']) {
    const { opened, network } = await openings([`net::ERR_${reason}`])
    assert.deepEqual([opened, network.dropped()], [1, false], reason)
  }
})

test('a dropped image costs the sign-in nothing', async () => {
  const { opened, network } = await openings([CHANGED], { resourceType: 'image' })
  assert.deepEqual([opened, network.dropped()], [1, false])
})

test('once something was done, the page is not opened again and the change stays known', async () => {
  const { opened, network } = await openings([CHANGED], { nothingDone: false })
  assert.deepEqual([opened, network.dropped()], [1, true])
})

test('what one browser lost says nothing of the next one, however late it is told', () => {
  const network = new SignInNetwork(
    () => false,
    () => [],
  )
  const open = () => {
    const { on, tell } = standInEvents()
    network.attach({ on }, () => undefined)
    return () =>
      tell('requestfailed', {
        failure: () => ({ errorText: CHANGED }),
        resourceType: () => 'fetch',
      })
  }
  const first = open()
  first()
  assert.equal(network.dropped(), true)
  const second = open()
  assert.equal(network.dropped(), false)
  first()
  assert.equal(network.dropped(), false)
  second()
  assert.equal(network.dropped(), true)
})

const APP = 'http://app-a:3000'

test('a write that was let go is one, a read or a refused write is none', async () => {
  const writes = new SignInCustodyGate({ allowLocalLab: true })
  writes.beginAnonymous()
  const request = (id: string, method: string, target: 'subresource' | 'page_navigation') => ({
    ...{ id, method, target, url: new URL(`${APP}/api/state`), destination: 'exact' as const },
    ...{ headers: [], body: 'none' as const, carried: new Set<string>() },
  })
  const ask = async (...asked: Parameters<typeof request>) =>
    (await writes.onBeforeRequest(request(...asked) as never)).kind
  assert.equal(await ask('1', 'GET', 'subresource'), 'continue')
  assert.equal(await ask('2', 'POST', 'page_navigation'), 'refuse')
  assert.equal(writes.wroteAnything(), false)
  assert.equal(await ask('3', 'POST', 'subresource'), 'continue')
  assert.equal(writes.wroteAnything(), true)
})

/** The gate's word on the cookies of one answer, when the browser tells of them as `tells` says. */
async function readsCookies(
  t: TestContext,
  tells: 'before_it_answers_kovo' | 'never',
  headers: Record<string, string>,
) {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const listeners = new Map<string, (value: unknown) => void>()
  const answers = Promise.withResolvers<void>()
  const session = cdpSessionStandIn({
    on: (event, listener) => void listeners.set(event, listener),
    send: async method => {
      if (method === 'Target.getTargetInfo') return { targetInfo: { targetId: 'main' } }
      if (method !== 'Network.getCookies') return {}
      await answers.promise
      return { cookies: [] }
    },
  })
  const read = Promise.withResolvers<SignInAnswer>()
  class Told extends SignInCustodyGate {
    override onBeforeResponse(request: SignInRequest, answer: SignInAnswer) {
      read.resolve(answer)
      return super.onBeforeResponse(request, answer)
    }
  }
  const writes = new Told({ allowLocalLab: true })
  const declaredHeaders = { operator: asRawCallerHeaders({}), lab: [] }
  // The page went to an identity provider: from then on the gate asks of each answer of the app whether it set a cookie.
  const toProvider = await readSignInRequest({
    ...{ id: 'hop-0', method: 'GET', url: new URL('https://idp.example.test/authorize') },
    ...{ target: 'page_navigation', destination: 'idp', headers: asRawCallerHeaders({}) },
    ...{ body: { kind: 'none' }, sentBy: 'app_page', declaredHeaders },
  })
  assert.equal((await writes.onBeforeRequest(toProvider)).kind, 'continue')
  const gate = await attachSignInCdpGate(
    {
      browser: () => ({ newBrowserCDPSession: async () => session }),
      newCDPSession: async () => session,
      cookies: async () => [{ name: 'sid', value: 'held-1', domain: 'app-a' }],
    },
    {
      writes,
      ...{ timeoutMs: 60_000, destinationOf: () => 'exact', refusesHop: async () => null },
      declaredHeaders,
      ...{ observeRefusedWrite: () => undefined, onRefusedWrite: () => undefined },
      ...{ listedHosts: new ListedHostGate(new Set(), 60_000), hidden: () => [] },
    },
  )
  assert.ok(gate.kind === 'attached')
  await gate.attachPage(pageStandIn({ on: () => undefined }))
  const hop = {
    ...{ requestId: 'hop-1', networkId: 'load-1', frameId: 'main', resourceType: 'Fetch' },
    request: { url: `${APP}/api/session`, method: 'GET', headers: {} },
  }
  const turn = async () => await new Promise(done => setImmediate(done))
  listeners.get('Network.requestWillBeSent')?.({ requestId: 'load-1' })
  listeners.get('Fetch.requestPaused')?.(hop)
  await turn()
  listeners.get('Fetch.requestPaused')?.({ ...hop, responseStatusCode: 200, responseHeaders: [] })
  await turn()
  // However long the machine is busy.
  t.mock.timers.tick(30_000)
  await turn()
  if (tells === 'before_it_answers_kovo')
    listeners.get('Network.responseReceivedExtraInfo')?.({ requestId: 'load-1', headers })
  answers.resolve()
  const answer = await read.promise
  assert.ok(answer.kind === 'answered' && answer.delivery.kind === 'read')
  return answer.delivery.setsCookie
}

test('an answer the browser tells of late set a cookie only when it did', async t => {
  assert.equal(await readsCookies(t, 'before_it_answers_kovo', { Date: 'today' }), false)
})

test('an answer that set a cookie is told as that, however late', async t => {
  assert.equal(await readsCookies(t, 'before_it_answers_kovo', { 'Set-Cookie': 'sid=1' }), true)
})

test('an answer the browser does not tell of counts as one that set a cookie', async t => {
  assert.equal(await readsCookies(t, 'never', {}), true)
})
