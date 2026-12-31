/**
 * A review of the one call by which a sign-in page tells its own server who signed in, at the judge alone: what a page cannot bring
 * about in the browser tests beside it, `tests/ui/page-tells-its-server-review.test.ts`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type {
  AuthBrowserContext,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import {
  SignInCustodyGate,
  type SignInStepIntent,
} from '../src/server/boundary/auth/form-login-write-guard.ts'
import { attachSignInCdpGate } from '../src/server/boundary/auth/sign-in-cdp-gate.ts'
import { ListedHostGate } from '../src/server/boundary/auth/sign-in-listed-hosts.ts'
import {
  readSignInRequest,
  type SignInRequest,
} from '../src/server/boundary/auth/sign-in-write-surface.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { ADA } from './helpers/firebase-sign-in-lab.ts'
import { SIGN_IN_URL } from './helpers/firebase-sign-in-review-lab.ts'
import { tokenOf } from './helpers/page-tells-its-server-review.ts'

const SECRET: SignInStepIntent = { kind: 'secret', typed: ADA.password, account: ADA.email }
const TELL = 'https://app-a.example/tell'

/** A judge whose service answers with the tokens `given`. */
function judge() {
  const gate = new SignInCustodyGate({ allowLocalLab: true })
  gate.beforeTyping()
  let hops = 0
  const send = async (url: string, body: unknown, given: readonly string[] = []) => {
    const request = await readSignInRequest({
      ...{ id: `hop-${++hops}`, method: 'POST', url: new URL(url), target: 'subresource' },
      destination: url === TELL ? 'exact' : 'account_service',
      headers: asRawCallerHeaders({ 'content-type': 'application/json' }),
      body: { kind: 'bytes', bytes: Buffer.from(JSON.stringify(body)) },
      sentBy: 'app_page',
      declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
    })
    const ruling = await gate.onBeforeRequest(request)
    if (ruling.kind === 'refuse') return 'stays'
    gate.onBeforeResponse(request, {
      ...{ kind: 'answered', status: 200, redirect: null },
      delivery: { kind: 'tokens', idTokens: given, refreshTokens: [] },
    })
    return 'leaves'
  }
  const signsIn = (sub: string) =>
    send(SIGN_IN_URL, { email: ADA.email, password: ADA.password }, [tokenOf(sub)])
  return { gate, send, signsIn }
}

test('1: a second sign-in of the same page ends what the id of the first one opened', async () => {
  const { gate, send, signsIn } = judge()
  await gate.withSubmit(SECRET, 5, async () => assert.equal(await signsIn('first'), 'leaves'))
  await gate.withSubmit(SECRET, 5, async () => {
    assert.equal(await signsIn('second'), 'leaves')
    assert.equal(await send(TELL, ['first', ADA.email]), 'stays')
    // Without a token a hand-off opens only when it says who signed in, in full: the user id and the account's address.
    assert.equal(await send(TELL, ['second']), 'stays')
    assert.equal(await send(TELL, ['second', ADA.email]), 'leaves')
  })
})

test('7: a one-time code that Kovo typed does not leave beside the id', async () => {
  const { gate, send, signsIn } = judge()
  await gate.withSubmit(SECRET, 5, async () => assert.equal(await signsIn('ada'), 'leaves'))
  await gate.withSubmit({ kind: 'mfa', typed: '123456' }, 5, async () => {
    const who = { uid: 'ada', mail: ADA.email }
    assert.equal(await send(TELL, { code: '123456' }), 'stays')
    assert.equal(await send(TELL, { ...who, code: '123456' }), 'stays')
    assert.equal(await send(TELL, { ...who, code: '654321' }), 'leaves')
  })
})

/** Who the CDP gate says sent a write to the app; the page of the sign-in is the frame `main`, and `standsAt` where each frame stands. */
async function senderOf(
  hop: { readonly frameId: string; readonly resourceType: string; readonly origin: string },
  standsAt: Readonly<Record<string, string>>,
): Promise<SignInRequest['sentBy']> {
  const listeners = new Map<string, (event: unknown) => void>()
  const session = {
    send: async () => ({ targetInfo: { targetId: 'main' } }),
    on: (event: string, listener: (event: unknown) => void) => void listeners.set(event, listener),
  }
  const context = {
    browser: () => ({ newBrowserCDPSession: async () => session }),
    ...{ newCDPSession: async () => session, cookies: async () => [] },
  } as unknown as AuthBrowserContext
  const { promise, resolve } = Promise.withResolvers<SignInRequest['sentBy']>()
  class Told extends SignInCustodyGate {
    override async onBeforeRequest(request: SignInRequest) {
      resolve(request.sentBy)
      return { kind: 'continue' } as const
    }
  }
  const NO_HEADERS = { operator: asRawCallerHeaders({}), lab: [] }
  const gate = await attachSignInCdpGate(context, {
    ...{ writes: new Told({ allowLocalLab: true }), timeoutMs: 1_000, hidden: () => [] },
    destinationOf: ({ origin }) => (origin === new URL(TELL).origin ? 'exact' : 'other'),
    ...{ refusesHop: async () => null, declaredHeaders: NO_HEADERS },
    ...{ observeRefusedWrite: () => undefined, onRefusedWrite: () => undefined },
    listedHosts: new ListedHostGate(new Set(), 1_000),
  })
  assert.ok(gate.kind === 'attached')
  await gate.attachPage({} as AuthBrowserPage)
  for (const [targetId, url] of Object.entries(standsAt))
    listeners.get('Target.targetInfoChanged')?.({ targetInfo: { targetId, url } })
  const { origin, ...rest } = hop
  const request = { url: TELL, method: 'POST', headers: { Origin: origin } }
  listeners.get('Fetch.requestPaused')?.({ requestId: 'hop', ...rest, request })
  return await promise
}

test('8: a request without an origin is of the page only as a form of its main frame, while that stands at the app', async () => {
  const AT_APP = { main: 'https://app-a.example/login', frame: 'https://app-a.example/framed' }
  const form = { frameId: 'main', resourceType: 'Document', origin: 'null' }
  assert.equal(await senderOf(form, AT_APP), 'app_page')
  assert.equal(await senderOf({ ...form, origin: 'https://app-a.example' }, AT_APP), 'app_page')
  for (const [hop, standsAt] of [
    [{ ...form, frameId: 'frame' }, AT_APP],
    [{ ...form, frameId: 'nobody-told-of-it' }, AT_APP],
    [{ ...form, resourceType: 'Fetch' }, AT_APP],
    [{ ...form, origin: 'https://other.example' }, AT_APP],
    [form, { main: 'https://other.example/page' }],
    [form, { main: 'about:blank' }],
    [form, { main: 'no address' }],
    [form, {}],
  ] as const)
    assert.equal(await senderOf(hop, standsAt), 'unknown', JSON.stringify([hop, standsAt]))
})
