/**
 * A login of two rounds (`sign-in-account-opening.ts`): the gate alone, with the production reader of what crosses the wire.
 * In a real browser: `tests/ui/two-round-login-real-browser.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  SignInCustodyGate,
  type SignInStepIntent,
} from '../src/server/boundary/auth/form-login-write-guard.ts'
import {
  deliveredValues,
  readSignInRequest,
  type SignInRequest,
} from '../src/server/boundary/auth/sign-in-write-surface.ts'
import { asRawCallerHeaders, toLosslessHeaderList } from '../src/server/core/http/header-planes.ts'

const APP = 'https://app-a.example'
const EMAIL = 'ada@app-a.test'
const SECRET: SignInStepIntent = { kind: 'secret', typed: 'pass word+1&é', account: EMAIL }
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const NAMES = { email: EMAIL }
const HASHED = { email: EMAIL, hash: 'c0ffee' }

let hops = 0
async function post(
  path: string,
  body: unknown,
  headers: Record<string, string> = {},
  method = 'POST',
): Promise<SignInRequest> {
  const bytes = Buffer.from(typeof body === 'string' ? body : JSON.stringify(body))
  return await readSignInRequest({
    ...{ id: `hop-${++hops}`, method, url: new URL(path, APP), destination: 'exact' },
    ...{ target: 'subresource', sentBy: 'app_page', body: { kind: 'bytes', bytes } },
    headers: asRawCallerHeaders({ 'content-type': 'application/json', ...headers }),
    declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
  })
}
const read = (headers: Record<string, string>) => post('/login', '', headers, 'GET')

interface Reply {
  readonly json?: unknown
  readonly cookie?: boolean
  readonly status?: number
}
async function exchange(
  gate: SignInCustodyGate,
  asked: SignInRequest,
  { json = {}, cookie = false, status = 200 }: Reply = {},
): Promise<void> {
  const ruling = await gate.onBeforeRequest(asked)
  assert.equal(ruling.kind, 'continue', `${asked.url.pathname}: ${JSON.stringify(ruling)}`)
  const answer = { url: asked.url, status, headers: toLosslessHeaderList({}) }
  const values = deliveredValues({ ...answer, body: JSON.stringify(json) })
  gate.onBeforeResponse(asked, {
    ...{ kind: 'answered', status, redirect: null },
    delivery:
      gate.inspects(asked) === 'nothing'
        ? { kind: 'not_inspected' }
        : { kind: 'read', setsCookie: cookie, values },
  })
}
async function refused(gate: SignInCustodyGate, asked: SignInRequest, why: RegExp): Promise<void> {
  const ruling = await gate.onBeforeRequest(asked)
  assert.ok(ruling.kind === 'refuse', `${asked.url.pathname} left`)
  assert.match(ruling.reason, why)
}
/** A gate whose browser was seen empty, and in which the host has typed. */
function typed(): SignInCustodyGate {
  const gate = new SignInCustodyGate({ allowLocalLab: false })
  gate.beginAnonymous()
  gate.beforeTyping()
  return gate
}
const step = (
  gate: SignInCustodyGate,
  run: () => Promise<void>,
  intent: SignInStepIntent = SECRET,
) => gate.withSubmit(intent, 5, run)
const SECOND = /another write had already left/
const UNBOUND = /neither named it nor carried/

describe('a login that names the account first', () => {
  for (const [name, first, headers] of [
    ['JSON', NAMES, {}],
    ['a form with its password left empty', `${new URLSearchParams({ ...NAMES, p: '' })}`, FORM],
  ] as const)
    test(`Q16a: a salt asked for by ${name}, then a hash; nothing leaves after that`, async () => {
      const gate = typed()
      await step(gate, async () => {
        await exchange(gate, await post('/prelogin', first, headers), {
          ...{ json: { salt: 's-1' }, cookie: true },
        })
        const login = await post('/login', HASHED, { cookie: 'sid=s-2' })
        await exchange(gate, login, { json: { token: 't-1' } })
        await refused(gate, await post('/orders', { auth: 't-1' }), /earlier answer had given/)
        await refused(gate, await post('/orders', NAMES), SECOND)
        await refused(gate, await post('/orders', HASHED), SECOND)
      })
    })

  test('Q16b: a proof carries the session id of the first round, in its body or a header', async () => {
    for (const [body, headers] of [
      [{ id: 'srp-1', proof: 'm-1' }, {}],
      [{ proof: 'm-1' }, { 'x-login-id': 'srp-1' }],
    ] as const) {
      const gate = typed()
      await step(gate, async () => {
        await exchange(gate, await post('/init', NAMES), { json: { id: 'srp-1' } })
        await exchange(gate, await post('/verify', body, headers), { json: { token: 't-1' } })
        await refused(gate, await post('/orders', { id: 'srp-1' }), SECOND)
      })
    }
  })

  test('may ask again, and a write that does not follow from it leaves the login its turn', async () => {
    const gate = typed()
    await step(gate, async () => {
      await exchange(gate, await post('/prelogin', NAMES), { status: 503 })
      await exchange(gate, await post('/prelogin', NAMES), { json: { salt: 's-1' } })
      await refused(gate, await post('/ingest', { event: 'press' }), UNBOUND)
      await exchange(gate, await post('/login', HASHED))
    })
  })
})

describe('what opens no login', () => {
  /** After `first` the next write, which names the account, is the second of its step. */
  const isCounted = async (gate: SignInCustodyGate, first: SignInRequest) =>
    await step(gate, async () => {
      await exchange(gate, first, { json: { ok: 1 } })
      await refused(gate, await post('/orders', NAMES), SECOND)
    })

  test('a write that says anything beside the account', async () => {
    for (const [path, body, headers] of [
      ['/login', HASHED, {}],
      ['/login?h=c0ffee', NAMES, {}],
      ['/login', NAMES, { 'x-proof': 'c0ffee' }],
      ['/login', `${new URLSearchParams(HASHED)}`, FORM],
      ['/login', `${JSON.stringify(NAMES)}c0ffee`, {}],
      ['/login', { ...NAMES, n: 7 }, {}],
      ['/login', {}, {}],
    ] as const)
      await isCounted(typed(), await post(path, body, headers))
  })

  test('the first round of SRP-6a: its answer may be the token of a login by a hash', async () => {
    const gate = typed()
    await step(gate, async () => {
      await exchange(gate, await post('/init', { ...NAMES, A: 'a-1' }), { json: { id: 'i-1' } })
      const next = await post('/verify', { id: 'i-1', item: 1 })
      await refused(gate, next, /earlier answer had given/)
    })
  })

  test('a header the browser had sent before the host typed proves nothing', async () => {
    const gate = new SignInCustodyGate({ allowLocalLab: false })
    gate.beginAnonymous()
    await gate.onBeforeRequest(await read({ 'x-client': '1.2' }))
    gate.beforeTyping()
    await step(gate, async () => {
      await exchange(gate, await post('/prelogin', NAMES, { 'x-client': '1.2' }))
      await exchange(gate, await post('/login', HASHED, { 'x-client': '1.2' }))
    })
  })

  test('a browser that may hold a session: not seen empty, or after a write that may have signed in', async () => {
    const unseen = new SignInCustodyGate({ allowLocalLab: false })
    unseen.beforeTyping()
    await isCounted(unseen, await post('/prelogin', NAMES))

    const hashed = typed()
    await step(hashed, async () => await exchange(hashed, await post('/login', { hash: 'c0' })))
    await isCounted(hashed, await post('/prelogin', NAMES))

    const lost = typed()
    await step(lost, async () => {
      const login = await post('/login', { password: SECRET.typed })
      assert.equal((await lost.onBeforeRequest(login)).kind, 'continue')
      lost.onBeforeResponse(login, { kind: 'lost' })
    })
    await isCounted(lost, await post('/prelogin', NAMES))
  })

  test('the account step before it is no such write', async () => {
    const gate = typed()
    const identify = async () => await exchange(gate, await post('/identify', NAMES))
    await step(gate, identify, { kind: 'identifier', typed: EMAIL })
    await step(gate, async () => {
      await exchange(gate, await post('/prelogin', NAMES))
      await exchange(gate, await post('/login', HASHED))
    })
  })
})
