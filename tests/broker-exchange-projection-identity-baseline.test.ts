/**
 * The host's identity baseline asks every persona every persona's check page before the first scan request. A page that
 * checks another persona's sign-in may refuse this one: that refusal must not end the persona's renewed session.
 *
 * Real host path (`createSeamScanRuntime` -> `RequestBroker` -> `HostFactLog`) against a 127.0.0.1 `app-a` that renews
 * its session cookie on every answer, then the broker ledger alone for the refusals that must still end a session.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import {
  type PersonaRequest,
  type PersonaStoreHop,
  RenewedCookieLedger,
} from '../src/server/boundary/transport/renewed-cookie-lineage.ts'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import * as tables from '../src/server/storage/schema.ts'
import type { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const VAULT = { member: 'vault-member-7f3a91c25b', owner: 'vault-owner-4e8d06b51f' } as const
type User = keyof typeof VAULT
const PAGE = { member: '/api/me', owner: '/api/owner/me' } as const

interface Refusal {
  readonly status: 302 | 401 | 403 | 404
  readonly setsCookie: boolean
}

/** Renews the caller's `sid` on every answer; `/api/owner/me` refuses the member and leaves its session alone. */
function rollingApp({ status, setsCookie }: Refusal) {
  const sessions = new Map<string, User>([
    [VAULT.member, 'member'],
    [VAULT.owner, 'owner'],
  ])
  let issued = 0
  const refusedMember: string[] = []
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
    const sid = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
    const user = sid === undefined ? undefined : sessions.get(sid)
    const reply = (code: number, body: unknown, renews: boolean): void => {
      const next = `renewed-${(issued += 1)}-${user}-9c1e5a7d3b`
      if (user !== undefined && renews) sessions.set(next, user)
      res.writeHead(code, {
        'content-type': 'application/json',
        ...(code === 302 ? { location: '/' } : {}),
        ...(user !== undefined && renews ? { 'set-cookie': `sid=${next}; Path=/; HttpOnly` } : {}),
      })
      res.end(JSON.stringify(body))
    }
    if (user === undefined) return reply(401, { error: 'unauthorized' }, false)
    if (pathname === PAGE.owner && user !== 'owner') {
      refusedMember.push(sid ?? '')
      return reply(status, { error: 'refused' }, setsCookie)
    }
    return reply(200, { id: `user-${user}` }, true)
  }
  return { handler, refusedMember }
}

/** How the host attests the member's scan reads after the baseline, in order. */
async function memberBindings(t: TestContext, refusal: Refusal, order: readonly User[]) {
  const app = rollingApp(refusal)
  const listener = await listenDisposable(t, app.handler)
  const personas = Object.fromEntries(
    order.map(u => [u, { tenant: 't1', role: u, cookies: { sid: VAULT[u] }, verifyPath: PAGE[u] }]),
  )
  const rt = await createSeamScanRuntime({ target: listener.origin, personas })
  t.after(() => rt.dispose())
  const script = `for (const n of [1, 2, 3]) await kovo.user('member').fetch('/api/items/' + n)`
  await rt.kernel.runProofScript({ oracle: 'universal', script })
  assert.equal(app.refusedMember.length, 2, 'the baseline asked the owner page as the member twice')
  const storage = rt.cell.seam.storage as Store
  storage.flushNow()
  const x = tables.brokerExchanges
  const rows = storage.db
    .select({ id: x.id, path: x.pathAndQuery })
    .from(x)
    .where(eq(x.runId, rt.cell.run.id))
    .all()
  return rows
    .filter(r => r.path.startsWith('/api/items/'))
    .sort((a, b) => a.path.localeCompare(b.path))
    .map(({ id }) => {
      const fact = rt.cell.seam.swarmRuntime?.factLog?.getExchange(id)
      return fact?.wireAuthCustody?.hostPersonaBinding.kind
    })
}

describe('an identity baseline page that refuses one persona', () => {
  const refusals: readonly Refusal[] = [
    { status: 401, setsCookie: false },
    { status: 401, setsCookie: true },
    { status: 302, setsCookie: true },
    { status: 403, setsCookie: true },
    { status: 404, setsCookie: true },
  ]
  for (const refusal of refusals)
    for (const order of [
      ['member', 'owner'],
      ['owner', 'member'],
    ] as const)
      it(`${refusal.status}, cookie: ${refusal.setsCookie}, ${order[0]} page first: later renewals stay attested`, async t => {
        const kinds = await memberBindings(t, refusal, order)
        assert.deepEqual(kinds, ['renewed_persona', 'renewed_persona', 'renewed_persona'])
      })
})

describe('what a refused baseline read says about the session', () => {
  const h = (s: string) => s as WireBindingHmac
  const hop: PersonaStoreHop = {
    ...{ personaHandle: 'member', jarId: 'jar-a', origin: 'https://app-a.example' },
    vaultCookies: new Map([['sid', h('root')]]),
    vaultCookieScopes: new Map(),
    jarCookieNames: new Set(['sid']),
    heldCookieNames: new Set(['sid']),
    altered: false,
  }
  const sid = (value: string) => ({ carrier: 'cookie', name: 'sid', valueHmac: h(value) }) as const
  const mint = (name: string, value: string) => ({
    ...{ name, valueHmac: h(value) },
    scope: { path: '/', domain: 'app-a.example' },
  })
  interface Answer {
    readonly request: PersonaRequest
    readonly status: number
    readonly mints?: readonly ReturnType<typeof mint>[]
    readonly clearedNames?: readonly string[]
  }
  /** Whether `r1`, renewed before `answers`, is still the member's attested cookie after them. */
  const survives = (...answers: readonly Answer[]): boolean => {
    const ledger = new RenewedCookieLedger()
    const note = (value: string, answer: Answer) =>
      ledger.notePersonaHop(hop, [sid(value)], {
        ...{
          inRedirectChain: false,
          setCookieUnparseable: false,
          ...{ sessionVerifiedAlive: false, sessionEnded: false },
          clearedNames: [],
          mints: [],
        },
        ...answer,
      })
    note('root', { request: { kind: 'read' }, status: 200, mints: [mint('sid', 'r1')] })
    for (const answer of answers) note('r1', answer)
    return ledger.renewedOn(hop, [sid('r1')]).size === 1
  }
  const own = { kind: 'identity_baseline', isOwnPage: true } as const
  const other = { kind: 'identity_baseline', isOwnPage: false } as const
  const visitor = [mint('sid', 'v1')]

  it("another persona's page ends nothing by refusing; the same refusal of a scan read still does", () => {
    for (const status of [401, 407, 302, 403, 404, 500])
      assert.equal(survives({ request: other, status, mints: visitor }), true, String(status))
    for (const status of [401, 407, 302, 403, 404, 500])
      assert.equal(
        survives({ request: { kind: 'read' }, status, mints: visitor }),
        false,
        String(status),
      )
  })
  it('clean twin: the cookie a refused baseline read handed out is never attested', () => {
    for (const request of [own, other])
      for (const status of [401, 302, 403, 404]) {
        const ledger = new RenewedCookieLedger()
        ledger.notePersonaHop(hop, [sid('root')], {
          ...{ request, status, mints: visitor, clearedNames: [] },
          ...{ inRedirectChain: false, setCookieUnparseable: false },
          ...{ sessionVerifiedAlive: false, sessionEnded: false },
        })
        assert.equal(ledger.renewedOn(hop, [sid('v1')]).size, 0)
        assert.equal(ledger.unprovenOn(hop), null)
      }
  })
  it("the persona's own page ends a session it turns away; a 403 or 404 there leaves it open", () => {
    assert.equal(survives({ request: own, status: 401 }), false)
    assert.equal(survives({ request: own, status: 302, mints: visitor }), false)
    for (const status of [403, 404])
      assert.equal(survives({ request: own, status, mints: visitor }), true, String(status))
  })
  it('a cleared session cookie ends the session on any page', () => {
    for (const request of [own, other])
      assert.equal(survives({ request, status: 401, clearedNames: ['sid'] }), false)
  })
  it('a cookie only a refused baseline read handed out was never held, so clearing it ends nothing', () => {
    const flash = { request: other, status: 403, mints: [mint('flash', 'f1')] }
    const cleared = { request: { kind: 'read' }, status: 200, clearedNames: ['flash'] } as const
    assert.equal(survives(flash, cleared), true)
    assert.equal(survives({ ...flash, request: { kind: 'read' } }, cleared), false)
  })
})
