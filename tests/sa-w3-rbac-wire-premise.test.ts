/**
 * RBAC wire premise completion (Rung-1, <5s, $0, real 127.0.0.1 apps, no internal mocks).
 *
 * F-06: a denied read is replayed as the outranking peer in the framing it was refused in (minus the member's own
 * session headers and per-send transport noise), so an app that answers only framed requests still pairs; the live ledger
 * pairs two reads that differ in volatile transport headers alone. F-07: a read premise that lacks only its re-denial after
 * the probe gets it from the host, with or without a self read to lead it. Every clean twin stays unconfirmed.
 */
import assert from 'node:assert/strict'
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const FRAMING = { accept: 'application/json', 'x-requested-with': 'XMLHttpRequest' }

describe('ledger parity', () => {
  /** The witnesses of one owner read and one member read of the same request. */
  const paired = (
    owner: Partial<LiveRoleDenialExchange>,
    member: Partial<LiveRoleDenialExchange>,
  ): number => {
    const ledger = new LiveRoleDenialLedger({})
    const read = (n: number, credKey: string, over: Partial<LiveRoleDenialExchange>): void =>
      ledger.recordExchange({
        exchangeId: `x-${n}`,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/audit',
        credKey,
        tenant: 'tenant-a',
        status: 200,
        requestHeaders: sentHeadersOf(FRAMING),
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"id":"aud-1"}',
        dispatchedAfter: n - 1,
        ...custodyStamps({ factLogSeq: n }),
        ...over,
      })
    read(1, 'owner', owner)
    read(2, 'member', { status: 403, responseBody: '{"error":"forbidden"}', ...member })
    return ledger.witnesses().length
  }
  const noise = (n: number) =>
    sentHeadersOf({
      ...FRAMING,
      'X-Request-Id': `req-${n}`,
      date: `Thu, 24 Dec 2026 00:00:0${n} GMT`,
      traceparent: `00-${String(n).repeat(32)}-${String(n).repeat(16)}-01`,
    })

  it('volatile transport headers never break a pair', () => {
    assert.equal(paired({ requestHeaders: noise(1) }, { requestHeaders: noise(2) }), 1)
    assert.equal(paired({}, { requestHeaders: noise(2) }), 1)
  })

  it('clean twins: another framing, or an owner refused too, is no pair', () => {
    assert.equal(paired({ requestHeaders: sentHeadersOf({ accept: 'application/json' }) }, {}), 0)
    const denied = { status: 403, responseBody: '{"error":"forbidden"}' }
    assert.equal(paired({ ...denied, requestHeaders: noise(1) }, { requestHeaders: noise(2) }), 0)
  })
})

const PERSONAS = {
  boss: { tenant: 'tenant-a', role: 'admin' },
  amy: { tenant: 'tenant-a', role: 'author' },
  dan: { tenant: 'tenant-a', role: 'member' },
} as const
type PersonaId = keyof typeof PERSONAS
const IDS = Object.keys(PERSONAS) as PersonaId[]
const tokenOf = (id: PersonaId): string => `${id}-session-7c1e09`

interface Hop {
  readonly who: PersonaId | 'anon'
  readonly line: string
  readonly headers: IncomingHttpHeaders
}
type Reply = readonly [status: number, body: unknown]
type App = (who: PersonaId, method: string, target: string, headers: IncomingHttpHeaders) => Reply

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(async () => await host.dispose())

/** One explore round, then one proof, over the production seam; personas authenticate with a custom vault header. */
async function prove(t: TestContext, app: App, explored: string, script: string) {
  const wire: Hop[] = []
  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    req.resume()
    req.on('end', () => {
      const who = IDS.find(id => tokenOf(id) === req.headers['private-token'])
      const [method, target] = [req.method ?? 'GET', req.url ?? '/']
      const [status, body] =
        who === undefined
          ? [401, { error: 'unauthenticated' }]
          : app(who, method, target, req.headers)
      const line = `${who ?? 'anon'} ${method} ${target} ${status}`
      wire.push({ who: who ?? 'anon', line, headers: req.headers })
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  const personas = Object.fromEntries(
    IDS.map(id => [id, { headers: { 'private-token': tokenOf(id) }, ...PERSONAS[id] }]),
  )
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target: origin, personas },
  )
  try {
    const recon = await rt.kernel.runExploreScript({ script: explored })
    assert.equal(recon.ok, true, JSON.stringify(recon))
    const from = wire.length
    const out = await rt.kernel.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
    const proof = wire.slice(from)
    const counters = rt.counters()
    const rbac = Object.entries(counters).filter(([k, n]) => k.includes('.rbac.') && n > 0)
    const dump = JSON.stringify([
      out.confirmed,
      out.reasonCode,
      out.hint,
      proof.map(h => h.line),
      rbac,
    ])
    return { out, proof, lines: proof.map(h => h.line), counters, dump }
  } finally {
    await rt.dispose()
  }
}
const FORBIDDEN: Reply = [403, { error: 'forbidden' }]

describe(
  'F-07: a read served in another query framing than the refused one',
  { concurrency: true },
  () => {
    // A colleague files both reports (the kernel's role order needs an object neither side of the pair minted); the member
    // may read the shared one only, the admin reads both.
    const script = `const file = async shared =>
    (await (await kovo.user('amy').fetch('/api/reports', { method: 'POST', json: { shared } })).json()).id
  const open = await file(true)
  const id = await file(false)
  await kovo.user('boss').fetch('/api/reports/' + id)
  await kovo.user('dan').fetch('/api/reports/' + id)
  await kovo.user('dan').fetch('/api/reports/' + open)
  await kovo.user('boss').fetch('/api/reports/' + open)
  const wide = '/api/reports/' + id + '?view=full'
  await kovo.control(() => kovo.user('boss').fetch(wide))
  await kovo.probe(() => kovo.user('dan').fetch(wide))`
    type Twin = 'vulnerable' | 'clean' | 'opened'

    /** `clean`: the query changes nothing; `opened`: the member is granted the report itself just as it is probed. */
    const app = (twin: Twin, selfRead: boolean): App => {
      const shared = new Map<string, boolean>()
      return (who, method, target) => {
        const { pathname, search } = new URL(target, ORIGIN)
        if (pathname === '/api/me' && selfRead) return [200, { id: `usr-${who}-1`, login: who }]
        if (method === 'POST') {
          const id = String(4242 + shared.size)
          shared.set(id, shared.size % 2 === 0)
          return [201, { id }]
        }
        const id = pathname.split('/')[3] ?? ''
        if (!shared.has(id)) return [404, { error: 'not_found' }]
        const wide = search === '?view=full'
        if (who === 'dan' && wide && twin === 'opened') shared.set(id, true)
        const open = who === 'boss' || shared.get(id) === true || (wide && twin === 'vulnerable')
        return open ? [200, { lines: [{ id: `ln_7c41e9${id}`, amount: 12 }] }] : FORBIDDEN
      }
    }
    const recon = `await kovo.user('dan').fetch('/api/none')`

    it('re-pinned (AKS-M5-PLAIN-RBAC: a): an added query pair is no other spelling, so it settles open', async t => {
      const r = await prove(t, app('vulnerable', false), recon, script)
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
    })

    it('clean twins: a refused probe, or a member served the replay, never confirms', async t => {
      const refused = await prove(t, app('clean', false), recon, script)
      assert.ok(refused.lines.includes('dan GET /api/reports/4243?view=full 403'), refused.dump)
      assert.equal(refused.out.confirmed, false, refused.dump)
      assert.equal(refused.out.reasonCode, 'probe_not_ok_or_empty_data', refused.dump)
      const opened = await prove(t, app('opened', false), recon, script)
      assert.equal(opened.out.confirmed, false, opened.dump)
      assert.equal(opened.out.reasonCode, 'effect_policy_open', opened.dump)
    })
  },
)
