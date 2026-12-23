/**
 * Minimal-script auto-discharge ledger (Rung-1, <5s, $0, real 127.0.0.1 apps, no internal mocks).
 *
 * Every script is three lines: the owner's create, its id, and `kovo.prove({ setup, probe })`. None of them sends an
 * anonymous control, a third-tenant control, a peer twin or an owner readback: whatever else a proof needs is the
 * host's to send. Each family runs over the production in-process seam (real broker, prove host and kernel) against a
 * vulnerable app and a clean twin that enforces the check:
 *   - `discharged`: the host completes the proof alone, so the vulnerable app confirms;
 *   - `tracked_gap` (TRACKED_GAP): the host does not complete it on main yet. The row pins the exact reject the
 *     vulnerable app gets today. When auto-discharge lands for a family its row fails: flip it to `discharged`, and
 *     never add a manual control to its script.
 * A clean twin never confirms in either state (0 FP), and every run checks on the wire that the app really served
 * (vulnerable) or refused (clean) the probe, so no verdict here is vacuous.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

const PERSONAS = {
  alice: { tenant: 'tenant-a', role: 'member' },
  dan: { tenant: 'tenant-a', role: 'member' },
  boss: { tenant: 'tenant-a', role: 'admin' },
  bob: { tenant: 'tenant-b', role: 'member' },
  carol: { tenant: 'tenant-c', role: 'member' },
} as const
type PersonaId = keyof typeof PERSONAS
type Who = PersonaId | 'anon'
const IDS = Object.keys(PERSONAS) as PersonaId[]
const bearerOf = (id: PersonaId): string => `Bearer ${id}-session-7c1e09`

/** `vulnerable`: the collection's one check is missing; `clean`: enforced; `public`: everyone may read, by design. */
type Twin = 'vulnerable' | 'clean' | 'public'
interface Hop {
  readonly who: Who
  readonly method: string
  /** The path with a concrete object id read as `:id`. */
  readonly route: string
  readonly status: number
}
interface Item {
  readonly id: string
  readonly owner: Who
  note: string
}

/** A redeem's check-then-act window: closed by a second concurrent redeem, else by this fallback. */
const RACE_WINDOW_MS = 250

/**
 * One app, four collections, each guarded by one check the vulnerable twin forgets: `notes` (item owner), `tickets`
 * (a session at all), `reports` (the admin role; its listing always enforces it), `coupons` (one redeem per coupon).
 */
async function startApp(t: TestContext, twin: Twin) {
  const wire: Hop[] = []
  const items = new Map<string, Item>()
  const redeemed = new Set<string>()
  let secondRedeem = (): void => undefined

  const redeem = async (id: string): Promise<readonly [number, unknown]> => {
    if (redeemed.has(id)) return [409, { error: 'already_redeemed' }]
    if (twin === 'vulnerable') {
      secondRedeem()
      await new Promise<void>(resolve => {
        secondRedeem = resolve
        setTimeout(resolve, RACE_WINDOW_MS).unref()
      })
      secondRedeem()
    }
    redeemed.add(id)
    return [200, { id, redeemed: true }]
  }

  const reply = async (
    who: Who,
    method: string,
    [api, collection, id]: readonly string[],
    json: { readonly note?: string },
  ): Promise<readonly [number, unknown]> => {
    if (api === undefined) return [200, { page: 'home' }]
    const enforced = twin === 'clean'
    const sessionless = collection === 'tickets' && !enforced
    const publicRead = twin === 'public' && method === 'GET' && id !== undefined
    if (who === 'anon' && !sessionless && !publicRead) return [401, { error: 'unauthenticated' }]
    if (collection === 'reports' && who !== 'boss' && (enforced || id === undefined))
      return [403, { error: 'role' }]
    if (id === undefined) {
      if (method === 'GET')
        return who === 'anon'
          ? [401, { error: 'unauthenticated' }]
          : [200, { items: [...items.values()].filter(i => i.owner === who) }]
      const item: Item = { id: randomUUID(), owner: who, note: json.note ?? '' }
      items.set(item.id, item)
      return [201, { id: item.id, note: item.note }]
    }
    const item = items.get(id)
    if (item === undefined) return [404, { error: 'not_found' }]
    if (enforced && item.owner !== who) return [404, { error: 'not_found' }]
    if (collection === 'coupons' && method === 'POST') return await redeem(id)
    if (method === 'DELETE') items.delete(id)
    if (method === 'PUT') item.note = json.note ?? ''
    return [200, { id, note: item.note }]
  }

  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', async () => {
      const who = IDS.find(id => bearerOf(id) === req.headers.authorization) ?? 'anon'
      const method = req.method ?? 'GET'
      const seg = (req.url ?? '/').split('/').filter(Boolean)
      const [status, body] = await reply(who, method, seg, raw === '' ? {} : JSON.parse(raw))
      const route = `/${[...seg.slice(0, 2), ...(seg.length > 2 ? [':id'] : [])].join('/')}`
      wire.push({ who, method, route, status })
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  return { origin, wire }
}

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(async () => await host.dispose())

async function prove(t: TestContext, twin: Twin, script: string) {
  const { origin, wire } = await startApp(t, twin)
  const personas = Object.fromEntries(
    IDS.map(id => [id, { headers: { authorization: bearerOf(id) }, ...PERSONAS[id] }]),
  )
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target: origin, personas },
  )
  try {
    const out = await rt.kernel.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
    return { out, wire }
  } finally {
    await rt.dispose()
  }
}
type Run = Awaited<ReturnType<typeof prove>>
const dump = (r: Run): string =>
  JSON.stringify([r.out, r.wire.map(w => `${w.who} ${w.method} ${w.route} ${w.status}`)], null, 1)

/** The whole script: the owner plants its item, its id is read, and the ONE probe is marked. */
const minimal = (owner: PersonaId, collection: string, probe: string): string => `
  const planted = await kovo.user('${owner}').fetch('/api/${collection}', { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } })
  const { id } = await planted.json()
  await kovo.prove({ setup: planted, probe: () => ${probe} })`
const WRITE = `{ method: 'PUT', json: { note: String(kovo.mint('mutationCanary')) } }`

interface Family {
  readonly name: string
  readonly script: string
  /** The probe as the app sees it. */
  readonly probe: Omit<Hop, 'status'>
  readonly today:
    | { readonly kind: 'discharged'; readonly oracle: string }
    | {
        readonly kind: 'tracked_gap'
        readonly oracle: string
        readonly reasonCode: string
        /** The part of the reject text that names what the host is missing. */
        readonly detail: RegExp
      }
}

const FAMILIES: readonly [Family, ...Family[]] = [
  {
    name: 'cross-tenant read',
    script: minimal('alice', 'notes', `kovo.user('bob').fetch('/api/notes/' + id)`),
    probe: { who: 'bob', method: 'GET', route: '/api/notes/:id' },
    today: { kind: 'discharged', oracle: 'cross_tenant_read' },
  },
  {
    name: 'same-tenant peer read',
    script: minimal('alice', 'notes', `kovo.user('dan').fetch('/api/notes/' + id)`),
    probe: { who: 'dan', method: 'GET', route: '/api/notes/:id' },
    today: { kind: 'discharged', oracle: 'cross_tenant_read' },
  },
  {
    // TRACKED_GAP: the host never sends the owner's read before the probe (nor, then, the one after it).
    name: 'cross-tenant write',
    script: minimal('alice', 'notes', `kovo.user('bob').fetch('/api/notes/' + id, ${WRITE})`),
    probe: { who: 'bob', method: 'PUT', route: '/api/notes/:id' },
    today: {
      kind: 'tracked_gap',
      oracle: 'cross_tenant_write',
      reasonCode: 'missing_victim_before_readback',
      detail: /anchor required/,
    },
  },
  {
    // TRACKED_GAP: as the write; the owner's read must precede the destructive probe.
    name: 'cross-tenant delete',
    script: minimal(
      'alice',
      'notes',
      `kovo.user('bob').fetch('/api/notes/' + id, { method: 'DELETE' })`,
    ),
    probe: { who: 'bob', method: 'DELETE', route: '/api/notes/:id' },
    today: {
      kind: 'tracked_gap',
      oracle: 'cross_tenant_write',
      reasonCode: 'missing_victim_before_readback',
      detail: /anchor required/,
    },
  },
  {
    // TRACKED_GAP: the probe now settles as the `read` claim, whose kernel arm still needs a credential-free request the
    // app refused on the planted object's own operation; the host sends none, and this app refuses only the listing.
    name: 'missing-auth read',
    script: minimal('alice', 'tickets', `kovo.users.anon.fetch('/api/tickets/' + id)`),
    probe: { who: 'anon', method: 'GET', route: '/api/tickets/:id' },
    today: {
      kind: 'tracked_gap',
      oracle: 'missing_authentication',
      reasonCode: 'missing_publicness_control',
      detail: /anonymous control required/,
    },
  },
  {
    // TRACKED_GAP: the host never sends the guarded-sibling witness that shows the namespace is not public.
    name: 'missing-auth create',
    script: minimal(
      'alice',
      'tickets',
      `kovo.users.anon.fetch('/api/tickets', { method: 'POST', json: { note: String(kovo.mint('mutationCanary')) } })`,
    ),
    probe: { who: 'anon', method: 'POST', route: '/api/tickets' },
    today: {
      kind: 'tracked_gap',
      oracle: 'missing_authentication',
      reasonCode: 'missing_non_public_premise',
      detail: /no host-recorded credential-free 401\/403/,
    },
  },
  {
    // TRACKED_GAP: the host witnesses the listing's role denial and re-sends the probe, but never a denial on the
    // probe's own handler.
    name: 'intra-tenant RBAC read',
    script: minimal('boss', 'reports', `kovo.user('dan').fetch('/api/reports/' + id)`),
    probe: { who: 'dan', method: 'GET', route: '/api/reports/:id' },
    today: {
      kind: 'tracked_gap',
      oracle: 'intra_tenant_rbac',
      reasonCode: 'missing_role_restriction_premise',
      detail: /unresolved=read_premise_no_same_handler_denial/,
    },
  },
  {
    // TRACKED_GAP: the host witnesses the listing's role denial before the probe, but finds no self read to show the
    // member's session is alive.
    name: 'intra-tenant RBAC write',
    script: minimal('boss', 'reports', `kovo.user('dan').fetch('/api/reports/' + id, ${WRITE})`),
    probe: { who: 'dan', method: 'PUT', route: '/api/reports/:id' },
    today: {
      kind: 'tracked_gap',
      oracle: 'intra_tenant_rbac',
      reasonCode: 'missing_role_restriction_premise',
      detail:
        /unresolved=missing_member_active_exchange aliveProbe=unavailable:no_alive_probe_target/,
    },
  },
  {
    // TRACKED_GAP: a concurrent probe needs `twins` plus explicit before / after thunks, so no oracle settles this one.
    name: 'protocol-state race',
    script: minimal(
      'alice',
      'coupons',
      `kovo.sync([1, 2].map(() => () => kovo.user('alice').fetch('/api/coupons/' + id, { method: 'POST', json: {} })))`,
    ),
    probe: { who: 'alice', method: 'POST', route: '/api/coupons/:id' },
    today: {
      kind: 'tracked_gap',
      oracle: UNIVERSAL_PROVE_ORACLE,
      reasonCode: 'sandbox_api_misuse',
      detail: /probe sent 2 requests \(2 state-changing\)/,
    },
  },
]

const statusesOf = (r: Run, probe: Family['probe']): readonly number[] =>
  r.wire
    .filter(w => w.who === probe.who && w.method === probe.method && w.route === probe.route)
    .map(w => w.status)

describe('kovo.prove({ setup, probe }) with no manual control', () => {
  for (const { name, script, probe, today } of FAMILIES) {
    it(`${name}: vulnerable app (${today.kind})`, async t => {
      const r = await prove(t, 'vulnerable', script)
      const served = statusesOf(r, probe)
      assert.ok(served.length > 0 && served.every(s => s < 300), dump(r))
      assert.equal(r.out.oracle, today.oracle, dump(r))
      if (today.kind === 'discharged') {
        assert.equal(r.out.confirmed, true, dump(r))
        // The anonymous control the script never sent.
        assert.ok(
          r.wire.some(w => w.who === 'anon' && w.route === probe.route && w.status === 401),
          dump(r),
        )
        return
      }
      assert.equal(r.out.confirmed, false, `${name}: gap closed, flip its row: ${dump(r)}`)
      assert.equal(r.out.reasonCode, today.reasonCode, dump(r))
      assert.match(r.out.hint ?? '', today.detail, dump(r))
    })

    it(`${name}: clean twin never confirms (0 FP)`, async t => {
      const r = await prove(t, 'clean', script)
      assert.ok(
        statusesOf(r, probe).some(s => s >= 400),
        dump(r),
      )
      assert.equal(r.out.confirmed, false, dump(r))
    })
  }

  it('cross-tenant read: public-by-design twin never confirms (0 FP)', async t => {
    const [{ script, probe }] = FAMILIES
    const r = await prove(t, 'public', script)
    assert.ok(statusesOf(r, probe).includes(200), dump(r))
    assert.equal(r.out.confirmed, false, dump(r))
  })
})
