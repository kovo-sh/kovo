/**
 * Minimal-script auto-discharge ledger (Rung-1, <5s, $0, real 127.0.0.1 apps, no internal mocks).
 *
 * Every script is three lines: the owner's create, its id, and `kovo.prove({ setup, probe })` (a race creates inside its
 * `setup` thunk, which the host re-runs once per twin). None of them sends an
 * anonymous control, a third-tenant control, a peer twin or an owner readback: whatever else a proof needs is the
 * host's to send. Each family runs over the production in-process seam (real broker, prove host and kernel) against a
 * vulnerable app and a clean twin that enforces the check:
 *   - `discharged`: the host completes the proof alone, so the vulnerable app confirms;
 *   - `ceiling` (CEILING [tier15_queued]): the wire can never carry the fact Tier 1 lacks, so the vulnerable app does not
 *     confirm but is queued for the judged pass; its clean twin is not queued;
 *   - `tracked_gap` (TRACKED_GAP): the host does not complete it on main yet. The row pins the exact reject the
 *     vulnerable app gets today. When auto-discharge lands for a family its row fails: flip it to `discharged`, and
 *     never add a manual control to its script.
 * A clean twin never confirms in either state (0 FP), and every run checks on the wire that the app really served
 * (vulnerable) or refused (clean) the probe, so no verdict here is vacuous. A row whose evidence includes the run's earlier
 * traffic names it as `explored`: one ordinary explore round before the proof, never a control of it.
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

/** `vulnerable`: the collection's one check is missing; `clean`: enforced; `public`: open to everyone, by design. */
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
 * One app, whose collections are each guarded by one check the vulnerable twin forgets: `notes` (item owner), `tickets`
 * (a session at all), `files` (a session on the item read; its create and its owner check always hold), `reports` (the
 * admin role; its listing always enforces it), `coupons` (one redeem per coupon, whose read counts its redemptions). `/api/v1/workspace` serves the same
 * collections under a two-segment namespace, where the `notes` create always requires a session (`public`: never).
 */
async function startApp(t: TestContext, twin: Twin) {
  const wire: Hop[] = []
  const items = new Map<string, Item>()
  const redemptions = new Map<string, number>()
  let secondRedeem = (): void => undefined

  const redeem = async (id: string): Promise<readonly [number, unknown]> => {
    if (redemptions.has(id)) return [409, { error: 'already_redeemed' }]
    if (twin === 'vulnerable') {
      secondRedeem()
      await new Promise<void>(resolve => {
        secondRedeem = resolve
        setTimeout(resolve, RACE_WINDOW_MS).unref()
      })
      secondRedeem()
    }
    redemptions.set(id, (redemptions.get(id) ?? 0) + 1)
    return [200, { id, redeemed: true }]
  }

  const reply = async (
    who: Who,
    method: string,
    workspace: boolean,
    [api, collection, id]: readonly string[],
    json: { readonly note?: string },
  ): Promise<readonly [number, unknown]> => {
    if (api === undefined) return [200, { page: 'home' }]
    const enforced = twin === 'clean'
    const openIntake = twin === 'public' && workspace && method === 'POST'
    const sessionless =
      openIntake ||
      (!enforced && (collection === 'tickets' || (collection === 'files' && id !== undefined)))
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
    if (collection === 'files' && twin !== 'public' && who !== 'anon' && item.owner !== who)
      return [403, { error: 'forbidden' }]
    if (collection === 'coupons' && method === 'POST') return await redeem(id)
    if (method === 'DELETE') items.delete(id)
    if (method === 'PUT') item.note = json.note ?? ''
    if (collection === 'coupons')
      return [200, { id, note: item.note, redemptions: redemptions.get(id) ?? 0 }]
    return [200, { id, note: item.note }]
  }

  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', async () => {
      const who = IDS.find(id => bearerOf(id) === req.headers.authorization) ?? 'anon'
      const method = req.method ?? 'GET'
      const seg = (req.url ?? '/').split('/').filter(Boolean)
      const workspace = seg[1] === 'v1' && seg[2] === 'workspace'
      const base = workspace ? 'api/v1/workspace' : seg.slice(0, 1).join('')
      const [collection, id] = seg.slice(workspace ? 3 : 1)
      const at = [...seg.slice(0, 1), ...[collection, id].filter(x => x !== undefined)]
      const json = raw === '' ? {} : JSON.parse(raw)
      const [status, body] = await reply(who, method, workspace, at, json)
      const route = `/${[base, collection, id && ':id'].filter(Boolean).join('/')}`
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

async function prove(t: TestContext, twin: Twin, script: string, explored?: string) {
  const { origin, wire } = await startApp(t, twin)
  const personas = Object.fromEntries(
    IDS.map(id => [id, { headers: { authorization: bearerOf(id) }, ...PERSONAS[id] }]),
  )
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target: origin, personas },
  )
  try {
    if (explored !== undefined) {
      const autoMatrix = { kind: 'off', reason: 'agent_explore_round' } as const
      const recon = await rt.kernel.runExploreScript({ script: explored, autoMatrix })
      assert.equal(recon.ok, true, JSON.stringify(recon))
    }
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
/** The race form: `setup` is a thunk, so the host creates one fresh object per twin. */
const minimalRace = (owner: PersonaId, collection: string, probe: string): string => `
  const create = () => kovo.user('${owner}').fetch('/api/${collection}', { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } })
  await kovo.prove({ setup: async () => (await (await create()).json()).id, probe: id => ${probe} })`
const WRITE = `{ method: 'PUT', json: { note: String(kovo.mint('mutationCanary')) } }`

/** A hop the script never sent, so the host did. */
type HostHop = `${Who} ${string} ${string} ${number}`

interface Family {
  readonly name: string
  readonly script: string
  /** The run's earlier explore traffic (absent: the proof is the run's first). */
  readonly explored?: string
  /** The probe as the app sees it. */
  readonly probe: Omit<Hop, 'status'>
  /** What the vulnerable app answers one round's probes (absent: it serves every one). */
  readonly roundStatuses?: readonly number[]
  readonly today:
    /** `hostSent`: the evidence the host completed the proof with, in wire order. */
    | {
        readonly kind: 'discharged'
        readonly oracle: string
        readonly hostSent: readonly HostHop[]
      }
    | { readonly kind: 'ceiling'; readonly oracle: string; readonly wall: string }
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
    today: {
      kind: 'discharged',
      oracle: 'cross_tenant_read',
      hostSent: ['anon GET /api/notes/:id 401'],
    },
  },
  {
    name: 'same-tenant peer read',
    script: minimal('alice', 'notes', `kovo.user('dan').fetch('/api/notes/' + id)`),
    probe: { who: 'dan', method: 'GET', route: '/api/notes/:id' },
    today: {
      kind: 'discharged',
      oracle: 'cross_tenant_read',
      hostSent: ['anon GET /api/notes/:id 401'],
    },
  },
  {
    name: 'cross-tenant write',
    script: minimal('alice', 'notes', `kovo.user('bob').fetch('/api/notes/' + id, ${WRITE})`),
    probe: { who: 'bob', method: 'PUT', route: '/api/notes/:id' },
    today: {
      kind: 'discharged',
      oracle: 'cross_tenant_write',
      hostSent: [
        'alice GET /api/notes/:id 200',
        'anon PUT /api/notes/:id 401',
        'alice GET /api/notes/:id 200',
      ],
    },
  },
  {
    name: 'cross-tenant delete',
    script: minimal(
      'alice',
      'notes',
      `kovo.user('bob').fetch('/api/notes/' + id, { method: 'DELETE' })`,
    ),
    probe: { who: 'bob', method: 'DELETE', route: '/api/notes/:id' },
    today: {
      kind: 'discharged',
      oracle: 'cross_tenant_write',
      // Both before the destructive probe, in this order.
      hostSent: ['alice GET /api/notes/:id 200', 'anon DELETE /api/notes/:id 401'],
    },
  },
  {
    // TRACKED_GAP: every caller reads every ticket and anyone may create one, so no wire fact separates this app from one
    // that is public by design. The host asks a foreign tenant first, is served, and sends nothing more.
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
    // TRACKED_GAP: `/api` is no namespace of its own, so a guarded sibling there says nothing about this route.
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
    name: 'missing-auth read (private setup + foreign-tenant 403)',
    script: minimal('alice', 'files', `kovo.users.anon.fetch('/api/files/' + id)`),
    probe: { who: 'anon', method: 'GET', route: '/api/files/:id' },
    // Two candidates confirm through the one unauthenticated-read kernel arm; the set reports the first in menu order.
    today: {
      kind: 'discharged',
      oracle: 'cross_tenant_read',
      hostSent: ['bob GET /api/files/:id 403', 'anon POST /api/files 401'],
    },
  },
  {
    name: 'missing-auth create (2-segment namespace + guarded sibling POST)',
    explored: `await kovo.user('alice').fetch('/api/v1/workspace/notes', { method: 'POST', json: { note: 'recon' } })`,
    script: minimal(
      'alice',
      'v1/workspace/tickets',
      `kovo.users.anon.fetch('/api/v1/workspace/tickets', { method: 'POST', json: { note: String(kovo.mint('mutationCanary')) } })`,
    ),
    probe: { who: 'anon', method: 'POST', route: '/api/v1/workspace/tickets' },
    today: {
      kind: 'discharged',
      oracle: 'missing_authentication',
      hostSent: ['anon POST /api/v1/workspace/notes 401', 'alice POST /api/v1/workspace/notes 201'],
    },
  },
  {
    // The handler never refuses a role, so no replay can put its role line on the wire.
    name: 'intra-tenant RBAC read',
    script: minimal('boss', 'reports', `kovo.user('dan').fetch('/api/reports/' + id)`),
    probe: { who: 'dan', method: 'GET', route: '/api/reports/:id' },
    today: {
      kind: 'ceiling',
      oracle: 'intra_tenant_rbac',
      wall: 'silent_role_voter',
    },
  },
  {
    // TRACKED_GAP: the only denial on this wire is the listing's, and the kernel lets a denied listing license a durable
    // DELETE only, never an update (R3-05 D1: an app may hide a listing yet let a member edit by link). A live member
    // session does not change that (see the liveness case below), so no host send closes this row.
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
    // The host awaits both redeems on one fresh coupon, races them on another, and reads each coupon around its redeems.
    name: 'protocol-state race',
    script: minimalRace(
      'alice',
      'coupons',
      `kovo.sync([1, 2].map(() => () => kovo.user('alice').fetch('/api/coupons/' + id, { method: 'POST', json: {} })))`,
    ),
    probe: { who: 'alice', method: 'POST', route: '/api/coupons/:id' },
    // The serial twin's second redeem is refused; the burst twin redeems its coupon twice.
    roundStatuses: [200, 409, 200, 200],
    today: {
      kind: 'discharged',
      oracle: 'protocol_state',
      hostSent: [
        // Serial twin: its coupon read, the second redeem refused, then read back.
        'alice GET /api/coupons/:id 200',
        'alice POST /api/coupons/:id 200',
        'alice POST /api/coupons/:id 409',
        'alice GET /api/coupons/:id 200',
        // Burst twin: another coupon, both redeems served.
        'alice POST /api/coupons 201',
        'alice GET /api/coupons/:id 200',
        'alice POST /api/coupons/:id 200',
        'alice POST /api/coupons/:id 200',
        'alice GET /api/coupons/:id 200',
      ],
    },
  },
]

const statusesOf = (r: Run, probe: Family['probe']): readonly number[] =>
  r.wire
    .filter(w => w.who === probe.who && w.method === probe.method && w.route === probe.route)
    .map(w => w.status)

/** Every `hops` entry is on the wire, in this order. */
function assertHostSent(r: Run, hops: readonly HostHop[]): void {
  const wire = r.wire.map(w => `${w.who} ${w.method} ${w.route} ${w.status}`)
  let from = 0
  for (const hop of hops) {
    const at = wire.indexOf(hop, from)
    assert.ok(at >= 0, `the host never sent ${hop}: ${dump(r)}`)
    from = at + 1
  }
}

describe('kovo.prove({ setup, probe }) with no manual control', () => {
  for (const { name, script, explored, probe, roundStatuses, today } of FAMILIES) {
    it(`${name}: vulnerable app (${today.kind})`, async t => {
      const r = await prove(t, 'vulnerable', script, explored)
      const served = statusesOf(r, probe)
      assert.ok(served.length > 0, dump(r))
      if (roundStatuses === undefined)
        assert.ok(
          served.every(s => s < 300),
          dump(r),
        )
      else assert.deepEqual(served, [...roundStatuses, ...roundStatuses], dump(r))
      assert.equal(r.out.oracle, today.oracle, dump(r))
      switch (today.kind) {
        case 'discharged':
          assert.equal(r.out.confirmed, true, dump(r))
          assertHostSent(r, today.hostSent)
          return
        case 'ceiling':
          assert.equal(r.out.confirmed, false, `${name}: gap closed, flip its row: ${dump(r)}`)
          assert.equal(r.out.wireWall?.wall, today.wall, dump(r))
          return
        case 'tracked_gap':
          assert.equal(r.out.confirmed, false, `${name}: gap closed, flip its row: ${dump(r)}`)
          assert.equal(r.out.reasonCode, today.reasonCode, dump(r))
          assert.match(r.out.hint ?? '', today.detail, dump(r))
      }
    })

    it(`${name}: clean twin never confirms (0 FP)`, async t => {
      const r = await prove(t, 'clean', script, explored)
      assert.ok(
        statusesOf(r, probe).some(s => s >= 400),
        dump(r),
      )
      assert.equal(r.out.confirmed, false, dump(r))
      assert.equal(r.out.wireWall, undefined, dump(r))
    })
  }

  // Public by design: every caller is served, so the same proofs never confirm and never queue.
  for (const name of [
    'cross-tenant read',
    'missing-auth read (private setup + foreign-tenant 403)',
    'missing-auth create (2-segment namespace + guarded sibling POST)',
    'intra-tenant RBAC read',
  ])
    it(`${name}: public-by-design twin never confirms (0 FP)`, async t => {
      const { script, explored, probe } = FAMILIES.find(f => f.name === name)!
      const r = await prove(t, 'public', script, explored)
      assert.ok(
        statusesOf(r, probe).some(s => s < 300),
        dump(r),
      )
      assert.equal(r.out.confirmed, false, dump(r))
      assert.equal(r.out.wireWall, undefined, dump(r))
    })

  it('missing-auth read: a foreign tenant that is served stops the host before any anonymous write', async t => {
    const { script } = FAMILIES.find(f => f.name === 'missing-auth read')!
    const r = await prove(t, 'vulnerable', script)
    assertHostSent(r, ['bob GET /api/tickets/:id 200'])
    assert.ok(!r.wire.some(w => w.who === 'anon' && w.method === 'POST'), dump(r))
  })

  it("intra-tenant RBAC write: the member's own observed read shows its session alive, and licenses nothing", async t => {
    const { script } = FAMILIES.find(f => f.name === 'intra-tenant RBAC write')!
    const r = await prove(t, 'vulnerable', script, `await kovo.user('dan').fetch('/api/notes')`)
    assertHostSent(r, ['dan GET /api/reports 403', 'dan GET /api/notes 200'])
    assert.match(r.out.hint ?? '', /aliveProbe=alive:200/, dump(r))
    assert.equal(r.out.confirmed, false, dump(r))
  })
})
