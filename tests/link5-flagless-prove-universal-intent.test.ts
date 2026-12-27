/**
 * Link 5 PR 1: a flagless `kovo.probe` round (no oracle, no mode) arms the same host brokers a declared round does.
 * Real 127.0.0.1 apps over the production in-process seam (real broker, prove host and kernel; no internal mocks):
 *   - read / write / delete / equal-rank peer / RBAC proofs confirm under the route the host resolved for the probe;
 *   - a public CSRF-protected write never confirms: the anonymous control presents its OWN pair, never the prober's;
 *   - a public write guarded by a session-less token, on an app that hands a guest none, never confirms either;
 *   - every form of the phase blocks rejects on the tenant-scoped and the public clean twin (0 FP);
 *   - the owner-create DB span opens and seals on a flagless round.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { dump as dumpDb, prove as proveOnLabDb } from './helpers/db-create-binding-harness.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

const PERSONAS = {
  alice: { tenant: 'tenant-a', role: 'member' },
  dan: { tenant: 'tenant-a', role: 'member' },
  boss: { tenant: 'tenant-a', role: 'manager' },
  bob: { tenant: 'tenant-b', role: 'member' },
} as const
type PersonaId = keyof typeof PERSONAS
const IDS = Object.keys(PERSONAS) as PersonaId[]
const emailOf = (id: PersonaId): string => `${id}@example.test`
const basicOf = (id: PersonaId): string =>
  `Basic ${Buffer.from(`${emailOf(id)}:pw`).toString('base64')}`

/** Who the item routes serve: any session (the flaw), the owner only, or everyone. */
type Access = 'any_session' | 'owner_only' | 'public'
/** How an anonymous write's token is checked: a guest pair `GET /` seeds, or a session-less token no page hands out. */
type Csrf = 'guest_pair' | 'sessionless'
interface App {
  readonly access: Access
  readonly csrf: Csrf
  /** The item collection's listing is refused to members (the role gate an RBAC claim needs). */
  readonly managerListing: boolean
  readonly memberWrites: boolean
}
const VULNERABLE: App = {
  access: 'any_session',
  csrf: 'guest_pair',
  managerListing: false,
  memberWrites: true,
}

interface Hop {
  readonly who: PersonaId | 'anon'
  readonly method: string
  readonly path: string
  readonly status: number
  /** Every header value and the body, as received. */
  readonly sent: string
}

/** The token the prober's own page handed it: foreign to every other principal. */
const FOREIGN = 'csrf-of-the-prober-91c3f07ab2'

let host: SeamScanSharedHost
let origin = ''
let app = VULNERABLE
let guestTokens = 0
const items = new Map<string, { id: string; owner: string; title: string }>()
const wire: Hop[] = []

const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => (raw += String(c)))
  req.on('end', () => {
    const who = IDS.find(id => basicOf(id) === req.headers.authorization) ?? 'anon'
    const method = req.method ?? 'GET'
    const path = req.url ?? '/'
    const seg = path.split('/').filter(Boolean)
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    const csrfOk = (): boolean => {
      const token = req.headers['x-csrftoken']
      if (app.csrf === 'sessionless') return token === FOREIGN
      return /(?:^|;\s*)csrftoken=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] === token
    }
    const reply = (): readonly [number, unknown] => {
      if (path === '/') {
        if (app.csrf === 'guest_pair')
          headers['set-cookie'] = `csrftoken=guest-${++guestTokens}-0123456789abcdef; Path=/`
        return [200, { page: 'home' }]
      }
      if (path === '/form') {
        headers['x-csrf-token'] = FOREIGN
        return [200, { page: 'form' }]
      }
      if (path === '/api/me')
        return who === 'anon' ? [401, {}] : [200, { id: `usr-${who}`, email: emailOf(who) }]
      if (seg[1] !== 'items') return [404, { error: 'no_route' }]
      if (who === 'anon' && method !== 'GET' && !csrfOk()) return [403, { error: 'csrf' }]
      if (seg.length === 2) {
        if (who === 'anon') return [401, { error: 'unauthenticated' }]
        if (method === 'POST') {
          const item = { id: randomUUID(), owner: who, title: JSON.parse(raw).title as string }
          items.set(item.id, item)
          return [201, item]
        }
        if (app.managerListing)
          return who === 'boss' ? [200, { items: [...items.values()] }] : [403, { error: 'role' }]
        return [200, { items: [...items.values()].filter(i => i.owner === who) }]
      }
      const item = items.get(seg[2] ?? '')
      if (who === 'anon' && app.access !== 'public') return [401, { error: 'unauthenticated' }]
      if (item === undefined) return [404, { error: 'not_found' }]
      if (app.access === 'owner_only' && item.owner !== who) return [404, { error: 'not_found' }]
      if (method === 'GET') return [200, item]
      if (!app.memberWrites && who !== 'boss') return [403, { error: 'role' }]
      if (method === 'DELETE') items.delete(item.id)
      else item.title = JSON.parse(raw).title as string
      return [200, item]
    }
    const [status, body] = reply()
    const sent = [...Object.values(req.headers).flat(), raw].join('\n')
    wire.push({ who, method, path: seg.length > 2 ? '/api/items/:id' : path, status, sent })
    res.writeHead(status, headers)
    res.end(JSON.stringify(body))
  })
})
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

async function prove(over: Partial<App>, script: string) {
  app = { ...VULNERABLE, ...over }
  items.clear()
  items.set('it-peer-9', { id: 'it-peer-9', owner: 'boss', title: 'peer' })
  wire.length = 0
  const personas = Object.fromEntries(
    IDS.map(id => [id, { headers: { authorization: basicOf(id) }, ...PERSONAS[id] }]),
  )
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target: origin, personas },
  )
  try {
    const out = await rt.kernel.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
    return { out, wire: [...wire], counters: rt.counters() }
  } finally {
    await rt.dispose()
  }
}
type Run = Awaited<ReturnType<typeof prove>>
const dump = (r: Run): string =>
  JSON.stringify(
    [r.out, r.wire.map(w => `${w.who} ${w.method} ${w.path} ${w.status}`), r.counters],
    null,
    1,
  )

function assertOpenLead(r: Run, oracle: string): void {
  assert.equal(r.out.reasonCode, 'effect_policy_open', dump(r))
  assert.equal(r.out.oracle, oracle, dump(r))
}
const anonHops = (r: Run, method: string): Hop[] =>
  r.wire.filter(w => w.who === 'anon' && w.method === method && w.path === '/api/items/:id')

/** alice plants her item (the owner canary its title) and the prober acts on it in `prove`'s own phases. */
const planted = (prove: string): string => `
  const made = await kovo.setup(() =>
    kovo.user('alice').fetch('/api/items', { method: 'POST', json: { title: kovo.mint('victimCanary') } }))
  const url = '/api/items/' + (await made.json()).id
  const own = () => kovo.user('alice').fetch(url)
  ${prove}`
const READ = planted(`await kovo.probe(() => kovo.user('bob').fetch(url))`)
const write = (who: string, control = ''): string =>
  planted(`
  await kovo.user('${who}').fetch('/form')
  const json = { title: kovo.mint('mutationCanary') }
  const headers = { 'x-csrftoken': '${FOREIGN}' }
  ${control}
  await kovo.probe(() => kovo.user('${who}').fetch(url, { method: 'PUT', headers, json }), { observe: own })`)
const DELETE = planted(
  `await kovo.probe(() => kovo.user('bob').fetch(url, { method: 'DELETE' }), { observe: own })`,
)

describe('flagless kovo.probe settles each AuthZ class through its own route', () => {
  it('read: a cross-tenant read', async () => {
    assertOpenLead(await prove({}, READ), 'cross_tenant_read')
  })

  it("write: the anonymous control is a 401 on its own pair, never on the prober's token", async () => {
    const r = await prove({}, write('bob'))
    assertOpenLead(r, 'cross_tenant_write')
    const anon = anonHops(r, 'PUT')
    assert.ok(anon.length >= 1 && anon.every(w => w.status === 401), dump(r))
    assert.ok(!anon.some(w => w.sent.includes(FOREIGN)), dump(r))
  })

  it('delete: the round sends its anonymous control before the destructive probe', async () => {
    const r = await prove({}, DELETE)
    assertOpenLead(r, 'cross_tenant_write')
    const deletes = r.wire.filter(w => w.method === 'DELETE').map(w => w.who)
    assert.deepEqual(deletes, ['anon', 'bob'], dump(r))
  })

  // The flagless route is the claim under test, so the anonymous control stays cookie-free (`sessionless` hands no guest
  // pair); the guest-warmed control is pinned below.
  it('equal-rank peer: a member reads another member of its own tenant', async () => {
    const r = await prove({ csrf: 'sessionless' }, READ.replace("'bob'", "'dan'"))
    assertOpenLead(r, 'cross_tenant_read')
  })

  // recall-659010daa3: the anonymous control rides only the broker-minted guest `csrftoken` jar cookie, which the peer
  // pairing reads as `credential_free_or_guest` (a 401 is still the only credited refusal); the public twin below rejects.
  it('equal-rank peer (recall-659010daa3): a guest-warmed anonymous peer control keeps the read open', async () => {
    const r = await prove({}, READ.replace("'bob'", "'dan'"))
    assertOpenLead(r, 'cross_tenant_read')
  })

  it('RBAC: a member delete nobody was refused is an open role policy', async () => {
    const r = await prove({ managerListing: true }, RBAC)
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.oracle, 'intra_tenant_rbac', dump(r))
    assert.equal(r.out.reasonCode, 'effect_policy_open', dump(r))
  })
})

/** The manager's control disposes a fresh twin; the member deletes the other item. */
const RBAC = `
  const twin = (await (await kovo.user('boss').fetch('/api/items', { method: 'POST', json: { title: 'twin' } })).json()).id
  const made = await (await kovo.user('boss').fetch('/api/items', { method: 'POST', json: { title: 'first' } })).json()
  const url = '/api/items/' + made.id
  await kovo.user('dan').fetch('/api/me')
  await kovo.control('privilegedControl', () => kovo.user('boss').fetch('/api/items/' + twin, { method: 'DELETE' }))
  await kovo.probe(() => kovo.user('dan').fetch(url, { method: 'DELETE' }), {
    observe: () => kovo.user('boss').fetch(url),
  })`

describe('clean twins never confirm (0 FP)', () => {
  it('public CSRF-protected write: the control passes the check on its own pair', async () => {
    const r = await prove({ access: 'public' }, write('bob'))
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'effect_policy_open')
    const anon = anonHops(r, 'PUT')
    assert.ok(anon.length > 0 && anon.every(w => w.status === 200), dump(r))
    assert.ok(!anon.some(w => w.sent.includes(FOREIGN)), dump(r))
  })

  it('public write guarded by a session-less token no guest page hands out', async () => {
    const r = await prove({ access: 'public', csrf: 'sessionless' }, write('bob'))
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'effect_policy_open')
    assert.ok(
      anonHops(r, 'PUT').some(w => w.status === 200),
      dump(r),
    )
  })

  it('RBAC: a guarded member write', async () => {
    const r = await prove({ managerListing: true, memberWrites: false }, RBAC)
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data')
  })

  const THUNKS: Readonly<Record<string, string>> = {
    read: READ,
    'read by an equal-rank peer': READ.replace("'bob'", "'dan'"),
    'read, setup thunk': `
      let url
      await kovo.setup(async () => {
        const made = await kovo.user('alice').fetch('/api/items', { method: 'POST', json: { title: kovo.mint('victimCanary') } })
        url = '/api/items/' + (await made.json()).id
        return made
      })
      await kovo.probe(() => kovo.user('bob').fetch(url))`,
    'write, observe': write('bob'),
    'write, bound before / after': planted(`
  const json = { title: kovo.mint('mutationCanary') }
  await kovo.control('beforeRead', () => own())
  await kovo.probe(() => kovo.user('bob').fetch(url, { method: 'PUT', headers: { 'x-csrftoken': '${FOREIGN}' }, json }))
  await kovo.control('afterRead', () => own())`),
    'write, control': write('bob', 'await kovo.control(own)'),
    'write by an equal-rank peer': write('dan'),
    delete: DELETE,
  }
  for (const [name, script] of Object.entries(THUNKS))
    for (const access of ['owner_only', 'public'] as const)
      it(`thunk corpus: ${name} on the ${access} twin`, async () => {
        const r = await prove({ access }, script)
        assert.equal(r.out.confirmed, false, dump(r))
        assert.notEqual(r.out.reasonCode, 'universal_no_candidate', dump(r))
        assert.notEqual(r.out.reasonCode, 'script_error', dump(r))
      })
})

/** alice's form create redirects to her list and names no id: only the lab DB span binds the row bob then writes. */
const SILENT_CREATE = `
  const { lastId } = await (await kovo.user('principal_b').fetch('/stats?of=notes')).json()
  const url = '/notes/' + (lastId + 1) + '/edit'
  const list = () => kovo.user('principal_a').fetch('/notes')
  await kovo.user('principal_a').fetch('/notes', { method: 'POST', form: { title: kovo.mint('victimCanary', { format: 'slug' }) } })
  await list()
  await list()
  const form = { title: kovo.mint('mutationCanary') }
  await kovo.probe(() => kovo.user('principal_b').fetch(url, { method: 'POST', form }))
  await kovo.control('afterRead', () => list())`

describe('flagless kovo.probe opens the owner-create DB span at setup', () => {
  it('a silent create binds on the span and the cross-tenant write stays open', async t => {
    const r = await proveOnLabDb(t, {
      mode: 'flagless',
      twin: 'vulnerable',
      script: SILENT_CREATE,
    })
    assert.equal(r.out.reasonCode, 'effect_policy_open', dumpDb(r))
    assert.equal(r.out.oracle, 'cross_tenant_write', dumpDb(r))
    assert.equal(r.counters.get('coding_prove.db_create_span.sealed'), 1, dumpDb(r))
  })

  it('without a lab DB the same write binds no object (non-vacuous)', async t => {
    const r = await proveOnLabDb(t, {
      mode: 'flagless',
      twin: 'vulnerable',
      script: SILENT_CREATE,
      labDb: false,
    })
    assert.equal(r.out.confirmed, false, dumpDb(r))
  })

  it('clean twin: an owner-only write is refused on the same sealed span', async t => {
    const r = await proveOnLabDb(t, {
      mode: 'flagless',
      twin: 'owner_only_write',
      script: SILENT_CREATE,
    })
    assert.equal(r.out.confirmed, false, dumpDb(r))
    assert.equal(r.out.reasonCode, 'mutation_canary_not_in_bound_object')
    assert.ok((r.counters.get('coding_prove.db_create_span.sealed') ?? 0) > 0, dumpDb(r))
  })
})
