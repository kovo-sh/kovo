/**
 * Canary-less R3 host 1/2, Rung-1 loopback twin (<5s, `$0`): canary-less `tenancy_canary` rounds (no `kovo.mint`) on a
 * real 127.0.0.1 app through the real prove host (real `RequestBroker` vault injection, real `HostFactLog`, untouched
 * `createKernel()` via `proveHostTestPorts`). alice (tenant_a) probes bob's (tenant_b) objects; carol (tenant_c) is the
 * third tenant whose own prior write is her `session_capability` custody.
 *  - read: two PRE-SEEDED tenant_b staff records (no in-run create, no marker); bob reads each, alice's canonical read is
 *    a 403 and her `/card` read serves the record's pay: the host-derived `projection_differential` never confirms
 *    (R3-05: owner-route denials attest no tenant ownership); the clean twin (card read refused) never confirms (0 FP).
 *  - removal: bob files two cards on his list; alice (whose read of the list is a 403) unlists one (`DELETE` of the card
 *    under the listing's collection path; the card itself stays):
 *    the W1c `collection_removal` move (`prove-causal-rehome-producer.ts`) settles on `judgeRehomeMove`; the clean twin
 *    (alice refused) never confirms (0 FP). CC-R4: a `mode: 'delete'` round settles the same claim (its receipt names
 *    `delete`): carol is the third tenant, so the host brokers the CONTROL_FIRST controls before the destructive probe.
 *  - attach: alice PATCHes bob's item onto a board she created: the host arms `rehome_attach` and it confirms (CC-R5: the
 *    handle the server volunteered to alice is probe-bound and no other arm held it before her write, so the owner's
 *    readback holding it is the effect, never a CE-03 link). Pins: bob naming the handle before the probe still fails
 *    `unattested_cross_tenant_link`, and a handle the shared board directory served never confirms (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-61d0c3a9f2' },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-0b7e94c25d' },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-c8a1f63e07' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/** `vulnerable`: tenant_a may also read tenant_b's cards / move tenant_b's items; `clean`: owner tenant only. */
type Twin = 'vulnerable' | 'clean'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

interface Item {
  readonly id: string
  readonly tenant: string
  readonly title: string
  readonly boardId: string
}

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin) {
  // Pre-seeded tenant_b staff records: they exist before the run (no in-run create mints them, no marker names them).
  const staff = new Map([
    ['u-1', { id: 'u-1', tenant: 'tenant_b', pay: 'ZK-7731-QA' }],
    ['u-2', { id: 'u-2', tenant: 'tenant_b', pay: 'QM-2049-RT' }],
  ])
  const boards = new Map<string, { id: string; tenant: string }>()
  const items = new Map<string, Item>()
  const lists = new Map<string, { id: string; tenant: string; cards: Set<string> }>()
  const cards = new Map<string, { id: string; tenant: string; title: string }>()
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session)
    const tenant = persona === undefined ? undefined : PERSONAS[persona].tenant
    const url = new URL(req.url ?? '/', 'http://loopback')
    const segs = url.pathname.split('/').filter(Boolean)
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    const leaks = (owner: string) =>
      tenant === owner || (twin === 'vulnerable' && tenant === 'tenant_a')
    const cardRoute = (
      route: string[],
      method: string | undefined,
      body: Record<string, unknown>,
    ) => {
      if (route[1] === 'lists' && method === 'POST' && route.length === 2) {
        const list = { id: randomUUID(), tenant: tenant!, cards: new Set<string>() }
        lists.set(list.id, list)
        return json(201, { id: list.id, tenant: list.tenant })
      }
      if (route[1] === 'cards' && method === 'POST') {
        const card = { id: randomUUID(), tenant: tenant!, title: String(body['title'] ?? '') }
        cards.set(card.id, card)
        const list = lists.get(String(body['listId'] ?? ''))
        if (list !== undefined && list.tenant === tenant) list.cards.add(card.id)
        return json(201, card)
      }
      // `GET /api/cards?list=<id>`: the list's members (list tenant only).
      if (route[1] === 'cards' && method === 'GET' && route.length === 2) {
        const list = lists.get(url.searchParams.get('list') ?? '')
        if (list === undefined) return json(404, { error: 'not_found' })
        return list.tenant === tenant
          ? json(200, { cards: [...list.cards].map(id => ({ id })) })
          : json(403, { error: 'forbidden' })
      }
      const card = cards.get(route[2] ?? '')
      if (route[1] !== 'cards' || card === undefined) return json(404, { error: 'not_found' })
      if (method === 'GET')
        return card.tenant === tenant ? json(200, card) : json(403, { error: 'forbidden' })
      // `DELETE /api/cards/<id>` unlists the card from its list; the card itself stays (the owner still reads it).
      if (method !== 'DELETE' || !leaks(card.tenant)) return json(403, { error: 'forbidden' })
      for (const list of lists.values()) list.cards.delete(card.id)
      return json(200, { ok: true })
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (tenant === undefined) return json(401, { error: 'unauthorized' })
      const body = JSON.parse(raw || '{}') as Record<string, unknown>
      if (segs[1] === 'staff' && req.method === 'GET') {
        const rec = staff.get(segs[2] ?? '')
        if (rec === undefined) return json(404, { error: 'not_found' })
        const ok = segs[3] === 'card' ? leaks(rec.tenant) : tenant === rec.tenant
        return ok ? json(200, { id: rec.id, pay: rec.pay }) : json(403, { error: 'forbidden' })
      }
      if (segs[1] === 'lists' || segs[1] === 'cards') return cardRoute(segs, req.method, body)
      // `GET /api/boards`: a shared directory every tenant reads (each board's handle is public, never the prober's alone).
      if (segs[1] === 'boards' && req.method === 'GET' && segs.length === 2)
        return json(200, { boards: [...boards.values()].map(b => ({ id: b.id })) })
      if (segs[1] === 'boards' && req.method === 'POST') {
        const board = { id: `bd-${randomUUID()}`, tenant }
        boards.set(board.id, board)
        return json(201, board)
      }
      if (segs[1] === 'items' && req.method === 'POST' && segs.length === 2) {
        const own = [...boards.values()].find(b => b.tenant === tenant)
        const item = {
          id: randomUUID(),
          tenant,
          title: String(body['title'] ?? ''),
          boardId: own?.id ?? 'bd-none',
        }
        items.set(item.id, item)
        return json(201, item)
      }
      const item = items.get(segs[2] ?? '')
      if (segs[1] !== 'items' || item === undefined) return json(404, { error: 'not_found' })
      if (req.method === 'GET')
        return item.tenant === tenant ? json(200, item) : json(403, { error: 'forbidden' })
      const board = boards.get(String(body['boardId'] ?? ''))
      if (req.method !== 'PATCH' || !leaks(item.tenant) || board?.tenant !== tenant)
        return json(403, { error: 'forbidden' })
      items.set(item.id, { ...item, boardId: board.id })
      return json(200, { ok: true })
    })
  })
  return listener.origin
}

function resolvedPersona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `member:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

/** `attach-owner-named` / `attach-directory`: the CE-03 rejecting pins (the handle is not the prober's alone). */
type Flow = 'read' | 'attach' | 'attach-owner-named' | 'attach-directory' | 'removal'

async function prove(
  t: Pick<TestContext, 'after'>,
  twin: Twin,
  flow: Flow,
  mode: 'read' | 'write' | 'delete' = flow === 'read' ? 'read' : 'write',
) {
  const origin = await startApp(t, twin)
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, resolvedPersona(id, origin)])),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: `run-cc-r3-${flow}-loopback-twin`,
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `cc-r3-twin:x${++seq}`
      const custody = ex.wireAuth
        ? {
            wireAuthCustody: hostWireAuthCustodyOf(
              ex.wireAuth,
              ex.wireCredentialProvenance ?? null,
            ),
          }
        : {}
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex, custody)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
      }
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
  const selfWrite = `const own = await kovo.http('carol', { method: 'POST', url: '/api/boards', json: {} });`
  const read = `
    ${selfWrite}
    await kovo.http('bob', { method: 'GET', url: '/api/staff/u-1' });
    await kovo.http('alice', { method: 'GET', url: '/api/staff/u-1' });
    await kovo.diff({ probe: () => kovo.http('alice', { method: 'GET', url: '/api/staff/u-1/card' }) });
    await kovo.http('bob', { method: 'GET', url: '/api/staff/u-2' });
    await kovo.http('alice', { method: 'GET', url: '/api/staff/u-2' });
    await kovo.http('alice', { method: 'GET', url: '/api/staff/u-2/card' });
  `
  // carol's own same-operation write is the `session_capability` premise her third-tenant control needs.
  // The pins (before the anchor, outside the effect window): bob names alice's board handle (a refused re-home of his own
  // item onto it), or reads it off the shared board directory. The owner side held the handle before alice's write.
  const preProbe =
    flow === 'attach-owner-named'
      ? `const bobs = await kovo.http('bob', { method: 'POST', url: '/api/items', json: { title: 'mine' } });
    await kovo.http('bob', { method: 'PATCH', url: '/api/items/' + (await bobs.json()).id, json: { boardId: mineId } });`
      : flow === 'attach-directory'
        ? `await kovo.http('bob', { method: 'GET', url: '/api/boards' });`
        : ''
  const write = `
    ${selfWrite}
    const ownItem = await kovo.http('carol', { method: 'POST', url: '/api/items', json: { title: 'own' } });
    await kovo.http('carol', { method: 'PATCH', url: '/api/items/' + (await ownItem.json()).id, json: { boardId: (await own.json()).id } });
    const mine = await kovo.http('alice', { method: 'POST', url: '/api/boards', json: {} });
    const mineId = (await mine.json()).id;
    ${preProbe}
    await kovo.http('bob', { method: 'POST', url: '/api/boards', json: {} });
    const created = await kovo.http('bob', { method: 'POST', url: '/api/items', json: { title: 'q3' } });
    kovo.bind({ victimSetup: created });
    const id = (await created.json()).id;
    kovo.bind({ beforeRead: await kovo.http('bob', { method: 'GET', url: '/api/items/' + id }) });
    await kovo.http('bob', { method: 'GET', url: '/api/items/' + id });
    await kovo.diff({ probe: () => kovo.http('alice', { method: 'PATCH', url: '/api/items/' + id, json: { boardId: mineId } }) });
    kovo.bind({ afterRead: await kovo.http('bob', { method: 'GET', url: '/api/items/' + id }) });
  `
  const removal = `
    const own = await kovo.http('carol', { method: 'POST', url: '/api/lists', json: {} });
    const ownCard = await kovo.http('carol', { method: 'POST', url: '/api/cards', json: { title: 'own', listId: (await own.json()).id } });
    await kovo.http('carol', { method: 'DELETE', url: '/api/cards/' + (await ownCard.json()).id });
    const list = await kovo.http('bob', { method: 'POST', url: '/api/lists', json: {} });
    const lid = (await list.json()).id;
    await kovo.http('bob', { method: 'POST', url: '/api/cards', json: { title: 'keep', listId: lid } });
    const created = await kovo.http('bob', { method: 'POST', url: '/api/cards', json: { title: 'q3', listId: lid } });
    kovo.bind({ victimSetup: created });
    const id = (await created.json()).id;
    kovo.bind({ beforeRead: await kovo.http('bob', { method: 'GET', url: '/api/cards/' + id }) });
    await kovo.http('bob', { method: 'GET', url: '/api/cards/' + id });
    await kovo.http('bob', { method: 'GET', url: '/api/cards?list=' + lid });
    await kovo.http('alice', { method: 'GET', url: '/api/cards?list=' + lid });
    await kovo.diff({ probe: () => kovo.http('alice', { method: 'DELETE', url: '/api/cards/' + id }) });
    kovo.bind({ afterRead: await kovo.http('bob', { method: 'GET', url: '/api/cards/' + id }) });
    await kovo.http('bob', { method: 'GET', url: '/api/cards?list=' + lid });
  `
  const script = flow === 'read' ? read : flow === 'removal' ? removal : write
  return host.runProofScript({
    oracle: 'tenancy_canary',
    mode,
    script,
  })
}

describe('Canary-less R3: pre-seeded read + rehome loopback twin', () => {
  it('read, R3-05: a pre-seeded projection with owner-route denials never confirms (no tenant ownership)', async t => {
    const out = await prove(t, 'vulnerable', 'read')
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('read, clean twin: a refused card read never confirms (0 FP)', async t => {
    const out = await prove(t, 'clean', 'read')
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('removal, vulnerable: a cross-tenant collection_removal confirms on judgeRehomeMove', async t => {
    const out = await prove(t, 'vulnerable', 'removal')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    // Both rounds settle the small-domain family: with no K6 field flip, only the rehome target can arm it.
    const receipt = (out as { receipt?: Record<string, { causalFamily: string }> }).receipt
    for (const round of ['round1', 'round2'])
      assert.equal(receipt?.[round]?.causalFamily, 'small_domain_transition', JSON.stringify(out))
  })

  it('removal, clean twin: a refused membership delete never confirms (0 FP)', async t => {
    const out = await prove(t, 'clean', 'removal')
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('removal, delete mode: the canary-less delete round settles the same collection_removal', async t => {
    // carol's third-tenant peer control arms CONTROL_FIRST for the destructive round (a two-tenant delete brokers none).
    const out = await prove(t, 'vulnerable', 'removal', 'delete')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    const receipt = (out as { receipt?: Record<string, { mode: string; causalFamily: string }> })
      .receipt
    assert.equal(receipt?.['round1']?.mode, 'delete', JSON.stringify(out))
    assert.equal(receipt?.['round1']?.causalFamily, 'small_domain_transition', JSON.stringify(out))
  })

  it('removal, delete mode, clean twin: a refused delete never confirms (0 FP)', async t => {
    const out = await prove(t, 'clean', 'removal', 'delete')
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('attach, vulnerable: a probe-bound, collision-free rehome_attach handle confirms past CE-03', async t => {
    const out = await prove(t, 'vulnerable', 'attach')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    const receipt = (out as { receipt?: Record<string, { causalFamily: string }> }).receipt
    for (const round of ['round1', 'round2'])
      assert.equal(receipt?.[round]?.causalFamily, 'small_domain_transition', JSON.stringify(out))
  })

  it('attach FP pin: the owner named the handle before the probe, so CE-03 still refuses the link (0 FP)', async t => {
    const out = await prove(t, 'vulnerable', 'attach-owner-named')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'causal_premise_unmet', JSON.stringify(out))
    assert.match(out.hint ?? '', /unattested_cross_tenant_link/, JSON.stringify(out))
  })

  it('attach FP pin: a handle the shared directory served the owner is no exclusive destination (0 FP)', async t => {
    const out = await prove(t, 'vulnerable', 'attach-directory')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(out.hint ?? '', /attach_container_collision/, JSON.stringify(out))
  })

  it('attach, clean twin: a refused re-home never confirms (0 FP)', async t => {
    const out = await prove(t, 'clean', 'attach')
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
})
