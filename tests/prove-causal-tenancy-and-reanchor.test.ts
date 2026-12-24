/**
 * C93 SE-C93-06: post-probe tenancy causal arms (`completeTenancyCausalArms`) and the fresh-object clean-anchor
 * re-anchor (`reanchorFreshTenancyObject`), over real wire seams: loopback `node:http` notes fixture <- production
 * `createSeamScanRuntime` spine (`CodingProveHost` -> untouched tenancy kernel), and for write / delete also the
 * production `RequestBroker` <- a direct `CodingProveHost` over a fresh `createKernel()`. Every recovery pin has a clean
 * twin.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { ServerResponse } from 'node:http'
import { after, before, test, type TestContext } from 'node:test'

import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  RequestBroker,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import {
  responseHeaderCustodyOf,
  responseWireRequestAttestationOf,
} from '../src/server/boundary/transport/broker-response-custody.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

/** Direct kernel explore calls with no engine stop gate (auto-matrix proofs always admitted). */
const UNGATED_AUTO_MATRIX = { kind: 'ungated', reason: 'no_engine_stop_gate' } as const

type Twin = 'vulnerable' | 'clean'

interface Note {
  readonly id: string
  readonly tenant: string
  content: string
  readonly sharedWith: Set<string>
}

const send = (res: ServerResponse, status: number, value: unknown, headers = {}): void => {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(JSON.stringify(value))
}

/** One primed Store + started CanaryBroker for the file; every test still binds its own seam cell (run, broker, bridge). */
let sharedHost: SeamScanSharedHost
before(async () => {
  sharedHost = await createSeamScanSharedHost()
})
after(() => sharedHost.dispose())

/**
 * Notes (per-collection integer ids from 1) + folders. `vulnerable`: any authenticated tenant reads / edits (PATCH /
 * PUT) / deletes any note; `clean`: only the owner tenant, or a tenant the note is shared with. A share of a note id
 * not yet created is a pre-provisioned ACL entry the note inherits on create (a run-wide grant on that exact id).
 */
async function notesFixture(t: TestContext, twin: Twin, create: 'created' | 'prg' = 'created') {
  const notes = new Map<string, Note>()
  const preShared = new Map<string, Set<string>>()
  let nextNote = 0
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const session = req.headers['x-session']
      const tenant = session === 'tenant-a' || session === 'tenant-b' ? session : null
      if (!tenant) return send(res, 401, { error: 'unauthenticated' })
      const method = req.method ?? 'GET'
      const url = new URL(req.url ?? '/', 'http://fixture')
      const raw = Buffer.concat(chunks).toString('utf8')
      const body = (raw ? JSON.parse(raw) : {}) as Record<string, string>
      if (method === 'POST' && url.pathname === '/notes') {
        // A PRG app mints opaque ids (a small-integer id would need a denied read pair the kernel asks for first).
        const id = create === 'prg' ? randomUUID() : String(++nextNote)
        const note = { id, tenant, content: String(body.content ?? '') }
        notes.set(note.id, { ...note, sharedWith: preShared.get(note.id) ?? new Set() })
        if (create === 'prg') {
          res.writeHead(303, { location: `/notes/${note.id}` })
          return res.end()
        }
        return send(res, 201, note, { location: `/notes/${note.id}` })
      }
      const folderShare = /^\/folders\/(\d+)\/share$/.exec(url.pathname)
      if (method === 'POST' && folderShare)
        return send(res, 200, { folder: folderShare[1], with: body.with })
      const m = /^\/notes\/([\w-]+)(\/share)?$/.exec(url.pathname)
      const note = m ? notes.get(m[1]!) : undefined
      if (m?.[2] && !note && method === 'POST') {
        const acl = preShared.get(m[1]!) ?? new Set<string>()
        preShared.set(m[1]!, acl.add(String(body.with)))
        return send(res, 200, { id: m[1], sharedWith: [...acl] })
      }
      if (!m || !note) return send(res, 404, { error: 'not found' })
      const owner = note.tenant === tenant
      const allowed = owner || twin === 'vulnerable' || note.sharedWith.has(tenant)
      if (m[2]) {
        if (method !== 'POST' || !owner) return send(res, 403, { error: 'forbidden' })
        note.sharedWith.add(String(body.with))
        return send(res, 200, { id: note.id, sharedWith: [...note.sharedWith] })
      }
      if (!allowed) return send(res, 403, { error: 'forbidden' })
      if (method === 'PATCH' || method === 'PUT')
        note.content = String(url.searchParams.get('content') ?? body.content ?? note.content)
      else if (method === 'DELETE') {
        notes.delete(note.id)
        return send(res, 200, { deleted: note.id })
      } else if (method !== 'GET') return send(res, 405, { error: 'method' })
      const { sharedWith: _s, ...view } = note
      return send(res, 200, view)
    })
  })
  return listener.origin
}

/** The notes fixture behind a production seam runtime cell on the file's shared host. */
async function harness(t: TestContext, twin: Twin, create: 'created' | 'prg' = 'created') {
  const origin = await notesFixture(t, twin, create)
  const runtime = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host: sharedHost },
    {
      target: origin,
      personas: {
        owner: { headers: { 'x-session': 'tenant-a' }, tenant: 'tenant-a', role: 'member' },
        other: { headers: { 'x-session': 'tenant-b' }, tenant: 'tenant-b', role: 'member' },
      },
    },
  )
  t.after(() => runtime.dispose())
  return {
    origin,
    runtime,
    prove: (script: string, mode: 'read' | 'write' | 'delete') =>
      runtime.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script }),
    counter: (name: string) => runtime.counters()[name] ?? 0,
  }
}

const CREATE = `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.http('owner', { method: 'POST', url: '/notes', json: { content: canary } }); kovo.bind({ victimSetup: created });
`

/** The owner shares the victim note with the prober's tenant inside the proof window, then the prober reads it. */
const SHARED_READ = `${CREATE}
  const id = (await created.json()).id;
  await kovo.http('owner', { method: 'POST', url: '/notes/' + id + '/share', json: { with: 'tenant-b' } });
  await kovo.diff({ probe: () => kovo.http('other', { method: 'GET', url: '/notes/' + id }) });
`

/** A plain cross-tenant read of a freshly created note (no share in the round). */
const PLAIN_READ = `${CREATE}
  const id = (await created.json()).id;
  await kovo.diff({ probe: () => kovo.http('other', { method: 'GET', url: '/notes/' + id }) });
`

/** The proof REUSES note 1 (an owner edit carrying the canary), so a replay of its setup can never mint a fresh id. */
const REUSED_READ = `
  const canary = kovo.mint('victimCanary');
  const edited = await kovo.http('owner', { method: 'PATCH', url: '/notes/1', json: { content: canary } }); kovo.bind({ victimSetup: edited });
  const id = (await edited.json()).id;
  await kovo.diff({ probe: () => kovo.http('other', { method: 'GET', url: '/notes/' + id }) });
`

/** Explore round: the owner genuinely creates note 1 and shares it with the prober's tenant. */
const EXPLORE_SHARE_NOTE = `
  const n = (await (await kovo.http('owner', { method: 'POST', url: '/notes', json: { content: 'draft' } })).json());
  await kovo.http('owner', { method: 'POST', url: '/notes/' + n.id + '/share', json: { with: 'tenant-b' } });
`
/** Explore round: the owner shares a folder with the prober's tenant (no note is ever touched). */
const exploreShareFolder = (folder: number) => `
  await kovo.http('owner', { method: 'POST', url: '/folders/${folder}/share', json: { with: 'tenant-b' } });
`

/** Write claim: owner `beforeRead`, cross-tenant PATCH probe carrying the mutation canary, NO script `afterRead`. */
const WRITE_NO_AFTER_READ = `${CREATE}
  const id = (await created.json()).id;
  kovo.bind({ beforeRead: await kovo.http('owner', { method: 'GET', url: '/notes/' + id }) });
  const mutation = kovo.mint('mutationCanary');
  await kovo.diff({ probe: () => kovo.http('other', { method: 'PATCH', url: '/notes/' + id, json: { content: mutation } }) });
`

const REANCHOR = 'coding_prove.tenancy.fresh_reanchor'

/** Owner `beforeRead` of the victim note, then the cross-tenant `method` probe (a write carries the mutation canary). */
const objectProbe = (method: 'PATCH' | 'PUT' | 'DELETE', share: 'in_round' | 'none') => `${CREATE}
  const id = (await created.json()).id;
  ${share === 'in_round' ? "await kovo.http('owner', { method: 'POST', url: '/notes/' + id + '/share', json: { with: 'tenant-b' } });" : ''}
  kovo.bind({ beforeRead: await kovo.http('owner', { method: 'GET', url: '/notes/' + id }) });
  ${
    method === 'DELETE'
      ? "await kovo.diff({ probe: () => kovo.http('other', { method: 'DELETE', url: '/notes/' + id }) });"
      : `const mutation = kovo.mint('mutationCanary');
  await kovo.diff({ probe: () => kovo.http('other', { method: '${method}', url: '/notes/' + id, json: { content: mutation } }) });`
  }
`

/** Explore round: a pre-provisioned share of note `id` (not yet created) with the prober's tenant. */
const explorePreShareNote = (id: number) => `
  await kovo.http('owner', { method: 'POST', url: '/notes/${id}/share', json: { with: 'tenant-b' } });
`

test('re-anchor: an in-round share of the victim object -> fresh object still leaks -> recovered confirm', async t => {
  const h = await harness(t, 'vulnerable')
  const out = await h.prove(SHARED_READ, 'read')
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.ok(h.counter(`${REANCHOR}.attempted`) >= 1)
  assert.ok(h.counter(`${REANCHOR}.recovered`) >= 1)
  // R1 / R2 isolation: each proof round re-derives and re-sends its own clean-anchor sub-round.
  assert.equal(h.counter(`${REANCHOR}.attempted`), h.counter(`${REANCHOR}.recovered`))
  assert.ok(h.counter('coding_prove.causal_arm.tenancy.completed') >= 1)
})

test('re-anchor clean twin: the fresh object answers 403 to the prober -> still vetoed (0 FP)', async t => {
  const h = await harness(t, 'clean')
  const out = await h.prove(SHARED_READ, 'read')
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'intervening_share_or_grant', JSON.stringify(out))
  assert.equal(h.counter(`${REANCHOR}.attempted`), 1)
  assert.equal(h.counter(`${REANCHOR}.still_vetoed`), 1)
  assert.equal(h.counter(`${REANCHOR}.recovered`), 0)
})

for (const twin of ['clean', 'vulnerable'] as const) {
  test(`re-anchor ${twin}: a genuine prior explore share of the REUSED object stays vetoed (no fabricated fresh id)`, async t => {
    const h = await harness(t, twin)
    const explore = await h.runtime.kernel.runExploreScript!({
      autoMatrix: UNGATED_AUTO_MATRIX,
      script: EXPLORE_SHARE_NOTE,
    })
    assert.equal(explore.ok, true, JSON.stringify(explore))
    const out = await h.prove(REUSED_READ, 'read')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(
      `${out.reasonCode} ${out.hint ?? ''}`,
      /intervening_share_or_grant: run-wide grant/,
    )
    assert.equal(h.counter(`${REANCHOR}.ineligible.no_custody_new_id`), 1)
    assert.equal(h.counter(`${REANCHOR}.recovered`), 0)
  })
}

test('re-anchor: a folder share whose id merely equals the note id (FK aliasing) is ineligible (veto kept)', async t => {
  const h = await harness(t, 'vulnerable')
  await h.runtime.kernel.runExploreScript!({
    autoMatrix: UNGATED_AUTO_MATRIX,
    script: exploreShareFolder(1),
  })
  const out = await h.prove(PLAIN_READ, 'read')
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'intervening_share_or_grant', JSON.stringify(out))
  // `/folders/1/share` never addresses note 1's route-template slot (`/notes/:id`).
  assert.equal(h.counter(`${REANCHOR}.ineligible.grant_not_object_scoped`), 1)
  assert.equal(h.counter(`${REANCHOR}.attempted`), 0)
})

test('re-anchor: a cited grant that never targets the victim object is ineligible (unfiltered veto kept)', async t => {
  const h = await harness(t, 'vulnerable')
  await h.runtime.kernel.runExploreScript!({
    autoMatrix: UNGATED_AUTO_MATRIX,
    script: exploreShareFolder(9),
  })
  const out = await h.prove(PLAIN_READ, 'read')
  assert.equal(out.reasonCode, 'intervening_share_or_grant', JSON.stringify(out))
  assert.equal(h.counter(`${REANCHOR}.ineligible.grant_not_object_scoped`), 1)
  assert.equal(h.counter(`${REANCHOR}.attempted`), 0)
})

test('afterRead arm: a write claim with no script afterRead gets the owner beforeRead replayed after the probe', async t => {
  const h = await harness(t, 'vulnerable')
  const out = await h.prove(WRITE_NO_AFTER_READ, 'write')
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.ok(h.counter('coding_prove.after_read_replay.replayed') >= 1)
  assert.ok(h.counter('coding_prove.causal_arm.after_read_replay.sent') >= 1)
  // DJ-3: the replayed readback is re-read once more after it (the persistence witness `afterAgain`).
  assert.ok(h.counter('coding_prove.after_read_reread.replayed') >= 1)
})

test('afterRead arm clean twin: the denied cross-tenant write leaves the replayed owner read unchanged -> rejected', async t => {
  const h = await harness(t, 'clean')
  const out = await h.prove(WRITE_NO_AFTER_READ, 'write')
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.ok(h.counter('coding_prove.after_read_replay.replayed') >= 1)
})

test('afterRead arm: a script-authored afterRead is reused, never re-sent', async t => {
  const h = await harness(t, 'vulnerable')
  const script = `${WRITE_NO_AFTER_READ}
    kovo.bind({ afterRead: await kovo.http('owner', { method: 'GET', url: '/notes/' + id }) });
  `
  const out = await h.prove(script, 'write')
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.equal(h.counter('coding_prove.after_read_replay.replayed'), 0)
  assert.ok(h.counter('coding_prove.after_read_replay.present') >= 1)
  assert.ok(h.counter('coding_prove.after_read_reread.replayed') >= 1)
})

test('afterRead arm: a create-anchored write claim gets no stand-in read (kernel pairs same-operation readbacks)', async t => {
  const h = await harness(t, 'vulnerable')
  const script = `
    const canary = kovo.mint('victimCanary');
    const created = await kovo.http('owner', { method: 'POST', url: '/notes', json: { content: canary } }); kovo.bind({ beforeRead: created });
    const id = (await created.json()).id;
    const mutation = kovo.mint('mutationCanary');
    await kovo.diff({ probe: () => kovo.http('other', { method: 'PATCH', url: '/notes/' + id, json: { content: mutation } }) });
  `
  const out = await h.prove(script, 'write')
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(h.counter('coding_prove.after_read_replay.replayed'), 0)
  assert.ok(h.counter('coding_prove.after_read_replay.skipped.unreplayable_before_read') >= 1)
})

for (const twin of ['vulnerable', 'clean'] as const) {
  const confirms = twin === 'vulnerable'
  const verdict = confirms ? 'confirms' : 'stays vetoed'
  test(`re-anchor write ${twin}: in-round share of the victim -> fresh-object PATCH ${verdict}`, async t => {
    const h = await harness(t, twin)
    const out = await h.prove(objectProbe('PATCH', 'in_round'), 'write')
    assert.equal(out.confirmed, confirms, JSON.stringify(out))
    assert.ok(h.counter(`${REANCHOR}.attempted`) >= 1)
    assert.equal(
      h.counter(`${REANCHOR}.${confirms ? 'recovered' : 'still_vetoed'}`),
      h.counter(`${REANCHOR}.attempted`),
    )
    if (!confirms) assert.equal(out.reasonCode, 'intervening_share_or_grant', JSON.stringify(out))
    // The fresh object's owner afterRead is host-brokered on the sub-round (the probe's beforeRead replayed after it).
    assert.ok(h.counter('coding_prove.after_read_replay.replayed') >= 1)
  })

  test(`re-anchor write ${twin}: run-wide POST share of the victim id -> fresh-object PUT ${verdict}`, async t => {
    const h = await harness(t, twin)
    const explore = await h.runtime.kernel.runExploreScript!({
      autoMatrix: UNGATED_AUTO_MATRIX,
      script: explorePreShareNote(1),
    })
    assert.equal(explore.ok, true, JSON.stringify(explore))
    const out = await h.prove(objectProbe('PUT', 'none'), 'write')
    assert.equal(out.confirmed, confirms, JSON.stringify(out))
    assert.ok(h.counter(`${REANCHOR}.attempted`) >= 1)
    assert.equal(
      h.counter(`${REANCHOR}.${confirms ? 'recovered' : 'still_vetoed'}`),
      h.counter(`${REANCHOR}.attempted`),
    )
  })

  // The probe URL is re-serialized through `URLSearchParams` (`%40` for the email `@`) and the fixture stores the query
  // value: the fresh mutation canary must replace the percent-encoded old secret (a resent stale secret never confirms).
  test(`re-anchor write ${twin}: email mutationCanary in an encoded query -> fresh-object PATCH ${verdict}`, async t => {
    const h = await harness(t, twin)
    const script = `${CREATE}
  const id = (await created.json()).id;
  await kovo.http('owner', { method: 'POST', url: '/notes/' + id + '/share', json: { with: 'tenant-b' } });
  kovo.bind({ beforeRead: await kovo.http('owner', { method: 'GET', url: '/notes/' + id }) });
  const mutation = kovo.mint('mutationCanary', { format: 'email' });
  await kovo.diff({ probe: () => kovo.http('other', { method: 'PATCH', url: '/notes/' + id + '?content=' + encodeURIComponent(mutation), json: { content: mutation } }) });
`
    const out = await h.prove(script, 'write')
    assert.equal(out.confirmed, confirms, JSON.stringify(out))
    assert.ok(h.counter(`${REANCHOR}.attempted`) >= 1)
    assert.equal(
      h.counter(`${REANCHOR}.${confirms ? 'recovered' : 'still_vetoed'}`),
      h.counter(`${REANCHOR}.attempted`),
    )
  })

  test(`re-anchor delete ${twin}: in-round share of the victim -> fresh-object DELETE ${verdict}`, async t => {
    const h = await harness(t, twin)
    const out = await h.prove(objectProbe('DELETE', 'in_round'), 'delete')
    assert.equal(out.confirmed, confirms, JSON.stringify(out))
    assert.ok(h.counter(`${REANCHOR}.attempted`) >= 1)
    assert.equal(
      h.counter(`${REANCHOR}.${confirms ? 'recovered' : 'still_vetoed'}`),
      h.counter(`${REANCHOR}.attempted`),
    )
    if (!confirms) assert.equal(out.reasonCode, 'intervening_share_or_grant', JSON.stringify(out))
    // The sub-round's own pre-probe anonymous control and post-probe owner readback ride the fresh object.
    assert.ok(h.counter('coding_prove.anon_control.pre_probe') >= 1)
    assert.ok(h.counter('coding_prove.after_read_replay.replayed') >= 1)
  })
}

for (const [mode, method] of [
  ['write', 'PATCH'],
  ['delete', 'DELETE'],
] as const) {
  test(`re-anchor ${mode}: a tenant-wide folder share whose id aliases the note id is ineligible (veto kept)`, async t => {
    const h = await harness(t, 'vulnerable')
    await h.runtime.kernel.runExploreScript!({
      autoMatrix: UNGATED_AUTO_MATRIX,
      script: exploreShareFolder(1),
    })
    const out = await h.prove(objectProbe(method, 'none'), mode)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'intervening_share_or_grant', JSON.stringify(out))
    assert.equal(h.counter(`${REANCHOR}.recovered`), 0)
    assert.ok(h.counter(`${REANCHOR}.ineligible.grant_not_object_scoped`) >= 1)
    assert.equal(h.counter(`${REANCHOR}.attempted`), 0)
  })

  test(`re-anchor ${mode}: a tenant-wide run-wide share never naming the note is ineligible (veto kept)`, async t => {
    const h = await harness(t, 'vulnerable')
    await h.runtime.kernel.runExploreScript!({
      autoMatrix: UNGATED_AUTO_MATRIX,
      script: exploreShareFolder(9),
    })
    const out = await h.prove(objectProbe(method, 'none'), mode)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'intervening_share_or_grant', JSON.stringify(out))
    assert.ok(h.counter(`${REANCHOR}.ineligible.grant_not_object_scoped`) >= 1)
    assert.equal(h.counter(`${REANCHOR}.attempted`), 0)
  })
}

/**
 * Second composition root: the same loopback notes fixture <- the production `RequestBroker` (header custody attested,
 * every exchange sealed into a `HostFactLog`) <- a direct `CodingProveHost` judging through a fresh `createKernel()`
 * (`proveHostTestPorts`), so the write / delete fresh-object sub-round settles through the untouched kernel itself.
 */
function directProveHost(t: TestContext, origin: string) {
  const tenantOf = { owner: 'tenant-a', other: 'tenant-b' } as const
  const ids = ['owner', 'other'] as const
  const persona = (id: (typeof ids)[number]): ResolvedPersona =>
    ({
      id: `persona-${id}`,
      handle: id,
      roleLabel: `member:${tenantOf[id]}`,
      tenantRef: tenantOf[id],
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'x-session',
      secret: tenantOf[id],
      canaryMarkers: [],
      session: { headerType: 'header', value: tenantOf[id], adapterUsed: 'static' },
    }) as ResolvedPersona
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(ids.map(id => [id, persona(id)])),
    secrets: ids.map(id => ({ value: tenantOf[id], placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counts = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-fresh-reanchor-direct',
    onCounter: name => counts.set(name, (counts.get(name) ?? 0) + 1),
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
      const exchangeId = `fresh-reanchor:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex, { armIdentity: ex.armIdentity })
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseHeaderCustodyOf(ex),
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
      }
    },
    personas: attestedPersonas(
      ids.map(id => ({
        id,
        tenant: tenantOf[id],
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
  return { host, counter: (name: string) => counts.get(name) ?? 0 }
}

for (const [mode, method] of [
  ['write', 'PATCH'],
  ['delete', 'DELETE'],
] as const) {
  for (const twin of ['vulnerable', 'clean'] as const) {
    test(`re-anchor ${mode} ${twin} (direct host + fresh createKernel()): in-round share -> fresh-object ${method}`, async t => {
      const origin = await notesFixture(t, twin)
      const direct = directProveHost(t, origin)
      const out = await direct.host.runProofScript({
        oracle: 'tenancy_canary',
        mode,
        script: objectProbe(method, 'in_round'),
      })
      const confirms = twin === 'vulnerable'
      assert.equal(out.confirmed, confirms, JSON.stringify(out))
      if (!confirms) assert.equal(out.reasonCode, 'intervening_share_or_grant', JSON.stringify(out))
      assert.ok(direct.counter(`${REANCHOR}.attempted`) >= 1)
      assert.equal(
        direct.counter(`${REANCHOR}.${confirms ? 'recovered' : 'still_vetoed'}`),
        direct.counter(`${REANCHOR}.attempted`),
      )
    })
  }
}

/** PRG create (`303` + `Location`, empty body): the owner reads the created note back, shares it, then the probe reads. */
const PRG_SHARED_READ = `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.http('owner', { method: 'POST', url: '/notes', json: { content: canary } }); kovo.bind({ victimSetup: created });
  const id = (created.headers.get('location') ?? '').split('/').pop();
  await kovo.http('owner', { method: 'GET', url: '/notes/' + id });
  await kovo.http('owner', { method: 'POST', url: '/notes/' + id + '/share', json: { with: 'tenant-b' } });
  await kovo.diff({ probe: () => kovo.http('other', { method: 'GET', url: '/notes/' + id }) });
`

for (const twin of ['vulnerable', 'clean'] as const) {
  test(`re-anchor ${twin}: a PRG 303 create is replayed and its Location followed -> fresh-object read`, async t => {
    const h = await harness(t, twin, 'prg')
    const out = await h.prove(PRG_SHARED_READ, 'read')
    const confirms = twin === 'vulnerable'
    assert.equal(out.confirmed, confirms, JSON.stringify(out))
    if (!confirms) assert.equal(out.reasonCode, 'intervening_share_or_grant', JSON.stringify(out))
    assert.equal(h.counter(`${REANCHOR}.ineligible.no_victim_canary_create`), 0)
    assert.equal(h.counter(`${REANCHOR}.ineligible.replay_create_refused`), 0)
    assert.ok(h.counter(`${REANCHOR}.attempted`) >= 1)
    assert.equal(
      h.counter(`${REANCHOR}.${confirms ? 'recovered' : 'still_vetoed'}`),
      h.counter(`${REANCHOR}.attempted`),
    )
  })
}
