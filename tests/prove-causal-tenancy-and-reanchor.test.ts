/**
 * C93 SE-C93-06: post-probe tenancy causal arms (`completeTenancyCausalArms`) and the raw grant veto (a share of the
 * victim object rejects as `intervening_share_or_grant`; the host never re-creates or re-probes an object), over real
 * wire seams: loopback `node:http` notes fixture <- production `createSeamScanRuntime` spine (`CodingProveHost` ->
 * untouched tenancy kernel).
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { after, before, test, type TestContext } from 'node:test'

import { listenDisposable } from './helpers/disposable.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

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
 * PUT) / deletes any note; `clean`: only the owner tenant, or a tenant the note is shared with.
 */
async function notesFixture(t: TestContext, twin: Twin) {
  const notes = new Map<string, Note>()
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
        const id = String(++nextNote)
        const note = { id, tenant, content: String(body.content ?? '') }
        notes.set(note.id, { ...note, sharedWith: new Set() })
        return send(res, 201, note, { location: `/notes/${note.id}` })
      }
      const folderShare = /^\/folders\/(\d+)\/share$/.exec(url.pathname)
      if (method === 'POST' && folderShare)
        return send(res, 200, { folder: folderShare[1], with: body.with })
      const m = /^\/notes\/([\w-]+)(\/share)?$/.exec(url.pathname)
      const note = m ? notes.get(m[1]!) : undefined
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
  return { origin: listener.origin, creates: () => nextNote }
}

/** The notes fixture behind a production seam runtime cell on the file's shared host. */
async function harness(t: TestContext, twin: Twin) {
  const { origin, creates } = await notesFixture(t, twin)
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
    creates,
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

/** Explore round: the owner shares a folder with the prober's tenant (no note is ever touched). */
const EXPLORE_SHARE_FOLDER = `
  await kovo.http('owner', { method: 'POST', url: '/folders/9/share', json: { with: 'tenant-b' } });
`

/** Write claim: owner `beforeRead`, cross-tenant PATCH probe carrying the mutation canary, NO script `afterRead`. */
const WRITE_NO_AFTER_READ = `${CREATE}
  const id = (await created.json()).id;
  kovo.bind({ beforeRead: await kovo.http('owner', { method: 'GET', url: '/notes/' + id }) });
  const mutation = kovo.mint('mutationCanary');
  await kovo.diff({ probe: () => kovo.http('other', { method: 'PATCH', url: '/notes/' + id, json: { content: mutation } }) });
`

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

for (const [mode, script] of [
  ['read', SHARED_READ],
  ['write', objectProbe('PATCH', 'in_round')],
  ['delete', objectProbe('DELETE', 'in_round')],
] as const)
  test(`grant veto ${mode}: an in-round share of the victim rejects raw; the host never replays the owner create`, async t => {
    const h = await harness(t, 'vulnerable')
    const out = await h.prove(script, mode)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(h.creates(), 1, 'one round, one script-sent create')
  })

for (const [mode, script] of [
  ['read', PLAIN_READ],
  ['write', objectProbe('PATCH', 'none')],
  ['delete', objectProbe('DELETE', 'none')],
] as const)
  test(`grant veto ${mode}: a run-wide folder share keeps the unfiltered veto`, async t => {
    const h = await harness(t, 'vulnerable')
    const explore = await h.runtime.kernel.runExploreScript!({ script: EXPLORE_SHARE_FOLDER })
    assert.equal(explore.ok, true, JSON.stringify(explore))
    const out = await h.prove(script, mode)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(h.creates(), 1)
  })

test('afterRead arm: a write claim with no script afterRead gets the owner beforeRead replayed after the probe', async t => {
  const h = await harness(t, 'vulnerable')
  const out = await h.prove(WRITE_NO_AFTER_READ, 'write')
  assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  assert.ok(h.counter('coding_prove.after_read_replay.replayed') >= 1)
  assert.ok(h.counter('coding_prove.causal_arm.after_read_replay.sent') >= 1)
  // DJ-3: the replayed readback is re-read once more after it (the persistence witness `afterAgain`).
  assert.ok(h.counter('coding_prove.after_read_reread.replayed') >= 1)
})

test('afterRead arm clean twin: the denied cross-tenant write leaves the replayed owner read unchanged -> rejected', async t => {
  const h = await harness(t, 'clean')
  const out = await h.prove(WRITE_NO_AFTER_READ, 'write')
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data')
  assert.ok(h.counter('coding_prove.after_read_replay.replayed') >= 1)
})

test('afterRead arm: a script-authored afterRead is reused, never re-sent', async t => {
  const h = await harness(t, 'vulnerable')
  const script = `${WRITE_NO_AFTER_READ}
    kovo.bind({ afterRead: await kovo.http('owner', { method: 'GET', url: '/notes/' + id }) });
  `
  const out = await h.prove(script, 'write')
  assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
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
