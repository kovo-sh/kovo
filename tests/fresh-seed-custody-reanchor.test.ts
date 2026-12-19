/**
 * EP-W0 M6 (`ep-w0-fresh-seed-custody`): host-internal `FreshSeedBirth` custody on `kovo.seed` creates, consumed by the
 * fresh-object clean-anchor re-anchor (`reanchorFreshTenancyObject`).
 *
 * - Rung 1 (`kovoSeedApi` over fake deps): only owner read 1 is tagged `beforeRead`; a Location-less JSON create
 *   records a `fresh_json_leaf` birth at the response position alone (no key-name guessing); a value an earlier round
 *   exchange already carried is never a fresh birth.
 * - Rung 2 (loopback `node:http` items fixture <- production `createSeamScanRuntime` spine <- untouched kernel):
 *   a Location-less `200 {"id": n}` create re-anchors cleanly from its birth (vulnerable recovers, clean twin stays
 *   vetoed; the kernel's own object binding still reads id-shaped keys, so the key-agnostic birth is pinned at rung 1);
 *   a multi-pointer create whose pointers disagree on replay fails closed; a short parent / FK id on another
 *   collection or a bare `"page": 1` scalar never makes a grant object-scoped; an owner grant between the create and
 *   the second owner read stays in the window and still vetoes the clean twin (0 FP).
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'

import { citationOf } from '../src/server/kernel/support/kernel-citations.ts'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import {
  reanchorFreshTenancyObject,
  recordFreshSeedBirth,
  type FreshReanchorClaim,
} from '../src/server/verify/coding-prove/prove-fresh-object-reanchor.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

import {
  recordScopedExchange,
  scopedExchangeRole,
  type ChoreographyDeps,
} from '../src/server/verify/coding-prove/prove-bracket.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { FreshSeedBirth } from '../src/server/verify/coding-prove/prove-fresh-seed-birth.ts'
import { kovoSeedApi } from '../src/server/verify/coding-prove/prove-role-builder.ts'
import {
  realmCallValue,
  unboxRealmValue,
} from '../src/server/verify/coding-prove/vm-rejection-scope.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const PLAIN = 'kovo_seed_plain'

/** `kovoSeedApi` over fake deps: the create answers `createBody`; every owner read echoes the canary. */
async function seedOnce(createBody: string, earlier: readonly RecordedProveExchange[] = []) {
  const births: FreshSeedBirth[] = []
  const readRoles: (string | null)[] = []
  let seq = earlier.length
  const http = async (...args: unknown[]) => {
    const [persona, req] = args as [string, { method?: string; url?: string; body?: string }]
    const isRead = (req.method ?? 'GET') === 'GET'
    if (isRead) readRoles.push(scopedExchangeRole())
    const ex = {
      exchangeId: `ex-${++seq}`,
      seq,
      path: req.url,
      pathAndQuery: req.url,
      status: 200,
      requestHeaders: {},
      requestBody: req.body,
      responseBody: isRead ? `{"name":"${PLAIN}"}` : createBody,
      actorPersona: persona,
      usedHandles: req.body?.includes('h-victim') ? ['h-victim'] : [],
    } as unknown as RecordedProveExchange
    recordScopedExchange(ex)
    return Object.freeze({ status: 200 })
  }
  const deps: ChoreographyDeps = {
    gate: op => op(),
    callScript: async (fn, args) =>
      realmCallValue({ ok: true, value: await fn(...args.map(unboxRealmValue)) }),
    mintCanary: () => 'h-victim',
    http,
    onCounter: undefined,
  }
  const res = await kovoSeedApi({
    ...deps,
    plaintextOf: () => PLAIN,
    dispatchPersona: p => p,
    roundExchanges: () => earlier,
    recordBirth: b => births.push(b),
  })('owner', {
    create: (canary: string) => http('owner', { method: 'POST', url: '/items', body: canary }),
    url: () => '/items/42',
  })
  return { res, births, readRoles }
}

describe('kovo.seed FreshSeedBirth custody (rung 1)', () => {
  it('tags ONLY owner read 1 beforeRead and records a Location-less fresh JSON leaf birth', async () => {
    const { res, births, readRoles } = await seedOnce('{"customKey":42,"name":"x"}')
    assert.equal(res.id, '42')
    assert.deepEqual(readRoles, ['beforeRead', null])
    assert.deepEqual(births, [
      {
        createExchangeId: 'ex-1',
        mintedId: '42',
        locator: { kind: 'fresh_json_leaf', pointer: '/customKey' },
      },
    ])
  })

  it('several fresh pointers holding the id record ONE birth (replay agreement is the re-anchor check)', async () => {
    const { births } = await seedOnce('{"meta":{"ref":42},"customKey":42}')
    assert.deepEqual(births[0]?.locator, { kind: 'fresh_json_leaf', pointer: '/meta/ref' })
  })

  it('a value an earlier round exchange already carried (e.g. "page": 42) is never a fresh birth', async () => {
    const earlier = {
      exchangeId: 'ex-0',
      seq: 0,
      path: '/reports',
      pathAndQuery: '/reports',
      requestHeaders: {},
    }
    const prior = { ...earlier, responseBody: '{"page":42}' } as unknown as RecordedProveExchange
    const { births } = await seedOnce('{"customKey":42}', [prior])
    assert.deepEqual(births, [])
  })

  it('a create whose response never names the id records no birth', async () => {
    const { births } = await seedOnce('{"ok":true}')
    assert.deepEqual(births, [])
  })
})

const ORIGIN = 'https://app.example.test'
const VICTIM_PLAIN = 'kovo_tc_victim'

const roundExchange = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  path: string,
  over: Partial<RecordedProveExchange> = {},
): RecordedProveExchange =>
  ({
    exchangeId,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: {},
    requestHeaders: {},
    requestBody: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{}',
    actorPersona,
    actorTenant: actorPersona === 'owner' ? 't-a' : 't-b',
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
    ...over,
  }) as RecordedProveExchange

const SEED_CREATE = roundExchange('ex-create', 1, 'owner', '/items', {
  method: 'POST',
  requestBody: `{"name":"${VICTIM_PLAIN}"}`,
  responseBody: `{"id":1,"name":"${VICTIM_PLAIN}"}`,
  usedHandles: ['h-victim'],
})
const OWNER_READ = roundExchange('ex-read', 2, 'owner', '/items/1')

/**
 * A rejected read claim cited a run-wide grant fact; `probePath` never addressing item 1 makes an ELIGIBLE grant stop
 * at `probe_not_object_addressed` (no hop sent), so the grant check's verdict is read off the ineligible reason.
 */
async function citedGrantVerdict(grant: Partial<HostExchangeFact>, probePath: string) {
  const counters: string[] = []
  const fact = {
    method: 'GET',
    pathAndQuery: '/',
    rawRequestBody: null,
    rawResponseBody: null,
    ...grant,
  }
  const core = {
    onCounter: (n: string) => counters.push(n),
    evidence: {
      kind: 'recorded',
      factLog: { getExchange: (id: string) => (id === 'fact-grant' ? fact : undefined) },
    },
  } as unknown as ProveHostCore
  const probe = roundExchange('ex-probe', 3, 'attacker', probePath)
  const state = {
    exchanges: [SEED_CREATE, OWNER_READ, probe],
    canaries: [],
    seq: 4,
    bindings: newProveRoundBindings({}),
  } as unknown as RoundState
  const birth = { kind: 'fresh_json_leaf', pointer: '/id' } as const
  recordFreshSeedBirth(
    state,
    { createExchangeId: 'ex-create', mintedId: '1', locator: birth },
    core.onCounter,
  )
  const claim: FreshReanchorClaim = {
    mode: 'read',
    probe,
    victimMint: {
      handle: 'h-victim',
      kind: 'victimCanary',
      plaintext: VICTIM_PLAIN,
      mintedInExchangeId: 'ex-create',
    },
    victimSetup: SEED_CREATE,
    beforeRead: OWNER_READ,
    mutationMint: undefined,
    citations: citationOf('grant', 'fact-grant', 'run_wide'),
  }
  const outcome = await reanchorFreshTenancyObject(
    core,
    state,
    claim,
    { kind: 'enabled', usedPlaintexts: new Set() },
    () => assert.fail('no sub-round settles'),
  )
  assert.equal(state.exchanges.length, 3, 'no hop is sent')
  assert.ok(counters.includes('coding_prove.fresh_seed.birth_recorded'))
  return outcome
}

describe('re-anchor grant eligibility: route-template slot + birth pointer key path (rung 1)', () => {
  const ineligible = (reason: string) => ({ kind: 'ineligible', reason })
  const OFF_TARGET = '/items/other'
  const cases: readonly [string, Partial<HostExchangeFact>, string][] = [
    [
      'an owner share of /items/1 (same slot)',
      { method: 'POST', pathAndQuery: '/items/1/share' },
      'probe_not_object_addressed',
    ],
    [
      'a parent / FK id on /clients/1/documents',
      { method: 'POST', pathAndQuery: '/clients/1/documents' },
      'grant_not_object_scoped',
    ],
    [
      'the same id under another parent (/archive/items/1)',
      { method: 'POST', pathAndQuery: '/archive/items/1' },
      'grant_not_object_scoped',
    ],
    [
      'a query value ?client=1',
      { method: 'POST', pathAndQuery: '/items/export?client=1' },
      'grant_not_object_scoped',
    ],
    [
      'a request body scalar {"clientId":1}',
      { method: 'POST', pathAndQuery: '/shares', rawRequestBody: '{"clientId":1}' },
      'grant_not_object_scoped',
    ],
    [
      'a GET listing naming 1 at the birth pointer key path',
      { pathAndQuery: '/index', rawResponseBody: '{"rows":[{"id":1}]}' },
      'probe_not_object_addressed',
    ],
    [
      'a GET naming a bare "page": 1',
      { pathAndQuery: '/stats', rawResponseBody: '{"page":1,"total":0}' },
      'grant_not_object_scoped',
    ],
    [
      'a GET naming 1 under another key path ("owner": {"rank": 1})',
      { pathAndQuery: '/me', rawResponseBody: '{"owner":{"rank":1}}' },
      'grant_not_object_scoped',
    ],
  ]
  for (const [name, grant, reason] of cases) {
    it(`${name} -> ${reason}`, async () => {
      assert.deepEqual(await citedGrantVerdict(grant, OFF_TARGET), ineligible(reason))
    })
  }
})

type Twin = 'vulnerable' | 'clean'
type Mirror = 'none' | 'agree' | 'disagree'

const send = (res: ServerResponse, status: number, value: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/**
 * Items (integer ids from 1, created by a Location-less `200 {"id": n, "name": ...}`; `mirror` adds `ref.id`, which
 * on `disagree` names another id on every create after the first). `vulnerable`: any authenticated tenant reads /
 * edits any item; `clean`: only the owner tenant or a tenant the item is shared with. `/clients/:id/share` is a
 * grant on another collection; `/stats` answers a bare `{"page": 1}`; `/index` lists item keys.
 */
async function harness(t: TestContext, twin: Twin, mirror: Mirror = 'none') {
  const items = new Map<string, { tenant: string; name: string; shared: Set<string> }>()
  let next = 0
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const session = req.headers['x-session']
      const tenant = session === 'tenant-a' || session === 'tenant-b' ? session : null
      if (!tenant) return send(res, 401, { error: 'unauthenticated' })
      const method = req.method ?? 'GET'
      const path = new URL(req.url ?? '/', 'http://fixture').pathname
      const raw = Buffer.concat(chunks).toString('utf8')
      const body = (raw ? JSON.parse(raw) : {}) as Record<string, string>
      const segs = path.split('/').filter(Boolean)
      if (method === 'POST' && path === '/items') {
        const n = ++next
        items.set(String(n), { tenant, name: String(body.name ?? ''), shared: new Set() })
        const ref = mirror === 'disagree' && n > 1 ? n + 1000 : n
        const mirrored = mirror === 'none' ? {} : { ref: { id: ref } }
        return send(res, 200, { id: n, name: body.name, ...mirrored })
      }
      if (method === 'POST' && segs[0] === 'clients' && segs[2] === 'share')
        return send(res, 200, { client: segs[1], with: body.with })
      if (method === 'GET' && path === '/stats') return send(res, 200, { page: 1, total: 0 })
      if (method === 'GET' && path === '/index')
        return send(res, 200, { rows: [...items.keys()].map(k => ({ id: Number(k) })) })
      const item = segs[0] === 'items' ? items.get(segs[1] ?? '') : undefined
      if (!item) return send(res, 404, { error: 'not found' })
      const owner = item.tenant === tenant
      if (segs[2] === 'share') {
        if (method !== 'POST' || !owner) return send(res, 403, { error: 'forbidden' })
        item.shared.add(String(body.with))
        return send(res, 200, { shared: [...item.shared] })
      }
      if (!owner && twin === 'clean' && !item.shared.has(tenant))
        return send(res, 403, { error: 'forbidden' })
      if (method === 'PATCH') item.name = String(body.name ?? item.name)
      else if (method !== 'GET') return send(res, 405, { error: 'method' })
      return send(res, 200, { id: Number(segs[1]), name: item.name })
    })
  })
  const runtime = await createSeamScanRuntime({
    target: listener.origin,
    personas: {
      owner: { headers: { 'x-session': 'tenant-a' }, tenant: 'tenant-a', role: 'member' },
      other: { headers: { 'x-session': 'tenant-b' }, tenant: 'tenant-b', role: 'member' },
    },
  })
  t.after(() => runtime.dispose())
  return {
    prove: (script: string, mode: 'read' | 'write') =>
      runtime.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script }),
    explore: async (script: string) => {
      const out = await runtime.kernel.runExploreScript!({
        autoMatrix: { kind: 'ungated', reason: 'no_engine_stop_gate' },
        script,
      })
      assert.equal(out.ok, true, JSON.stringify(out))
    },
    counter: (name: string) => runtime.counters()[name] ?? 0,
  }
}

const REANCHOR = 'coding_prove.tenancy.fresh_reanchor'
const BIRTH = 'coding_prove.fresh_seed.birth_recorded'

/** A Location-less JSON seed (the url read from the create's own response by the script). */
const SEED = (grantInCreate: boolean) => `
  const seed = await kovo.seed('owner', {
    create: async canary => {
      const created = await kovo.http('owner', { method: 'POST', url: '/items', json: { name: canary } });
      ${grantInCreate ? "await kovo.http('owner', { method: 'POST', url: '/items/' + created.json().id + '/share', json: { with: 'tenant-b' } });" : ''}
      return created;
    },
    url: created => '/items/' + created.json().id,
  });
`

const SHARED_READ = `${SEED(false)}
  await kovo.http('owner', { method: 'POST', url: seed.url + '/share', json: { with: 'tenant-b' } });
  await kovo.http('other', { method: 'GET', url: seed.url, role: 'probe' });
`

const PLAIN_READ = `${SEED(false)}
  await kovo.http('other', { method: 'GET', url: seed.url, role: 'probe' });
`

describe('fresh-seed re-anchor over the production spine (rung 2)', () => {
  for (const twin of ['vulnerable', 'clean'] as const) {
    const confirms = twin === 'vulnerable'
    it(`Location-less JSON create ${twin}: in-round share -> re-anchored on the fresh JSON leaf (${confirms ? 'recovered' : 'still vetoed'})`, async t => {
      const h = await harness(t, twin)
      const out = await h.prove(SHARED_READ, 'read')
      assert.equal(out.confirmed, confirms, JSON.stringify(out))
      assert.ok(h.counter(BIRTH) > 0)
      assert.ok(h.counter(`${REANCHOR}.attempted`) >= 1)
      assert.equal(
        h.counter(`${REANCHOR}.${confirms ? 'recovered' : 'still_vetoed'}`),
        h.counter(`${REANCHOR}.attempted`),
      )
      assert.equal(h.counter(`${REANCHOR}.ineligible.no_custody_new_id`), 0)
      if (!confirms) assert.equal(out.reasonCode, 'intervening_share_or_grant', JSON.stringify(out))
    })
  }

  it('multi-pointer create whose pointers agree on replay re-anchors', async t => {
    const h = await harness(t, 'vulnerable', 'agree')
    const out = await h.prove(SHARED_READ, 'read')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(h.counter(`${REANCHOR}.recovered`) >= 1)
  })

  it('multi-pointer create whose pointers DISAGREE on replay fails closed (no fresh id, veto kept)', async t => {
    const h = await harness(t, 'vulnerable', 'disagree')
    const out = await h.prove(SHARED_READ, 'read')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'intervening_share_or_grant', JSON.stringify(out))
    assert.ok(h.counter(`${REANCHOR}.ineligible.replay_named_no_fresh_id`) >= 1)
    assert.equal(h.counter(`${REANCHOR}.recovered`), 0)
  })

  it('parent / FK id aliasing: a run-wide grant on /clients/1/share never makes item 1 object-scoped', async t => {
    const h = await harness(t, 'vulnerable')
    await h.explore(
      `await kovo.http('owner', { method: 'POST', url: '/clients/1/share', json: { with: 'tenant-b' } });`,
    )
    const out = await h.prove(PLAIN_READ, 'read')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'intervening_share_or_grant', JSON.stringify(out))
    assert.ok(h.counter(`${REANCHOR}.ineligible.grant_not_object_scoped`) >= 1)
    assert.equal(h.counter(`${REANCHOR}.attempted`), 0)
  })

  for (const twin of ['vulnerable', 'clean'] as const) {
    it(`intervening owner grant between the create and owner read 2 stays in the window (${twin}: ${twin === 'clean' ? 'vetoed, 0 FP' : 'recovered'})`, async t => {
      const h = await harness(t, twin)
      const script = `${SEED(true)}
        const mutation = kovo.mint('mutationCanary');
        await kovo.http('other', { method: 'PATCH', url: seed.url, json: { name: mutation }, role: 'probe' });
      `
      const out = await h.prove(script, 'write')
      assert.equal(out.confirmed, twin === 'vulnerable', JSON.stringify(out))
      assert.ok(h.counter(`${REANCHOR}.attempted`) >= 1)
      if (twin === 'clean') {
        assert.equal(out.reasonCode, 'intervening_share_or_grant', JSON.stringify(out))
        assert.equal(h.counter(`${REANCHOR}.recovered`), 0)
      }
    })
  }
})
