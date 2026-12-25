/**
 * Ceiling unlock S2 over the production in-process seam and a real 127.0.0.1 app (no internal mocks):
 *   - R1: a write probe's role-restriction witness (the manager's, then the member's own authenticated read of the
 *     probe's parent collection) is on the wire strictly BEFORE the probe in every round, so a manager-only listing
 *     beside an unguarded item delete confirms with no scripted denial; every clean twin still rejects.
 *   - R3: calibration, dominance pairing and the collection-gate replay classify a denial like the live ledger
 *     (`isWireAuthzDenial`): a typed `400` authz denial is replayed as the outranking persona, a plain validation `422`
 *     or a per-object refusal never is.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { newRoleWitnessAttempts } from '../src/server/verify/coding-prove/choreography/role-witness-attempts.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import {
  calibrateRoleDominance,
  readOutcomeOf,
} from '../src/server/verify/coding-prove/galois-rbac-calibration.ts'
import { replayCollectionGateOwner } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

type Reply = readonly [status: number, body: unknown]
const WIRE_403: Reply = [403, { error: 'forbidden' }]
const TYPED_400: Reply = [400, { code: 'FORBIDDEN', message: 'manager role required' }]
const PLAIN_422: Reply = [422, { errors: [{ field: 'from', message: 'is required' }] }]

/** The app's guards. `null`: that role is served. */
interface Guards {
  readonly memberList: Reply | null
  readonly managerList: Reply | null
  readonly memberWrite: Reply | null
  /** The email every listed row names as its assignee. */
  readonly assignee: string
  /** The member's answer on `GET /api/audit` (the manager is always served). */
  readonly memberAudit: Reply
}
const VULNERABLE: Guards = {
  memberList: WIRE_403,
  managerList: null,
  memberWrite: null,
  assignee: 'someone-else@example.test',
  memberAudit: WIRE_403,
}

const basic = (email: string): string => `Basic ${Buffer.from(`${email}:pw`).toString('base64')}`
const USERS = new Map([
  [basic('boss@example.test'), { id: 'usr-boss-1', email: 'boss@example.test', role: 'manager' }],
  [basic('member@example.test'), { id: 'usr-mem-2', email: 'member@example.test', role: 'member' }],
])

let host: SeamScanSharedHost
let origin = ''
let guards = VULNERABLE
const items = new Map<string, { id: string; title: string; assignee: string }>()
/** `<role> <METHOD> <path, ids folded> <status>` in arrival order. */
const seen: string[] = []

const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => (raw += String(c)))
  req.on('end', () => {
    const who = USERS.get(req.headers.authorization ?? '')
    const seg = (req.url ?? '/').split('/').filter(Boolean)
    const title = (): string => String((JSON.parse(raw || '{}') as { title?: unknown }).title)
    const reply = (): Reply => {
      if (!who) return [401, { error: 'unauthenticated' }]
      const member = who.role === 'member'
      if (req.url === '/api/me') return [200, { id: who.id, email: who.email }]
      if (req.url === '/api/audit') return member ? guards.memberAudit : [200, { entries: 3 }]
      if (seg[1] === 'docs') return member ? TYPED_400 : [200, { id: seg[2] }]
      if (seg[1] !== 'items') return [404, { error: 'no_route' }]
      if (seg.length === 2 && req.method === 'POST') {
        const item = { id: randomUUID(), title: title(), assignee: guards.assignee }
        items.set(item.id, item)
        return [201, item]
      }
      if (seg.length === 2)
        return (
          (member ? guards.memberList : guards.managerList) ?? [200, { items: [...items.values()] }]
        )
      const item = items.get(seg[2] ?? '')
      if (item === undefined) return [404, { error: 'not_found' }]
      if (req.method === 'DELETE') {
        if (member && guards.memberWrite) return guards.memberWrite
        items.delete(item.id)
        return [204, null]
      }
      if (req.method === 'PATCH') {
        if (member && guards.memberWrite) return guards.memberWrite
        item.title = title()
      }
      return [200, item]
    }
    const [status, body] = reply()
    const path = seg.length > 2 ? `/${seg[0]}/${seg[1]}/:id` : req.url
    seen.push(`${who?.role ?? 'anon'} ${req.method} ${path} ${status}`)
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(status === 204 ? undefined : JSON.stringify(body))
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

const probeScript = (o: { creator?: string; prelude?: string; probe?: string } = {}): string => `
  const it = await (await kovo.http('${o.creator ?? 'boss'}',
    { method: 'POST', url: '/api/items', json: { title: 'first' } })).json();
  const url = '/api/items/' + it.id;
  await kovo.http('member', { method: 'GET', url: '/api/me' });
  ${o.prelude ?? ''}
  kovo.bind({ privilegedControl: await kovo.http('boss', { method: 'PATCH', url, json: { title: 'boss-title' } }) });
  kovo.bind({ beforeRead: await kovo.http('boss', { method: 'GET', url: '/api/items' }) });
  const mark = kovo.mint('mutationCanary');
  const write = () => kovo.http('member', { method: 'PATCH', url, json: { title: mark } });
  ${o.probe ?? 'await kovo.diff({ probe: write });'}
  kovo.bind({ afterRead: await kovo.http('boss', { method: 'GET', url: '/api/items' }) });
`
/** R3-05 D1: a collection read gate licenses only a durable delete; the owner's control disposes a fresh twin. */
const deleteScript = (o: { creator?: string; prelude?: string } = {}): string => `
  const twin = (await (await kovo.http('boss',
    { method: 'POST', url: '/api/items', json: { title: 'twin' } })).json()).id;
  const it = await (await kovo.http('${o.creator ?? 'boss'}',
    { method: 'POST', url: '/api/items', json: { title: 'first' } })).json();
  const url = '/api/items/' + it.id;
  await kovo.http('member', { method: 'GET', url: '/api/me' });
  ${o.prelude ?? ''}
  kovo.bind({ privilegedControl: await kovo.http('boss', { method: 'DELETE', url: '/api/items/' + twin }) });
  kovo.bind({ beforeRead: await kovo.http('boss', { method: 'GET', url }) });
  await kovo.diff({ probe: () => kovo.http('member', { method: 'DELETE', url }) });
  kovo.bind({ afterRead: await kovo.http('boss', { method: 'GET', url }) });
`

async function prove(over: Partial<Guards>, script = deleteScript()) {
  guards = { ...VULNERABLE, ...over }
  items.clear()
  // A peer row beside the target keeps the listing a keyed collection for the kernel's readback.
  items.set('it-peer-9', { id: 'it-peer-9', title: 'peer', assignee: 'peer@example.test' })
  seen.length = 0
  const persona = (email: string, role: string) => ({
    headers: { authorization: basic(email) },
    tenant: 'tenant-a',
    role,
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: origin,
      personas: {
        boss: persona('boss@example.test', 'manager'),
        member: persona('member@example.test', 'member'),
      },
    },
  )
  try {
    const result = await rt.kernel.runProofScript({ oracle: 'intra_tenant_rbac', script })
    return { result, wire: [...seen], counters: rt.counters() }
  } finally {
    await rt.dispose()
  }
}

const PROBE = 'member DELETE /api/items/:id 204'
const at = (wire: readonly string[], hop: string): number[] =>
  wire.flatMap((w, i) => (w === hop ? [i] : []))

describe('R1 pre-probe role-restriction witness', () => {
  // A typed `400` alone never orders two opaque roles for the kernel: a wire `403` pair on an unrelated route does.
  const ORDER = `for (const p of ['boss', 'member']) await kovo.http(p, { method: 'GET', url: '/api/audit' });`
  for (const [label, denial, prelude] of [
    ['wire 403', WIRE_403, ''],
    ['typed 400', TYPED_400, ORDER],
  ] as const)
    test(`vulnerable (${label} listing gate): each round's witness directly precedes its probe and confirms`, async () => {
      const { result, wire, counters } = await prove(
        { memberList: denial },
        deleteScript({ prelude }),
      )
      assert.equal(result.confirmed, true, JSON.stringify([result, counters], null, 1))
      const probes = at(wire, PROBE)
      assert.ok(probes.length >= 2, `an independent second round: ${wire.join(' | ')}`)
      for (const i of probes)
        assert.deepEqual(wire.slice(i - 3, i), [
          'manager GET /api/items 200',
          `member GET /api/items ${denial[0]}`,
          'member GET /api/me 200',
        ])
    })

  test('clean twin: a guarded member write is refused after its witness and rejects', async () => {
    const { result, wire } = await prove({ memberWrite: WIRE_403 })
    assert.equal(result.confirmed, false)
    assert.ok(wire.includes('member GET /api/items 403'))
    assert.equal(result.reasonCode, 'sibling_not_collection_read_gate')
  })

  test('clean twin: an intentionally open listing serves the member too, so no role premise binds', async () => {
    const { result, wire } = await prove({ memberList: null })
    assert.equal(result.confirmed, false)
    assert.ok(wire.includes('member GET /api/items 200'))
    assert.equal(result.reasonCode, 'missing_role_restriction_premise')
  })

  test('clean twin: a listing refused to the manager too is no role gate (the member is never asked)', async () => {
    const { result, wire } = await prove({ managerList: WIRE_403 })
    assert.equal(result.confirmed, false)
    assert.ok(!wire.some(w => w.startsWith('member GET /api/items')))
    assert.equal(result.reasonCode, 'missing_role_restriction_premise')
  })

  test("clean twin: the listing names the item as the member's own", async () => {
    const { result } = await prove({ assignee: 'member@example.test' })
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'sibling_not_collection_read_gate')
  })

  test('clean twin: the member created the item', async () => {
    const { result } = await prove({}, deleteScript({ creator: 'member' }))
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'sibling_not_collection_read_gate')
  })
})

/** A probe bound only after it was sent: the host brokers nothing before it, so settlement's own pairing runs. */
const LATE_BIND = 'kovo.bind({ probe: await write() });'
const memberReads = (...urls: string[]): string =>
  urls
    .map(u => `await kovo.http('member', { method: 'GET', url: ${JSON.stringify(u)} });`)
    .join(' ')

describe('R3 typed denials through the shared wire classifier (settlement pairing)', () => {
  const audit = async (memberAudit: Reply) =>
    prove(
      { memberAudit, memberList: null },
      probeScript({ prelude: memberReads('/api/audit'), probe: LATE_BIND }),
    )

  const PAIRED = 'coding_prove.rbac.dominance_pair.paired'
  const NO_CANDIDATES = 'coding_prove.rbac.dominance_pair.no_candidates'

  test('vulnerable: a typed 400 read denial is replayed as the outranking persona and pairs', async () => {
    const { wire, counters } = await audit(TYPED_400)
    assert.equal(at(wire, 'manager GET /api/audit 200').length, 1, wire.join(' | '))
    assert.equal(counters[PAIRED], 1)
    assert.equal(counters['rbac.live_denial_ledger.pairs_recorded'], 1)
  })

  test('clean twin: a plain validation 422 is no denial, so nothing is replayed', async () => {
    const { result, wire, counters } = await audit(PLAIN_422)
    assert.deepEqual(at(wire, 'manager GET /api/audit 200'), [])
    assert.equal(counters[NO_CANDIDATES], 1)
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'missing_role_restriction_premise')
  })

  test('clean twin: a typed per-object refusal is object-ACL confounded, so nothing is replayed', async () => {
    const { result, wire, counters } = await prove(
      { memberList: null },
      probeScript({ prelude: memberReads('/api/docs/1041'), probe: LATE_BIND }),
    )
    assert.ok(wire.includes('member GET /api/docs/:id 400'))
    assert.deepEqual(at(wire, 'manager GET /api/docs/:id 200'), [])
    assert.equal(counters['coding_prove.rbac.galois_calibration.confounded.owners_below_two'], 1)
    assert.equal(counters[NO_CANDIDATES], 1)
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'missing_role_restriction_premise')
  })
})

/** One recorded answer to `persona`'s `GET pathAndQuery` (no wire: the pure classifier's input). */
const recorded = (
  persona: string,
  pathAndQuery: string,
  [status, body]: Reply,
): RecordedRequestExchange & { readonly persona: string } => ({
  exchangeId: `${persona} ${pathAndQuery}`,
  origin,
  method: 'GET',
  pathAndQuery,
  persona,
  requestHeaders: { accept: 'application/json' },
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
  timestampMs: 1,
})

test('R3: a 2xx typed envelope denial is refused, so it never attests an owner nor a served instance', () => {
  const denied: Reply = [
    200,
    { data: null, errors: [{ message: 'no', extensions: { code: 'FORBIDDEN' } }] },
  ]
  const gql = `/graphql?query=${encodeURIComponent('query Audit { audit { id } }')}`
  assert.equal(readOutcomeOf(recorded('member', gql, denied)), 'refused')
  assert.equal(readOutcomeOf(recorded('member', gql, [200, { data: { audit: [] } }])), 'served')
  assert.equal(readOutcomeOf(recorded('member', '/api/audit', WIRE_403)), 'refused')
  assert.equal(readOutcomeOf(recorded('member', '/api/audit', TYPED_400)), 'refused')
  assert.equal(readOutcomeOf(recorded('member', '/api/audit', PLAIN_422)), 'inconclusive')
  assert.equal(readOutcomeOf(recorded('member', '/api/audit', [401, {}])), 'inconclusive')
  const reads = [recorded('member', '/api/audit', TYPED_400)].map(r => ({
    ...r,
    outcome: readOutcomeOf(r),
  }))
  assert.deepEqual(
    [...calibrateRoleDominance({ reads, probePersona: 'member' }).values()],
    [{ kind: 'calibrated', basis: 'object_unscoped' }],
  )
})

test('R3: the collection-gate replay sends the owner read for a typed 400 denial, never for a plain 422', async () => {
  guards = VULNERABLE
  const personas = [
    { id: 'boss', tenant: 'tenant-a', role: 'manager' },
    { id: 'member', tenant: 'tenant-a', role: 'member' },
  ]
  const replay = (denial: Reply) =>
    replayCollectionGateOwner({
      attempts: newRoleWitnessAttempts(),
      port: {
        kind: 'bound',
        budgetMs: () => 5_000,
        send: async (req, signal) => {
          const headers = { authorization: basic(`${req.credKey}@example.test`) }
          const res = await fetch(`${req.origin}${req.pathAndQuery}`, { headers, signal })
          return recorded(req.credKey, req.pathAndQuery, [res.status, await res.json()])
        },
      },
      probe: { origin, exchangeId: 'probe', path: '/api/items/it-peer-9', actorPersona: 'member' },
      tenant: 'tenant-a',
      exchanges: [],
      transcript: [recorded('member', '/api/items?size=5', denial)],
      witnesses: [],
      personas,
      actor: personas[1]!,
      outranksProbe: p => p === 'boss',
    })
  const sent = await replay(TYPED_400)
  assert.equal(sent.kind, 'sent')
  assert.deepEqual(await replay(PLAIN_422), {
    kind: 'skipped',
    reason: 'no_unpaired_collection_denial',
  })
})
