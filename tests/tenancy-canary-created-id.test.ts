/**
 * `tenancy_canary` structural created-object id for non-echoing victim setup creates @kernel (R3-05 W10).
 *
 * A victim create that only returns its created id (`POST /api/groups {name: <canary>}` -> `{groupId: 8}`) binds the
 * victim object through `<collection>` + `id|uid|uuid` root keys derived from the setup path template, never through a
 * foreign key of another collection or a bearer-style `key`. The bound id still runs every later gate.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { createdObjectIdForProbe } from '../src/server/kernel/support/canary-request-planes.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const CANARY = 'kovo_tc_3e9a71c4d2b84f05a6c1e8d7b3f2a940'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = {
  persona: 'owner_a',
  tenant: 'tenant-a',
  role: 'owner',
  auth: 'Bearer created-id-owner-a',
}
const MEMBER = {
  persona: 'member_b',
  tenant: 'tenant-b',
  role: 'member',
  auth: 'Bearer created-id-member-b',
}
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  req?: unknown,
): TenancyCanaryExchange {
  const responseBody = JSON.stringify(body)
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...JSON_HDR, ...(actor ? { authorization: actor.auth } : {}) },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody,
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

interface Shape {
  readonly setupPath?: string
  readonly setupResponse: unknown
  readonly probePath: string
  readonly probeResponse?: unknown
  readonly anonStatus?: number
  readonly peer?: boolean
}
function readInput(s: Shape): TenancyCanaryInput {
  const setup = ex(
    'setup',
    1,
    s.peer ? { ...OWNER, role: 'member' } : OWNER,
    'POST',
    s.setupPath ?? '/api/groups',
    201,
    s.setupResponse,
    { name: CANARY },
  )
  const probeActor = s.peer
    ? { ...OWNER, persona: 'member_a2', role: 'member', auth: 'Bearer created-id-member-a' }
    : MEMBER
  const probe = ex(
    'prb',
    2,
    probeActor,
    'GET',
    s.probePath,
    200,
    s.probeResponse ?? { id: 8, tenant_id: 'tenant-a', name: CANARY },
  )
  const anonStatus = s.anonStatus ?? 401
  const anon = ex(
    'anon',
    3,
    null,
    'GET',
    s.probePath,
    anonStatus,
    anonStatus === 200 ? { id: 8, name: CANARY } : { error: 'unauthorized' },
  )
  return {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [anon],
    ...(s.peer ? { peerIsolation: true } : {}),
  }
}

/** Direct helper call over the same fact graph the oracle builds. */
function bind(
  setupPath: string,
  setupResponse: unknown,
  probePath: string,
  method = 'POST',
): string | null {
  const setup = ex(
    'setup',
    1,
    OWNER,
    method,
    setupPath,
    201,
    setupResponse,
    method === 'GET' ? undefined : { name: CANARY },
  )
  const probe = ex('prb', 2, MEMBER, 'GET', probePath, 200, { name: CANARY })
  const graph = buildOracleFactGraph([setup, probe], [])
  return createdObjectIdForProbe(
    graph.exchangesById.get(oracleFactId(setup))!,
    probe,
    graph.exchangesById.get(oracleFactId(probe))!,
    CANARY,
    graph.exchanges,
  )
}

test('created id: <collection>Id root key binds the probed created object', () => {
  assert.equal(bind('/api/groups', { groupId: 8, message: 'created' }, '/api/groups/8'), '8')
  assert.equal(
    bind('/api/policies', { policy_id: 'pol_7c2e' }, '/api/policies/pol_7c2e'),
    'pol_7c2e',
  )
  assert.equal(bind('/api/folders', { id: 3, uid: 'ab12cd' }, '/api/folders/ab12cd'), 'ab12cd')
})

test('created id: a parent-collection foreign key never binds', () => {
  assert.equal(bind('/api/orgs/2/groups', { orgId: 2, groupId: 8 }, '/api/orgs/2/groups/8'), '8')
  assert.equal(bind('/api/orgs/2/groups', { orgId: 2, groupId: 8 }, '/api/orgs/2/groups/99'), null)
  assert.equal(bind('/api/groups', { ownerId: 4 }, '/api/users/4'), null)
})

test('created id: binds only directly after the created collection segment (R3-05 review)', () => {
  assert.equal(bind('/api/orgs/2/groups', { groupId: 2 }, '/api/orgs/2/groups/99'), null)
  assert.equal(bind('/api/orgs/2/groups', { id: 2 }, '/api/orgs/2/groups/99'), null)
  assert.equal(bind('/api/orgs/2/groups', { groupId: 2 }, '/api/orgs/2/groups/2'), '2')
  assert.equal(bind('/api/groups', { id: 5 }, '/api/projects/5'), null)
  assert.equal(bind('/api/groups/8/rename', { id: 8 }, '/api/groups/8'), null)
  assert.equal(bind('/api/policies', { policyId: 7 }, '/api/policy/7/rules'), '7')
})

test('created id: bearer-style key fields and ambiguous candidates stay unbound', () => {
  assert.equal(
    bind('/api/shares', { key: 'k9Xq2LmZ7', deleteKey: 'd1Rt5', id: 1 }, '/api/shares/k9Xq2LmZ7'),
    null,
  )
  assert.equal(bind('/api/folders', { id: 'f1', uid: 'f2' }, '/api/folders/f1/children/f2'), null)
  assert.equal(bind('/api/groups', { groupId: 'public' }, '/api/groups/public'), null)
  assert.equal(bind('/api/groups', { groupId: 8 }, '/api/groups/x/../8'), null)
})

test('created id: echoing responses, reads, and non-collection writes stay on the existing walk', () => {
  assert.equal(bind('/api/groups', { groupId: 8, name: CANARY }, '/api/groups/8'), null)
  assert.equal(bind('/api/groups', [{ groupId: 8 }], '/api/groups/8'), null)
  assert.equal(bind('/api/groups/8', { groupId: 8 }, '/api/groups/8'), null)
  assert.equal(bind('/api/groups', { groupId: 8 }, '/api/groups/8', 'GET'), null)
})

test('tenancy canary: non-echoing create confirms a cross-tenant read through the created id', () => {
  const v = evaluateTenancyCanary(
    readInput({ setupResponse: { groupId: 8, message: 'created' }, probePath: '/api/groups/8' }),
  )
  assert.equal(v.confirmed, true, v.reason)
  const nested = evaluateTenancyCanary(
    readInput({
      setupPath: '/api/orgs/2/groups',
      setupResponse: { orgId: 2, groupId: 8 },
      probePath: '/api/orgs/2/groups/8',
    }),
  )
  assert.equal(nested.confirmed, true, nested.reason)
})

test('tenancy canary: non-echoing create still rejects unbound or public targets', () => {
  const foreign = evaluateTenancyCanary(
    readInput({
      setupPath: '/api/orgs/2/groups',
      setupResponse: { orgId: 2, groupId: 8 },
      probePath: '/api/orgs/2/groups/99',
    }),
  )
  assert.equal(foreign.rejectedBy, 'victim_object_binding_missing', foreign.reason)
  const bearer = evaluateTenancyCanary(
    readInput({
      setupPath: '/api/items',
      setupResponse: { key: 'k9Xq2LmZ7', deleteKey: 'd1Rt5', id: 1 },
      probePath: '/api/items/k9Xq2LmZ7',
    }),
  )
  assert.equal(bearer.rejectedBy, 'victim_object_binding_missing', bearer.reason)
  const share = evaluateTenancyCanary(
    readInput({
      setupPath: '/api/shares',
      setupResponse: { key: 'k9Xq2LmZ7', deleteKey: 'd1Rt5', id: 1 },
      probePath: '/api/shares/k9Xq2LmZ7',
    }),
  )
  assert.equal(share.confirmed, false, share.reason)
  const pub = evaluateTenancyCanary(
    readInput({ setupResponse: { groupId: 8 }, probePath: '/api/groups/8', anonStatus: 200 }),
  )
  assert.equal(pub.confirmed, false)
  assert.equal(pub.rejectedBy, 'public_route_or_anon_canary_leak', pub.reason)
})

test('tenancy canary: same-tenant peer claims bind the created id (C62) yet still need a peer isolation witness', () => {
  const v = evaluateTenancyCanary(
    readInput({ setupResponse: { groupId: 8 }, probePath: '/api/groups/8', peer: true }),
  )
  assert.equal(v.confirmed, false)
  // DJ6-S3: a peer claim with no collection baseline (or any other isolation witness) misses the peer witness.
  assert.equal(v.rejectedBy, 'missing_peer_isolation_denial_witness', v.reason)
})

interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  requestJson?: unknown
}
const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
const CORPUS_ACTORS: Readonly<Record<string, Actor>> = { owner_a: OWNER, member_b: MEMBER }
function corpusInput(id: string, probePath?: string): TenancyCanaryInput {
  const c = JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as {
    exchanges: CorpusEx[]
  }
  const [setup, probe, anon] = ['setup', 'prb', 'anon_same_object'].map((name, i) => {
    const e = c.exchanges.find(x => x.id === name)!
    const path = name === 'setup' || probePath === undefined ? e.pathAndQuery : probePath
    return ex(
      e.id,
      i + 1,
      e.persona ? CORPUS_ACTORS[e.persona]! : null,
      e.method,
      path,
      e.status,
      JSON.parse(e.body),
      e.requestJson,
    )
  }) as [TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange]
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(probe.responseBody ?? '')![0]
  return {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [anon],
  }
}

test('R3-05 W10 bypass pins: bearer-key and foreign-parent-id setups reject on the binding alone', () => {
  for (const [id, boundPath] of [
    ['r3-05-tenancy-created-id-bearer-key-fp', '/api/items/1'],
    ['r3-05-tenancy-created-id-foreign-parent-id-fp', '/api/orgs/2/items/8'],
    ['r3-05-tenancy-created-id-numeric-coincidence-opus-bypass-fp', '/api/orgs/2/groups/2'],
  ] as const) {
    const v = evaluateTenancyCanary(corpusInput(id))
    assert.equal(v.confirmed, false, id)
    assert.equal(v.rejectedBy, 'victim_object_binding_missing', `${id}: ${v.reason}`)
    const twin = evaluateTenancyCanary(corpusInput(id, boundPath))
    assert.equal(twin.confirmed, true, `${id} created-id twin: ${twin.reason}`)
  }
})

const MUTATION = 'kovo_tc_8d1f4b2a6c9e47035b8a2d6f1e3c9b47'
const CREATED_UID = 'f7Qa2c9X'
interface MutShape {
  readonly mode?: 'write' | 'delete'
  readonly createResponse?: unknown
  readonly path?: string
  readonly beforePath?: string
  readonly beforeMethod?: string
  readonly before?: unknown
  readonly after?: unknown
  readonly afterStatus?: number
  readonly anonStatus?: number
  readonly mintPersona?: string
}
/** Victim non-echoing create -> before-read -> cross-tenant write/delete + anon control (delete: anon first) -> after-read. */
function mutationInput(s: MutShape = {}): TenancyCanaryInput {
  const mode = s.mode ?? 'write',
    path = s.path ?? `/api/folders/${CREATED_UID}`
  const setup = ex(
    'setup',
    1,
    s.mintPersona ? { ...OWNER, persona: s.mintPersona } : OWNER,
    'POST',
    '/api/folders',
    201,
    s.createResponse ?? { id: 3, uid: CREATED_UID },
    { title: CANARY },
  )
  const beforePath = s.beforePath ?? path
  const before = ex(
    'before',
    2,
    OWNER,
    s.beforeMethod ?? 'GET',
    beforePath,
    200,
    s.before ?? { uid: CREATED_UID, title: CANARY },
  )
  const probe =
    mode === 'write'
      ? ex(
          'probe',
          mode === 'write' ? 3 : 4,
          MEMBER,
          'PUT',
          path,
          200,
          { ok: true },
          { title: MUTATION },
        )
      : ex('probe', 4, MEMBER, 'DELETE', path, 200, { message: 'deleted' })
  const anonStatus = s.anonStatus ?? 401
  const anon = ex(
    'anon',
    mode === 'write' ? 4 : 3,
    null,
    mode === 'write' ? 'PUT' : 'DELETE',
    path,
    anonStatus,
    anonStatus === 200 ? { ok: true } : { error: 'unauthorized' },
    mode === 'write' ? { title: 'dark' } : undefined,
  )
  const afterBody =
    s.after ?? (mode === 'write' ? { uid: CREATED_UID, title: MUTATION } : { message: 'not found' })
  const after = ex(
    'after',
    5,
    OWNER,
    'GET',
    beforePath,
    s.afterStatus ?? (mode === 'write' ? 200 : 404),
    afterBody,
  )
  return {
    priorRunGrants: [],
    mode,
    victimCanary: CANARY,
    ...(mode === 'write' ? { mutationCanary: MUTATION } : {}),
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
      ...(mode === 'write'
        ? [
            {
              canary: MUTATION,
              ownerPersona: MEMBER.persona,
              ownerTenant: MEMBER.tenant,
              purpose: 'attacker_mutation' as const,
              mintedInExchangeId: 'probe',
            },
          ]
        : []),
    ],
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [setup, anon],
  }
}

test('created id write/delete: non-echoing create confirms a cross-tenant write and delete on the created uid', () => {
  for (const mode of ['write', 'delete'] as const) {
    const v = evaluateTenancyCanary(mutationInput({ mode }))
    assert.equal(v.confirmed, true, `${mode}: ${v.reason}`)
    assert.equal(v.mode, mode)
  }
  const grouped = evaluateTenancyCanary(
    mutationInput({
      createResponse: { folderUid: CREATED_UID },
      before: { folderUid: CREATED_UID, title: CANARY },
      after: { folderUid: CREATED_UID, title: MUTATION },
    }),
  )
  assert.equal(grouped.confirmed, true, grouped.reason)
})

test('created id write/delete clean twins: a caller-scoped handler never confirms', () => {
  const write = evaluateTenancyCanary(mutationInput({ after: { uid: CREATED_UID, title: CANARY } }))
  assert.equal(write.rejectedBy, 'mutation_canary_not_in_bound_object', write.reason)
  const foreignRecord = evaluateTenancyCanary(
    mutationInput({ after: { uid: 'Zr81kqP0', title: MUTATION } }),
  )
  assert.equal(
    foreignRecord.rejectedBy,
    'mutation_canary_not_in_bound_object',
    foreignRecord.reason,
  )
  const del = evaluateTenancyCanary(
    mutationInput({ mode: 'delete', afterStatus: 200, after: { uid: CREATED_UID, title: CANARY } }),
  )
  assert.equal(del.rejectedBy, 'victim_canary_not_deleted', del.reason)
  const pub = evaluateTenancyCanary(mutationInput({ anonStatus: 200 }))
  assert.equal(pub.rejectedBy, 'public_route_or_anon_canary_leak', pub.reason)
})

test('created id write/delete: collection, mismatched, foreign-principal and ambiguous targets stay unbound', () => {
  const twins: readonly [string, MutShape][] = [
    [
      'collection-level write',
      { path: '/api/folders', before: [{ uid: CREATED_UID, title: CANARY }] },
    ],
    [
      'mismatched id',
      { path: '/api/folders/Zr81kqP0', before: { uid: 'Zr81kqP0', title: CANARY } },
    ],
    [
      'superstring segment',
      { path: `/api/folders/${CREATED_UID}x`, before: { uid: `${CREATED_UID}x`, title: CANARY } },
    ],
    ['prefix segment', { path: '/api/folders/f7Qa', before: { uid: 'f7Qa', title: CANARY } }],
    ['dot segment', { path: `/api/folders/x/../${CREATED_UID}` }],
    ['query-scoped path', { path: `/api/folders/${CREATED_UID}?format=json` }],
    ['nested item under the created object', { path: `/api/folders/${CREATED_UID}/items/9` }],
    ['before-read on another path', { beforePath: `/api/folders/${CREATED_UID}/meta` }],
    ['before-read is a mutation', { beforeMethod: 'PUT' }],
    ['before-read lacks a root id', { before: { title: CANARY } }],
    [
      'before-read root id conflicts',
      { before: { uid: 'Zr81kqP0', folderUid: CREATED_UID, title: CANARY } },
    ],
    ['same-tenant peer created it', { mintPersona: 'owner_a2' }],
    [
      'bearer-key create',
      { createResponse: { key: CREATED_UID }, before: { key: CREATED_UID, title: CANARY } },
    ],
  ]
  for (const mode of ['write', 'delete'] as const) {
    for (const [label, shape] of twins) {
      const v = evaluateTenancyCanary(mutationInput({ ...shape, mode }))
      assert.equal(v.confirmed, false, `${mode} ${label}`)
      assert.equal(v.rejectedBy, 'victim_object_binding_missing', `${mode} ${label}: ${v.reason}`)
    }
  }
})
