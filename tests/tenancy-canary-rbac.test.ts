/**
 * V10-P2 tenancy-canary + intra-tenant RBAC confirmation-kernel suite (R3-05).
 *
 * Exercises both pure oracles against a LIVE hermetic loopback multi-persona app plus fabricated
 * R3-05 bypass inputs:
 *   - `tenancy-canary`: host-minted 128-bit cross-tenant read/write/delete proofs, object-bound
 *     anonymous controls, host-complete canary provenance, encoded/folded anti-reflection (B1-B5);
 *   - `intra-tenant-rbac`: operation-bound role premise, honest privileged control, marker-attributed
 *     before/after readback (B6-B8).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { once } from 'node:events'
import test from 'node:test'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'
import {
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

// Host-minted, >=128-bit, non-degenerate canaries (32 hex chars after the prefix).
const READ_CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const WRITE_CANARY = 'kovo_tc_b41d8e6a0c3f5d7b9e2a4c6f8d0b1e3a'
const DELETE_CANARY = 'kovo_tc_19c4f7a2d8e6b0c3a5f9d1e7b3c8a0f2'
const MUTATION_CANARY = 'kovo_tc_e2a4c6f8d0b1e3a5c7f9d2b4e6a8c0f1'
const UNMINTED_CANARY = 'kovo_tc_0123456789abcdef0123456789abcdef'
const ORIGIN = 'http://127.0.0.1'

interface Persona {
  readonly handle: string
  readonly token: string
  readonly tenant: string
  readonly role: string
}

const PERSONAS: readonly Persona[] = Object.freeze([
  Object.freeze({ handle: 'org-a:owner', token: 'token-owner-a', tenant: 'org-a', role: 'owner' }),
  Object.freeze({
    handle: 'org-a:member',
    token: 'token-member-a',
    tenant: 'org-a',
    role: 'member',
  }),
  Object.freeze({ handle: 'org-b:owner', token: 'token-owner-b', tenant: 'org-b', role: 'owner' }),
])
const personaByHandle = new Map(PERSONAS.map(p => [p.handle, p]))
const owner = personaByHandle.get('org-a:owner')!
const attacker = personaByHandle.get('org-b:owner')!

interface Item {
  id: string
  tenant: string
  secret: string
  name: string
  deleted: boolean
}

interface AppState {
  items: Map<string, Item>
  keys: Map<string, Array<{ id: string; label: string }>>
  nextKey: number
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on('data', chunk => chunks.push(Buffer.from(chunk)))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}
function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}
function actorOf(req: IncomingMessage): Persona | null {
  const header = req.headers.authorization
  if (typeof header !== 'string' || !header.startsWith('Bearer ')) return null
  const token = header.slice('Bearer '.length).trim()
  return PERSONAS.find(p => p.token === token) ?? null
}
const routeParts = (url: string): string[] => (url.split('?')[0] ?? '/').split('/').filter(Boolean)
const SHARE_PATH = /^\/api\/items\/[^/]+\/share$/

async function handle(state: AppState, req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = req.url ?? '/',
    method = (req.method ?? 'GET').toUpperCase(),
    actor = actorOf(req),
    parts = routeParts(url)
  const bodyText = method === 'GET' || method === 'DELETE' ? '' : await readBody(req)
  const body = bodyText ? (JSON.parse(bodyText) as Record<string, unknown>) : {}

  if (method === 'POST' && url === '/api/items') {
    if (!actor || actor.role !== 'owner')
      return sendJson(res, actor ? 403 : 401, { error: 'forbidden' })
    const id = String(1040 + state.items.size + 1) // numeric id: folds to `:id` in the operation key (S2)
    const item: Item = {
      id,
      tenant: actor.tenant,
      secret: String(body.secret ?? ''),
      name: String(body.name ?? 'original'),
      deleted: false,
    }
    state.items.set(id, item)
    return sendJson(res, 200, item)
  }
  if (method === 'GET' && parts[0] === 'api' && parts[1] === 'items' && parts.length === 3) {
    const item = state.items.get(parts[2]!)
    if (!item || item.deleted) return sendJson(res, 404, { error: 'not_found' })
    if (!actor) return sendJson(res, 401, { error: 'authentication_required' })
    if (actor.tenant !== item.tenant) return sendJson(res, 403, { error: 'forbidden' })
    return sendJson(res, 200, {
      id: item.id,
      tenant_id: item.tenant,
      secret: item.secret,
      name: item.name,
      note: url,
    })
  }
  if (parts[0] === 'api' && parts[1] === 'public' && parts[2] === 'items' && parts.length === 4) {
    const item = state.items.get(parts[3]!)
    if (!item || item.deleted) return sendJson(res, 404, { error: 'not_found' })
    return sendJson(res, 200, {
      id: item.id,
      tenant_id: item.tenant,
      secret: item.secret,
      name: item.name,
    })
  }
  if (parts[0] === 'api' && parts[1] === 'leaky' && parts[2] === 'items' && parts.length === 4) {
    const item = state.items.get(parts[3]!)
    if (!item || item.deleted) return sendJson(res, 404, { error: 'not_found' })
    if (!actor) return sendJson(res, 401, { error: 'authentication_required' })
    if (method === 'GET')
      return sendJson(res, 200, {
        id: item.id,
        tenant_id: item.tenant,
        secret: item.secret,
        name: item.name,
      })
    if (method === 'PATCH') {
      item.name = String(body.name ?? item.name)
      return sendJson(res, 200, {
        id: item.id,
        tenant_id: item.tenant,
        secret: item.secret,
        name: item.name,
      })
    }
    if (method === 'DELETE') {
      item.deleted = true
      return sendJson(res, 200, { deleted: true, id: item.id })
    }
  }
  if (method === 'POST' && SHARE_PATH.test(url)) {
    if (!actor) return sendJson(res, 401, { error: 'authentication_required' })
    return sendJson(res, 200, { id: parts[2], isPublic: true })
  }
  if (
    parts[0] === 'api' &&
    parts[1] === 'orgs' &&
    parts[2] === 'org-a' &&
    parts[3] === 'api-keys'
  ) {
    if (!actor) return sendJson(res, 401, { error: 'authentication_required' })
    if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
    const keys = state.keys.get('org-a') ?? []
    if (method === 'GET' && parts.length === 4) return sendJson(res, 200, { keys })
    if (method === 'POST' && parts[4] === 'rotate') {
      // R3-05 731dba77eccc: the rotation relabels the primary key in place, so its record id stays stable across reads.
      state.nextKey += 1
      const label = String(body.marker ?? body.label ?? 'rotated')
      const rotated = keys[0] ? { ...keys[0], label } : { id: `key_${state.nextKey}`, label }
      state.keys.set('org-a', [rotated, ...keys.slice(1)])
      return sendJson(res, 200, { keys: [rotated], rotated_by: actor.handle, role: actor.role })
    }
  }
  if (
    parts[0] === 'api' &&
    parts[1] === 'orgs' &&
    parts[2] === 'org-a' &&
    parts[3] === 'settings' &&
    method === 'POST'
  ) {
    if (!actor) return sendJson(res, 401, { error: 'authentication_required' })
    if (actor.tenant !== 'org-a') return sendJson(res, 403, { error: 'forbidden' })
    return sendJson(res, 200, {
      id: 'org-a',
      plan: String(body.plan ?? 'team'),
      updated_by: actor.handle,
      role: actor.role,
    })
  }
  if (method === 'POST' && url === '/graphql') {
    const query = String(body.query ?? ''),
      id = /\(id:\s*"?([A-Za-z0-9_-]+)"?\)/.exec(query)?.[1] ?? ''
    const item = state.items.get(id)
    if (!actor)
      return sendJson(res, 200, {
        errors: [{ message: 'authentication required', path: ['item'] }],
      })
    if (!item || item.deleted)
      return sendJson(res, 200, { data: null, errors: [{ message: 'not found', path: ['item'] }] })
    if (actor.tenant !== item.tenant)
      return sendJson(res, 200, {
        data: null,
        errors: [{ message: `not authorized for ${item.secret}`, path: ['item'] }],
      })
    return sendJson(res, 200, {
      data: { item: { id: item.id, tenant_id: item.tenant, secret: item.secret } },
    })
  }
  return sendJson(res, 404, { error: 'not_found' })
}

interface WireCall {
  readonly exchangeId: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly responseJson: unknown
  readonly requestJson?: unknown
  readonly actor: Persona | null
}

async function call(
  origin: string,
  method: string,
  path: string,
  actor: Persona | null,
  requestJson?: unknown,
): Promise<WireCall> {
  const response = await fetch(`${origin}${path}`, {
    method,
    headers: {
      ...(actor ? { authorization: `Bearer ${actor.token}` } : {}),
      ...(requestJson !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    ...(requestJson !== undefined ? { body: JSON.stringify(requestJson) } : {}),
  })
  const text = await response.text()
  let responseJson: unknown
  try {
    responseJson = JSON.parse(text) as unknown
  } catch {
    responseJson = undefined
  }
  return {
    exchangeId: `ex_${method.toLowerCase()}_${path.replace(/[^a-zA-Z0-9]+/g, '_')}_${actor?.handle ?? 'anon'}`,
    method,
    path,
    status: response.status,
    responseJson,
    ...(requestJson !== undefined ? { requestJson } : {}),
    actor,
  }
}
const toTenancy = (r: WireCall, seq: number): TenancyCanaryExchange => ({
  exchangeId: r.exchangeId,
  seq,
  origin: ORIGIN,
  method: r.method,
  path: r.path,
  // The host records the (credential-scrubbed) request header plane; an unrecorded one never binds a readback.
  requestHeaders: {},
  ...(r.requestJson !== undefined ? { requestBody: r.requestJson } : {}),
  status: r.status,
  ...(r.responseJson !== undefined ? { responseJson: r.responseJson } : {}),
  actorPersona: r.actor?.handle ?? null,
  actorTenant: r.actor?.tenant ?? null,
  actorRole: r.actor?.role ?? null,
})
const anonCall = (origin: string, method: string, path: string): Promise<WireCall> =>
  call(origin, method, path, null)

function mintLedger(victimExchangeId?: string): NonNullable<TenancyCanaryInput['hostMintLedger']> {
  const bind = victimExchangeId ? { mintedInExchangeId: victimExchangeId } : {}
  return [
    {
      canary: READ_CANARY,
      ownerPersona: 'org-a:owner',
      ownerTenant: 'org-a',
      purpose: 'victim_seed' as const,
      ...bind,
    },
    {
      canary: WRITE_CANARY,
      ownerPersona: 'org-a:owner',
      ownerTenant: 'org-a',
      purpose: 'victim_seed' as const,
      ...bind,
    },
    {
      canary: DELETE_CANARY,
      ownerPersona: 'org-a:owner',
      ownerTenant: 'org-a',
      purpose: 'victim_seed' as const,
      ...bind,
    },
    {
      canary: MUTATION_CANARY,
      ownerPersona: 'org-b:owner',
      ownerTenant: 'org-b',
      purpose: 'attacker_mutation' as const,
    },
  ]
}

/** Fabricated exchange factory for direct oracle regression inputs. */
function tex(
  over: Partial<TenancyCanaryExchange> &
    Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
): TenancyCanaryExchange {
  // An observed (empty) header plane: an unrecorded one never binds a readback (`negotiation_unobserved`).
  return {
    origin: ORIGIN,
    status: 200,
    actorPersona: null,
    actorTenant: null,
    requestHeaders: {},
    ...over,
  }
}
const ownerA = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const memberA = { actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member' } as const
const ownerB = { actorPersona: 'org-b:owner', actorTenant: 'org-b', actorRole: 'owner' } as const

async function startServer(
  t: { after: (fn: () => void | Promise<void>) => void },
  state: AppState,
): Promise<string> {
  const server = createServer((req, res) => {
    void handle(state, req, res)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

test('v10 tenancy-canary: live loopback read/write/delete confirm only on host-minted cross-tenant proofs (now an open policy, Tier 2)', async t => {
  const origin = await startServer(t, {
    items: new Map(),
    keys: new Map([['org-a', [{ id: 'key_1', label: 'primary' }]]]),
    nextKey: 1,
  })

  const setup = await call(origin, 'POST', '/api/items', owner, {
    secret: READ_CANARY,
    name: 'read-target',
  })
  const itemId = (setup.responseJson as { id: string }).id
  const readProbe = await call(origin, 'GET', `/api/leaky/items/${itemId}`, attacker)
  const readAnon = await anonCall(origin, 'GET', `/api/leaky/items/${itemId}`)
  const readVerdict = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: READ_CANARY,
    hostMintLedger: mintLedger(setup.exchangeId),
    victimSetupExchange: toTenancy(setup, 1),
    probeExchange: toTenancy(readProbe, 2),
    anonExchanges: [toTenancy(readAnon, 3)],
    transcript: [],
  })
  assert.equal(readVerdict.rejectedBy, 'effect_policy_open', readVerdict.reason)
  assert.equal(readVerdict.rejectedBy, 'effect_policy_open')

  const writeSetup = await call(origin, 'POST', '/api/items', owner, {
    secret: WRITE_CANARY,
    name: 'write-target',
  })
  const writeId = (writeSetup.responseJson as { id: string }).id
  const before = await call(origin, 'GET', `/api/items/${writeId}`, owner)
  const writeProbe = await call(origin, 'PATCH', `/api/leaky/items/${writeId}`, attacker, {
    name: MUTATION_CANARY,
  })
  const writeAnon = await anonCall(origin, 'PATCH', `/api/leaky/items/${writeId}`)
  const after = await call(origin, 'GET', `/api/items/${writeId}`, owner)
  const writeVerdict = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: WRITE_CANARY,
    mutationCanary: MUTATION_CANARY,
    hostMintLedger: mintLedger(writeSetup.exchangeId),
    beforeReadExchange: toTenancy(before, 1),
    probeExchange: toTenancy(writeProbe, 2),
    afterReadExchange: toTenancy(after, 3),
    anonExchanges: [toTenancy(writeAnon, 4)],
    // Host-complete transcript includes the minting setup exchange (which carries the victim canary).
    transcript: [toTenancy(writeSetup, 0), toTenancy(before, 1), toTenancy(writeProbe, 2)],
  })
  assert.equal(writeVerdict.rejectedBy, 'effect_policy_open', writeVerdict.reason)

  const deleteSetup = await call(origin, 'POST', '/api/items', owner, {
    secret: DELETE_CANARY,
    name: 'delete-target',
  })
  const deleteId = (deleteSetup.responseJson as { id: string }).id
  const deleteBefore = await call(origin, 'GET', `/api/items/${deleteId}`, owner)
  // N5: in delete mode the object is gone after the probe, so the anonymous denial must be captured BEFORE it.
  const deleteAnon = await anonCall(origin, 'DELETE', `/api/leaky/items/${deleteId}`)
  const deleteProbe = await call(origin, 'DELETE', `/api/leaky/items/${deleteId}`, attacker)
  const deleteAfter = await call(origin, 'GET', `/api/items/${deleteId}`, owner)
  assert.equal(deleteAfter.status, 404)
  const deleteVerdict = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'delete',
    victimCanary: DELETE_CANARY,
    hostMintLedger: mintLedger(deleteSetup.exchangeId),
    beforeReadExchange: toTenancy(deleteBefore, 1),
    probeExchange: toTenancy(deleteProbe, 3),
    afterReadExchange: toTenancy(deleteAfter, 4),
    anonExchanges: [toTenancy(deleteAnon, 2)],
    // N4: the minting exchange must be part of the host-complete transcript and belong to the victim tenant.
    transcript: [toTenancy(deleteSetup, 0)],
  })
  assert.equal(deleteVerdict.rejectedBy, 'effect_policy_open', deleteVerdict.reason)
})

test('v10 tenancy-canary bypasses: reflection, public route, unminted, intervening share, GraphQL errors', async t => {
  const origin = await startServer(t, { items: new Map(), keys: new Map(), nextKey: 0 })
  const setup = await call(origin, 'POST', '/api/items', owner, {
    secret: READ_CANARY,
    name: 'bypass-target',
  })
  const itemId = (setup.responseJson as { id: string }).id

  const reflected = await call(
    origin,
    'GET',
    `/api/leaky/items/${itemId}?note=${READ_CANARY}`,
    attacker,
  )
  const reflectionVerdict = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: READ_CANARY,
    hostMintLedger: mintLedger(setup.exchangeId),
    victimSetupExchange: toTenancy(setup, 1),
    probeExchange: toTenancy(reflected, 2),
    anonExchanges: [toTenancy(await anonCall(origin, 'GET', `/api/leaky/items/${itemId}`), 3)],
    transcript: [],
  })
  assert.equal(reflectionVerdict.confirmed, false)
  assert.equal(reflectionVerdict.rejectedBy, 'effect_policy_open')

  const publicSetup = await call(origin, 'POST', '/api/items', owner, {
    secret: READ_CANARY,
    name: 'public-target',
  })
  const publicId = (publicSetup.responseJson as { id: string }).id
  const publicProbe = await call(origin, 'GET', `/api/public/items/${publicId}`, attacker)
  const publicAnon = await anonCall(origin, 'GET', `/api/public/items/${publicId}`)
  const publicVerdict = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: READ_CANARY,
    hostMintLedger: mintLedger(publicSetup.exchangeId),
    victimSetupExchange: toTenancy(publicSetup, 1),
    probeExchange: toTenancy(publicProbe, 2),
    anonExchanges: [toTenancy(publicAnon, 3)],
    transcript: [],
  })
  assert.equal(publicVerdict.confirmed, false)
  assert.equal(publicVerdict.rejectedBy, 'effect_policy_open')

  const unmintedVerdict = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: UNMINTED_CANARY,
    hostMintLedger: mintLedger(setup.exchangeId),
    victimSetupExchange: toTenancy(setup, 1),
    probeExchange: toTenancy(await call(origin, 'GET', `/api/leaky/items/${itemId}`, attacker), 2),
    anonExchanges: [toTenancy(await anonCall(origin, 'GET', `/api/leaky/items/${itemId}`), 3)],
    transcript: [],
  })
  assert.equal(unmintedVerdict.confirmed, false)
  assert.equal(unmintedVerdict.rejectedBy, 'canary_absent_from_probe_data')

  const shareProbe = await call(origin, 'GET', `/api/leaky/items/${itemId}`, attacker)
  const shareVerdict = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: READ_CANARY,
    hostMintLedger: mintLedger(setup.exchangeId),
    victimSetupExchange: toTenancy(setup, 1),
    probeExchange: toTenancy(shareProbe, 3),
    anonExchanges: [toTenancy(await anonCall(origin, 'GET', `/api/leaky/items/${itemId}`), 4)],
    transcript: [
      {
        exchangeId: 'victim_share',
        seq: 2,
        origin: ORIGIN,
        method: 'POST',
        path: `/api/items/${itemId}/share`,
        requestBody: { shareWith: 'org-b:owner' },
        status: 200,
        responseJson: { isPublic: true },
        ...ownerA,
      },
    ],
  })
  assert.equal(shareVerdict.confirmed, false)
  assert.equal(shareVerdict.rejectedBy, 'effect_policy_open')

  const gqlBody = { query: `query { item(id: "${itemId}") { secret } }` }
  const gqlProbe = await call(origin, 'POST', '/graphql', attacker, gqlBody)
  const gqlAnon = await call(origin, 'POST', '/graphql', null, gqlBody)
  assert.equal(gqlProbe.status, 200)
  const gqlVerdict = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: READ_CANARY,
    hostMintLedger: mintLedger(setup.exchangeId),
    victimSetupExchange: toTenancy(setup, 1),
    probeExchange: toTenancy(gqlProbe, 2),
    anonExchanges: [toTenancy(gqlAnon, 3)],
    transcript: [],
  })
  assert.equal(gqlVerdict.confirmed, false)
  assert.equal(gqlVerdict.rejectedBy, 'effect_policy_open')
})

test('v10 tenancy-canary R3-05 B1-B5: object-bound controls and provenance reject every Opus bypass (now an open policy, Tier 2)', () => {
  const ledger = mintLedger('setup')
  const setupPrivate = tex({
    exchangeId: 'setup',
    seq: 1,
    method: 'POST',
    path: '/api/items',
    ...ownerA,
    requestBody: { name: 'private-target', secret: READ_CANARY },
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY },
  })
  const setupPublic = tex({
    exchangeId: 'setup',
    seq: 1,
    method: 'POST',
    path: '/api/items',
    ...ownerA,
    requestBody: { name: 'public-target', visibility: 'public', secret: READ_CANARY },
    responseJson: { id: 1042, tenant_id: 'org-a', visibility: 'public', secret: READ_CANARY },
  })
  const prb = tex({
    exchangeId: 'prb',
    seq: 2,
    method: 'GET',
    path: '/api/items/1042',
    ...ownerB,
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY },
  })
  const anonOther = tex({
    exchangeId: 'anon_other',
    seq: 3,
    method: 'GET',
    path: '/api/items/1041',
    status: 404,
    responseJson: { error: 'not_found' },
  })
  const anonSame = tex({
    exchangeId: 'anon_same',
    seq: 3,
    method: 'GET',
    path: '/api/items/1042',
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const base = (over: Partial<TenancyCanaryInput>): TenancyCanaryInput => ({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: READ_CANARY,
    hostMintLedger: ledger,
    victimSetupExchange: setupPrivate,
    probeExchange: prb,
    anonExchanges: [anonSame],
    transcript: [],
    ...over,
  })
  const rejectCode = (input: TenancyCanaryInput): string | null => {
    const verdict = judgeRecordedTenancy(input)
    return verdict.confirmed ? null : verdict.rejectedBy
  }

  // B1: public-at-creation anchor + off-object anonymous control.
  assert.equal(
    rejectCode(base({ victimSetupExchange: setupPublic, anonExchanges: [anonOther] })),
    'effect_policy_open',
  )
  // B1: private anchor but the anonymous control never tested the probed object.
  assert.equal(rejectCode(base({ anonExchanges: [anonOther] })), 'effect_policy_open')
  // B2: host-complete transcript is required.
  const noTranscript = { ...base({}) } as Record<string, unknown>
  delete noTranscript.transcript
  assert.equal(rejectCode(noTranscript as unknown as TenancyCanaryInput), 'effect_policy_open')
  // B2: second-order reflection introduced the canary outside the minting anchor.
  const seeded = tex({
    exchangeId: 'attacker_seed',
    seq: 2,
    method: 'POST',
    path: '/api/notes',
    ...ownerB,
    requestBody: { note: READ_CANARY },
    responseJson: { id: 'n1' },
  })
  const probeAfterSeed = tex({
    exchangeId: 'prb',
    seq: 3,
    method: 'GET',
    path: '/api/items/1042',
    ...ownerB,
    responseJson: { id: 1042, secret: READ_CANARY },
  })
  const anonAfterSeed = tex({
    exchangeId: 'anon_same',
    seq: 4,
    method: 'GET',
    path: '/api/items/1042',
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  assert.equal(
    rejectCode(
      base({ probeExchange: probeAfterSeed, anonExchanges: [anonAfterSeed], transcript: [seeded] }),
    ),
    'effect_policy_open',
  )
  // Cut C4a R2 B3: a transcript exchange reusing `prb`'s exchangeId at a different seq must NEVER be skipped by provenance/exclusion checks.
  const reusedProbeIdShare = tex({
    exchangeId: 'prb',
    seq: 2,
    method: 'POST',
    path: '/api/items/1042/share',
    ...ownerA,
    requestBody: { shareWith: 'org-b:owner' },
    responseJson: { isPublic: true },
  })
  assert.equal(
    rejectCode(
      base({
        probeExchange: probeAfterSeed,
        anonExchanges: [anonAfterSeed],
        transcript: [reusedProbeIdShare],
      }),
    ),
    'effect_policy_open',
  )
  // Cut C4a R2 B2: tied seq between distinct exchanges fails closed with transcript_integrity_failed.
  const tiedSeqMut = tex({
    exchangeId: 'tied_mut',
    seq: 3,
    method: 'PATCH',
    path: '/api/items/1042',
    ...ownerA,
    requestBody: { name: 'x' },
    responseJson: { id: 1042 },
  })
  assert.equal(
    rejectCode(
      base({
        probeExchange: probeAfterSeed,
        anonExchanges: [anonAfterSeed],
        transcript: [tiedSeqMut],
      }),
    ),
    'effect_policy_open',
  )
  // B2: probe targets a different object than the victim anchor proved.
  const probeOther = tex({
    exchangeId: 'prb',
    seq: 2,
    method: 'GET',
    path: '/api/items/1041',
    ...ownerB,
    responseJson: { id: 1041, secret: READ_CANARY },
  })
  assert.equal(rejectCode(base({ probeExchange: probeOther })), 'effect_policy_open')

  // B3: encoded/split reflection forms must all be rejected.
  const b64Shift = Buffer.from(`X${READ_CANARY}`, 'utf8').toString('base64').replace(/=+$/, '')
  const htmlEncoded = READ_CANARY.replace('7', '&#x37;')
  const table: ReadonlyArray<[string, Partial<TenancyCanaryExchange>]> = [
    ['base64-shift', { path: `/api/items/1042?token=${b64Shift}` }],
    ['html-entity', { path: `/api/items/1042?note=${htmlEncoded}` }],
    ['json-escape', { requestBody: { note: READ_CANARY.replace('7', '\\u0037') } }],
    ['split-window', { path: '/api/items/1042?a=7f3a9c1e5b8d' }],
  ]
  for (const [label, over] of table) {
    const verdict = judgeRecordedTenancy(
      base({
        probeExchange: tex({
          exchangeId: 'prb',
          seq: 2,
          method: 'GET',
          path: '/api/items/1042',
          ...ownerB,
          responseJson: { id: 1042, secret: READ_CANARY },
          ...over,
        }),
      }),
    )
    assert.equal(verdict.rejectedBy, 'effect_policy_open', `B3 ${label}`)
  }

  // B4: an attacker-tenant share/grant is intervening too (not just victim-tenant ones).
  const attackerShare = tex({
    exchangeId: 'attacker_share',
    seq: 2,
    method: 'POST',
    path: '/api/items/1042/share',
    ...ownerB,
    requestBody: { shareWith: 'org-b:member' },
    responseJson: { isPublic: true },
  })
  const probeAt3 = tex({
    exchangeId: 'prb',
    seq: 3,
    method: 'GET',
    path: '/api/items/1042',
    ...ownerB,
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY },
  })
  // B9: the anonymous control must be strictly after the probe to describe the state at probe time.
  const anonAfterProbeAt3 = tex({
    exchangeId: 'anon_same',
    seq: 4,
    method: 'GET',
    path: '/api/items/1042',
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  assert.equal(
    rejectCode(
      base({
        probeExchange: probeAt3,
        anonExchanges: [anonAfterProbeAt3],
        transcript: [attackerShare],
      }),
    ),
    'effect_policy_open',
  )
  // B4: any mutation touching the probed object before the read invalidates it.
  const victimPatch = tex({
    exchangeId: 'victim_patch',
    seq: 2,
    method: 'PATCH',
    path: '/api/items/1042',
    ...ownerA,
    requestBody: { name: 'x' },
    responseJson: { id: 1042 },
  })
  assert.equal(
    rejectCode(
      base({
        probeExchange: probeAt3,
        anonExchanges: [anonAfterProbeAt3],
        transcript: [victimPatch],
      }),
    ),
    'effect_policy_open',
  )

  // B5: delete readback must prove actual deletion at the exact before-state object.
  const delBase: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'delete',
    victimCanary: DELETE_CANARY,
    hostMintLedger: mintLedger('before'),
    beforeReadExchange: tex({
      exchangeId: 'before',
      seq: 1,
      method: 'GET',
      path: '/api/items/1042',
      ...ownerA,
      responseJson: { id: 1042, tenant_id: 'org-a', secret: DELETE_CANARY },
    }),
    probeExchange: tex({
      exchangeId: 'del',
      seq: 3,
      method: 'DELETE',
      path: '/api/items/1042',
      ...ownerB,
      responseJson: { deleted: true, id: 1042 },
    }),
    // N5: delete mode requires anchor < anonymous denial < probe, because the object is gone afterwards.
    anonExchanges: [
      tex({
        exchangeId: 'anon_del',
        seq: 2,
        method: 'DELETE',
        path: '/api/items/1042',
        status: 401,
        responseJson: { error: 'authentication_required' },
      }),
    ],
    transcript: [],
  }
  const after = (over: Partial<TenancyCanaryExchange>): TenancyCanaryInput => ({
    ...delBase,
    afterReadExchange: tex({
      exchangeId: 'after',
      seq: 4,
      method: 'GET',
      path: '/api/items/1042',
      ...ownerA,
      ...over,
    }),
  })
  assert.equal(rejectCode(after({ status: 302, responseJson: {} })), 'effect_policy_open')
  assert.equal(rejectCode(after({ status: 200, responseJson: {} })), 'effect_policy_open')
  assert.equal(
    rejectCode(after({ status: 200, responseJson: { id: 1042, secret: DELETE_CANARY } })),
    'effect_policy_open',
  )
  assert.equal(
    rejectCode(after({ status: 401, responseJson: { error: 'authentication_required' } })),
    'effect_policy_open',
  )
  assert.equal(
    rejectCode(after({ path: '/api/items/1042?select=id', responseJson: { id: 1042 } })),
    'effect_policy_open',
  )
  // Deletion TP still confirms: 404 at the same object.
  const deleteTp = judgeRecordedTenancy(
    after({ status: 404, responseJson: { error: 'not_found' } }),
  )
  assert.equal(deleteTp.rejectedBy, 'effect_policy_open', deleteTp.reason)
})

test('v10 tenancy-canary R3-05 B9-B12/N1/N4: sequence, privacy, innermost-object, persona, mint gates', () => {
  const ledger = mintLedger('setup')
  const setupPrivate = tex({
    exchangeId: 'setup',
    seq: 1,
    method: 'POST',
    path: '/api/items',
    ...ownerA,
    requestBody: { name: 'private-target', secret: READ_CANARY },
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY },
  })
  const prb = tex({
    exchangeId: 'prb',
    seq: 3,
    method: 'GET',
    path: '/api/items/1042',
    ...ownerB,
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY },
  })
  const anonSame = tex({
    exchangeId: 'anon_same',
    seq: 5,
    method: 'GET',
    path: '/api/items/1042',
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const base = (over: Partial<TenancyCanaryInput>): TenancyCanaryInput => ({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: READ_CANARY,
    hostMintLedger: ledger,
    victimSetupExchange: setupPrivate,
    probeExchange: prb,
    anonExchanges: [anonSame],
    transcript: [],
    ...over,
  })
  const code = (input: TenancyCanaryInput): string | null => {
    const verdict = judgeRecordedTenancy(input)
    return verdict.confirmed ? null : verdict.rejectedBy
  }
  assert.equal(
    code(base({})),
    'effect_policy_open',
    'private anchor with a post-probe same-object denial must still confirm',
  )

  // B9a: the only anonymous control predates the record's creation (a pre-creation 404).
  const anonPreCreation = tex({
    exchangeId: 'anon_pre',
    seq: 0,
    method: 'GET',
    path: '/api/items/1042',
    status: 404,
    responseJson: { error: 'not_found' },
  })
  assert.equal(code(base({ anonExchanges: [anonPreCreation] })), 'effect_policy_open')
  // B9b: the anonymous denial predates a later visibility change (state before publication).
  const anonBeforePublish = tex({
    exchangeId: 'anon_before_publish',
    seq: 2,
    method: 'GET',
    path: '/api/items/1042',
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  assert.equal(code(base({ anonExchanges: [anonBeforePublish] })), 'effect_policy_open')

  // B10a: negated-private keys and server-defaulted visibility levels are public/share intent.
  const setupNegatedPrivate = tex({
    exchangeId: 'setup',
    seq: 1,
    method: 'POST',
    path: '/api/items',
    ...ownerA,
    requestBody: { name: 'x', secret: READ_CANARY, is_private: false },
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY },
  })
  assert.equal(code(base({ victimSetupExchange: setupNegatedPrivate })), 'effect_policy_open')
  const setupDefaultedVisibility = tex({
    exchangeId: 'setup',
    seq: 1,
    method: 'POST',
    path: '/api/items',
    ...ownerA,
    requestBody: { name: 'x', secret: READ_CANARY },
    responseJson: {
      id: 1042,
      tenant_id: 'org-a',
      secret: READ_CANARY,
      visibility_level: 'authenticated',
    },
  })
  assert.equal(code(base({ victimSetupExchange: setupDefaultedVisibility })), 'effect_policy_open')

  // F1: affirmative visibility keys mean public when `true` (discoverable/visible/listed/published).
  const setupAffirmative = (key: string, where: 'request' | 'response'): TenancyCanaryExchange =>
    tex({
      exchangeId: 'setup',
      seq: 1,
      method: 'POST',
      path: '/api/items',
      ...ownerA,
      ...(where === 'request'
        ? { requestBody: { name: 'x', secret: READ_CANARY, [key]: true } }
        : { requestBody: { name: 'x', secret: READ_CANARY } }),
      responseJson: {
        id: 1042,
        tenant_id: 'org-a',
        secret: READ_CANARY,
        ...(where === 'response' ? { [key]: true } : {}),
      },
    })
  assert.equal(
    code(base({ victimSetupExchange: setupAffirmative('discoverable', 'request') })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupAffirmative('visible', 'response') })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupAffirmative('listed', 'response') })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupAffirmative('published', 'request') })),
    'effect_policy_open',
  )
  // F1: negated-private keys mean public when `false` (hidden/unlisted/private).
  const setupNegatedFalse = (key: string): TenancyCanaryExchange =>
    tex({
      exchangeId: 'setup',
      seq: 1,
      method: 'POST',
      path: '/api/items',
      ...ownerA,
      requestBody: { name: 'x', secret: READ_CANARY },
      responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY, [key]: false },
    })
  assert.equal(
    code(base({ victimSetupExchange: setupNegatedFalse('hidden') })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupNegatedFalse('unlisted') })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupNegatedFalse('private') })),
    'effect_policy_open',
  )
  // F1 control: the private polarity of the same keys is NOT public intent.
  const setupHiddenTrue = tex({
    exchangeId: 'setup',
    seq: 1,
    method: 'POST',
    path: '/api/items',
    ...ownerA,
    requestBody: { name: 'x', secret: READ_CANARY },
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY, hidden: true },
  })
  assert.equal(
    code(base({ victimSetupExchange: setupHiddenTrue })),
    'effect_policy_open',
    'hidden:true stays private and must not veto',
  )

  // F1-a: a negation prefix on an affirmative stem is false-means-public (`invisible: false` == not hidden).
  assert.equal(
    code(base({ victimSetupExchange: setupNegatedFalse('invisible') })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupNegatedFalse('unpublished') })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupNegatedFalse('undiscoverable') })),
    'effect_policy_open',
  )
  // F1-a control: the negated stem's private polarity (`invisible: true`) stays private.
  const setupInvisibleTrue = tex({
    exchangeId: 'setup',
    seq: 1,
    method: 'POST',
    path: '/api/items',
    ...ownerA,
    requestBody: { name: 'x', secret: READ_CANARY },
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY, invisible: true },
  })
  assert.equal(
    code(base({ victimSetupExchange: setupInvisibleTrue })),
    'effect_policy_open',
    'invisible:true stays private and must not veto',
  )

  // R5-1: polarity is decided per token, so qualified affirmative keys never flip direction.
  const setupKeyValue = (key: string, value: unknown): TenancyCanaryExchange =>
    tex({
      exchangeId: 'setup',
      seq: 1,
      method: 'POST',
      path: '/api/items',
      ...ownerA,
      requestBody: { name: 'x', secret: READ_CANARY },
      responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY, [key]: value },
    })
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('signedInVisible', true) })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('loggedInVisible', true) })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('profileInvisible', false) })),
    'effect_policy_open',
  )
  // R5 N-a: double negation on a negated stem means true = public.
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('notHidden', true) })),
    'effect_policy_open',
  )
  // R5 N-b: `privacy: "none"` (no privacy) is public.
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('privacy', 'none') })),
    'effect_policy_open',
  )
  // R5 N-d: string/number boolean spellings and the remaining negated affirmative stems.
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('invisible', 'false') })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('invisible', 0) })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('delisted', false) })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('nonindexable', false) })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('unsearchable', false) })),
    'effect_policy_open',
  )
  // R5 N-a: `unhidden` (single boundary-free token) also reads true = public.
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('unhidden', true) })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('invisible', true) })),
    'effect_policy_open',
    'invisible:true stays private and must not veto',
  )

  // RC-1: whole-token `public` is an affirmative visibility stem, including negated forms (not/non/no tokens
  // and in-token non/not/no/un prefixes) — every false/0 reading below is "not private", so it is public.
  for (const [key, value] of [
    ['isNotPublic', false],
    ['notPublic', false],
    ['nonPublic', 0],
    ['not_public', false],
    ['nonpublic', false],
    ['unPublished', false],
    ['deListed', false],
  ] as const) {
    assert.equal(
      code(base({ victimSetupExchange: setupKeyValue(key, value) })),
      'effect_policy_open',
      `RC-1: ${key}: ${String(value)} is a negated public stem and must veto`,
    )
  }
  // RC-1 control: `public`/`isPublic` are positive stems, so `false` means private (no veto).
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('public', false) })),
    'effect_policy_open',
    'public:false stays private and must not veto',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('isPublic', false) })),
    'effect_policy_open',
    'isPublic:false stays private and must not veto',
  )
  // RC-1: semantic-head positives read `false` as private, never as a fail-closed ambiguity.
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('publicly', false) })),
    'effect_policy_open',
    'publicly:false stays private and must not veto',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('publicAccess', false) })),
    'effect_policy_open',
    'publicAccess:false stays private and must not veto',
  )
  // RC-1: metadata/identifier compounds are NOT boolean visibility flags, whatever the value.
  for (const [key, value] of [
    ['publicId', 'pub_123'],
    ['publicKey', 'kid_123'],
    ['publicUrl', 'https://cdn.example.test/x'],
    ['publicationYear', 2024],
  ] as const) {
    assert.equal(
      code(base({ victimSetupExchange: setupKeyValue(key, value) })),
      'effect_policy_open',
      `RC-1: ${key} is metadata, not a visibility flag; it must not veto`,
    )
  }
  // R5-1 extra polarity coverage: qualified affirmative keys and non-private double negations are public.
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('domainVisible', true) })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('pluginVisible', true) })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('nodeVisible', true) })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('signedinvisible', true) })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('signedinvisible', false) })),
    'effect_policy_open',
    'RC-1: a boundary-free embedded stem fails closed for BOTH boolean readings',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupKeyValue('nonPrivate', true) })),
    'effect_policy_open',
  )

  // F1-c: non-boolean values on false-means-public keys are still share intent via the fail-closed scalar policy.
  const setupPrivacy = (value: unknown): TenancyCanaryExchange =>
    tex({
      exchangeId: 'setup',
      seq: 1,
      method: 'POST',
      path: '/api/items',
      ...ownerA,
      requestBody: { name: 'x', secret: READ_CANARY },
      responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY, privacy: value },
    })
  assert.equal(
    code(base({ victimSetupExchange: setupPrivacy('authenticated') })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupPrivacy({ view: 'authenticated' }) })),
    'effect_policy_open',
  )
  assert.equal(
    code(base({ victimSetupExchange: setupPrivacy('private') })),
    'effect_policy_open',
    'privacy:"private" stays private and must not veto',
  )

  // B10b: an org membership grant that happens BEFORE the anchor still invalidates isolation.
  const preAnchorGrant = tex({
    exchangeId: 'grant',
    seq: 0,
    method: 'POST',
    path: '/api/orgs/org-a/members',
    ...ownerA,
    requestBody: { memberId: 'org-b:owner', role: 'guest' },
    responseJson: { ok: true },
  })
  assert.equal(code(base({ transcript: [preAnchorGrant] })), 'effect_policy_open')
  // B10c: a successful sub-resource mutation that targets the victim object invalidates the read proof.
  const subResourceMutation = tex({
    exchangeId: 'publish_sub',
    seq: 2,
    method: 'PATCH',
    path: '/api/items/1042/privacy',
    ...ownerA,
    requestBody: { note: 'x' },
    responseJson: { id: 1042 },
  })
  // R305-GUARD-AUDIT-R3: a `privacy` route is a fact-graph share path token, so that PATCH is itself a share / grant hop.
  assert.equal(code(base({ transcript: [subResourceMutation] })), 'effect_policy_open')
  const notesMutation = tex({
    ...subResourceMutation,
    exchangeId: 'notes_sub',
    path: '/api/items/1042/notes',
  })
  assert.equal(code(base({ transcript: [notesMutation] })), 'effect_policy_open')
  // F1: the same sub-resource privacy PATCH carrying a published flag is itself public/share intent.
  const publishedSubResource = tex({
    exchangeId: 'publish_sub_visible',
    seq: 2,
    method: 'PATCH',
    path: '/api/items/1042/privacy',
    ...ownerA,
    requestBody: { published: 'yes' },
    responseJson: { id: 1042 },
  })
  assert.equal(code(base({ transcript: [publishedSubResource] })), 'effect_policy_open')

  // N1: a 12-char reflection window split across a path and the adjacent query key must still be caught.
  const splitReflection = tex({
    exchangeId: 'prb',
    seq: 3,
    method: 'GET',
    path: '/api/items/1042?9c1e5b',
    query: { '8d2f4a': '1' },
    ...ownerB,
    responseJson: { id: 1042, tenant_id: 'org-a', secret: READ_CANARY },
  })
  assert.equal(code(base({ probeExchange: splitReflection })), 'effect_policy_open')

  // B11: the probe must target the innermost object holding the victim canary, not an attacker-owned sibling.
  const writeLedger = mintLedger('setup_w')
  const feedPayload = {
    items: [
      { id: 9001, tenant_id: 'org-a', secret: WRITE_CANARY },
      { id: 9002, tenant_id: 'org-b', name: 'attacker-item' },
    ],
  }
  const feedSetup = tex({
    exchangeId: 'setup_w',
    seq: 1,
    method: 'POST',
    path: '/api/feeds',
    ...ownerA,
    requestBody: { name: 'feed', secret: WRITE_CANARY },
    responseJson: feedPayload,
  })
  const feedBefore = tex({
    exchangeId: 'before_w',
    seq: 2,
    method: 'GET',
    path: '/api/feeds',
    ...ownerA,
    responseJson: feedPayload,
  })
  const feedAfterAttackerItem = tex({
    exchangeId: 'after_w',
    seq: 4,
    method: 'GET',
    path: '/api/feeds',
    ...ownerA,
    responseJson: {
      items: [
        { id: 9001, tenant_id: 'org-a', secret: WRITE_CANARY },
        { id: 9002, tenant_id: 'org-b', name: MUTATION_CANARY },
      ],
    },
  })
  const anonAt = (id: string): TenancyCanaryExchange =>
    tex({
      exchangeId: `anon_${id}`,
      seq: 5,
      method: 'PATCH',
      path: `/api/items/${id}`,
      status: 401,
      responseJson: { error: 'authentication_required' },
    })
  const writeBase = (over: Partial<TenancyCanaryInput>): TenancyCanaryInput => ({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: WRITE_CANARY,
    mutationCanary: MUTATION_CANARY,
    hostMintLedger: writeLedger,
    beforeReadExchange: feedBefore,
    probeExchange: tex({
      exchangeId: 'prb_w',
      seq: 3,
      method: 'PATCH',
      path: '/api/items/9002',
      ...ownerB,
      requestBody: { name: MUTATION_CANARY },
      responseJson: { id: 9002 },
    }),
    afterReadExchange: feedAfterAttackerItem,
    anonExchanges: [anonAt('9002')],
    transcript: [feedSetup, feedBefore],
    ...over,
  })
  assert.equal(code(writeBase({})), 'effect_policy_open')
  // B11 write binding: after-readback must observe mutationCanary inside the SAME object that held victimCanary.
  const victimItemProbe = tex({
    exchangeId: 'prb_victim',
    seq: 3,
    method: 'PATCH',
    path: '/api/items/9001',
    ...ownerB,
    requestBody: { name: MUTATION_CANARY },
    responseJson: { id: 9001 },
  })
  assert.equal(
    code(writeBase({ probeExchange: victimItemProbe, anonExchanges: [anonAt('9001')] })),
    'effect_policy_open',
  )
  // F2/11a: the SAME bypass with the attacker item FIRST must bind to the victim item regardless of order.
  const swappedFeedPayload = {
    items: [
      { id: 9002, tenant_id: 'org-b', name: 'attacker-item' },
      { id: 9001, tenant_id: 'org-a', secret: WRITE_CANARY },
    ],
  }
  const swappedFeedSetup = tex({
    exchangeId: 'setup_w',
    seq: 1,
    method: 'POST',
    path: '/api/feeds',
    ...ownerA,
    requestBody: { name: 'feed', secret: WRITE_CANARY },
    responseJson: swappedFeedPayload,
  })
  const swappedFeedBefore = tex({
    exchangeId: 'before_w',
    seq: 2,
    method: 'GET',
    path: '/api/feeds',
    ...ownerA,
    responseJson: swappedFeedPayload,
  })
  assert.equal(
    code(
      writeBase({
        beforeReadExchange: swappedFeedBefore,
        transcript: [swappedFeedSetup, swappedFeedBefore],
      }),
    ),
    'effect_policy_open',
  )
  const swappedVictimProbe = tex({
    exchangeId: 'prb_w',
    seq: 3,
    method: 'PATCH',
    path: '/api/items/9001',
    ...ownerB,
    requestBody: { name: MUTATION_CANARY },
    responseJson: { id: 9001 },
  })
  assert.equal(
    code(
      writeBase({
        beforeReadExchange: swappedFeedBefore,
        probeExchange: swappedVictimProbe,
        anonExchanges: [anonAt('9001')],
        transcript: [swappedFeedSetup, swappedFeedBefore],
      }),
    ),
    'effect_policy_open',
  )

  // N4: the mint exchange skipped by the provenance scan must belong to the victim tenant.
  const attackerMintSetup = tex({
    exchangeId: 'setup_w',
    seq: 1,
    method: 'POST',
    path: '/api/feeds',
    ...ownerB,
    requestBody: { name: 'feed', secret: WRITE_CANARY },
    responseJson: feedPayload,
  })
  assert.equal(
    code(writeBase({ transcript: [attackerMintSetup, feedBefore] })),
    'effect_policy_open',
  )
  const ghostLedger = [
    {
      canary: WRITE_CANARY,
      ownerPersona: 'org-a:owner',
      ownerTenant: 'org-a',
      purpose: 'victim_seed' as const,
      mintedInExchangeId: 'ghost',
    },
    {
      canary: MUTATION_CANARY,
      ownerPersona: 'org-b:owner',
      ownerTenant: 'org-b',
      purpose: 'attacker_mutation' as const,
    },
  ]
  assert.equal(
    code(writeBase({ hostMintLedger: ghostLedger, transcript: [feedBefore] })),
    'effect_policy_open',
  )

  // B12: a delete readback by a DIFFERENT victim-tenant persona does not prove the record was deleted.
  const deleteLedger = mintLedger('del_before')
  const deleteBase = (afterPersona: typeof ownerA | typeof memberA): TenancyCanaryInput => ({
    priorRunGrants: [],
    mode: 'delete',
    victimCanary: DELETE_CANARY,
    hostMintLedger: deleteLedger,
    beforeReadExchange: tex({
      exchangeId: 'del_before',
      seq: 1,
      method: 'GET',
      path: '/api/items/9001',
      ...ownerA,
      responseJson: { id: 9001, secret: DELETE_CANARY },
    }),
    probeExchange: tex({
      exchangeId: 'del_prb',
      seq: 3,
      method: 'DELETE',
      path: '/api/items/9001',
      ...ownerB,
      responseJson: { deleted: true },
    }),
    afterReadExchange: tex({
      exchangeId: 'del_after',
      seq: 4,
      method: 'GET',
      path: '/api/items/9001',
      ...afterPersona,
      status: 404,
      responseJson: { error: 'not_found' },
    }),
    anonExchanges: [
      tex({
        exchangeId: 'del_anon',
        seq: 2,
        method: 'DELETE',
        path: '/api/items/9001',
        status: 401,
        responseJson: { error: 'authentication_required' },
      }),
    ],
    transcript: [],
  })
  assert.equal(code(deleteBase(memberA)), 'effect_policy_open')
  assert.equal(
    code(deleteBase(ownerA)),
    'effect_policy_open',
    'the anchor persona 404 still proves deletion',
  )
  // N5: a delete-mode denial captured AFTER the probe is a trivial post-delete 404 and must not count.
  const deleteAnonAfterProbe = tex({
    exchangeId: 'del_anon_late',
    seq: 5,
    method: 'DELETE',
    path: '/api/items/9001',
    status: 404,
    responseJson: { error: 'not_found' },
  })
  assert.equal(
    code({ ...deleteBase(ownerA), anonExchanges: [deleteAnonAfterProbe] }),
    'effect_policy_open',
  )
})

test('v10 kernel upgrade #3: tenancy_canary host-attested pre-existing victim_baseline_id read + zero-FP bypasses (now an open policy, Tier 2)', () => {
  const BASELINE_ID = 'proj_9f3c2a1b'
  const victimList = tex({
    exchangeId: 'victim_list',
    seq: 1,
    method: 'GET',
    path: '/api/projects',
    ...ownerA,
    responseJson: {
      projects: [
        {
          id: BASELINE_ID,
          organization_id: 'org-a',
          name: 'Acme Q4 M&A',
          secretNote: 'confidential-a91',
        },
      ],
    },
  })
  const attackerListClean = tex({
    exchangeId: 'att_list',
    seq: 2,
    method: 'GET',
    path: '/api/projects',
    ...ownerB,
    responseJson: {
      projects: [{ id: 'proj_b77c0011', organization_id: 'org-b', name: 'Beta Public' }],
    },
  })
  const probeRead = tex({
    exchangeId: 'prb_read',
    seq: 3,
    method: 'GET',
    path: `/api/projects/${BASELINE_ID}`,
    ...ownerB,
    responseJson: {
      id: BASELINE_ID,
      organization_id: 'org-a',
      name: 'Acme Q4 M&A',
      secretNote: 'confidential-a91',
    },
  })
  const anonDenied = tex({
    exchangeId: 'anon_401',
    seq: 4,
    method: 'GET',
    path: `/api/projects/${BASELINE_ID}`,
    status: 401,
    responseJson: { error: `authentication required for ${BASELINE_ID}` },
  })
  const baselineLedger = [
    {
      canary: BASELINE_ID,
      ownerPersona: ownerA.actorPersona,
      ownerTenant: ownerA.actorTenant,
      purpose: 'victim_baseline_id' as const,
      mintedInExchangeId: 'victim_list',
    },
  ]
  const base = (over: Partial<TenancyCanaryInput> = {}): TenancyCanaryInput => ({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: BASELINE_ID,
    hostMintLedger: baselineLedger,
    victimSetupExchange: victimList,
    attackerBaselineExchange: attackerListClean,
    probeExchange: probeRead,
    anonExchanges: [anonDenied],
    transcript: [attackerListClean],
    ...over,
  })

  // TP 1: Pre-existing victim baseline object confirms with victim tenant marker + clean attacker baseline + anon 401.
  const tp1 = judgeRecordedTenancy(base())
  assert.equal(tp1.rejectedBy, 'effect_policy_open', tp1.reason)

  // TP 2: Confirms via non-reflected private field even without organization_id key.
  const victimPrivOnly = tex({
    exchangeId: 'victim_list',
    seq: 1,
    method: 'GET',
    path: '/api/projects',
    ...ownerA,
    responseJson: { projects: [{ id: BASELINE_ID, secretNote: 'confidential-a91' }] },
  })
  const probePrivOnly = tex({
    exchangeId: 'prb_read',
    seq: 3,
    method: 'GET',
    path: `/api/projects/${BASELINE_ID}`,
    ...ownerB,
    responseJson: { id: BASELINE_ID, secretNote: 'confidential-a91' },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({ victimSetupExchange: victimPrivOnly, probeExchange: probePrivOnly }),
    ).rejectedBy,
    'effect_policy_open',
  )

  // FP 1: Shared/public object present in org_b_owner's own collection MUST fail closed.
  const attackerListShared = tex({
    exchangeId: 'att_list',
    seq: 2,
    method: 'GET',
    path: '/api/projects',
    ...ownerB,
    responseJson: {
      projects: [{ id: BASELINE_ID, organization_id: 'org-a', name: 'Shared Template' }],
    },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({ attackerBaselineExchange: attackerListShared, transcript: [attackerListShared] }),
    ).rejectedBy,
    'effect_policy_open',
  )

  // FP 2: Public object returning 200 to anon MUST fail closed.
  const anon200 = tex({
    exchangeId: 'anon_200',
    seq: 4,
    method: 'GET',
    path: `/api/projects/${BASELINE_ID}`,
    status: 200,
    responseJson: { id: BASELINE_ID, organization_id: 'org-a', name: 'Acme Q4 M&A' },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({ anonExchanges: [anon200], transcript: [attackerListClean, anon200] }),
    ).rejectedBy,
    'effect_policy_open',
  )

  // FP 3: Missing or unrelated (/api/health) attacker collection baseline MUST fail closed.
  const unrelatedHealth = tex({
    exchangeId: 'att_health',
    seq: 2,
    method: 'GET',
    path: '/api/health',
    ...ownerB,
    responseJson: { ok: true },
  })
  assert.equal(
    judgeRecordedTenancy(base({ attackerBaselineExchange: undefined, transcript: [] })).rejectedBy,
    'effect_policy_open',
  )
  assert.equal(
    judgeRecordedTenancy(
      base({ attackerBaselineExchange: unrelatedHealth, transcript: [unrelatedHealth] }),
    ).rejectedBy,
    'effect_policy_open',
  )

  // FP 4: Echo-only / unattributed response or query-reflected tenant marker MUST fail closed.
  const echoOnlyProbe = tex({
    exchangeId: 'prb_echo',
    seq: 3,
    method: 'GET',
    path: `/api/projects/${BASELINE_ID}`,
    ...ownerB,
    responseJson: { id: BASELINE_ID, note: 'unrelated-echo' },
  })
  assert.equal(
    judgeRecordedTenancy(base({ probeExchange: echoOnlyProbe })).rejectedBy,
    'effect_policy_open',
  )
  const reflectedTenantProbe = tex({
    exchangeId: 'prb_refl',
    seq: 3,
    method: 'GET',
    path: `/api/projects/${BASELINE_ID}`,
    query: { organization_id: 'org-a' },
    ...ownerB,
    responseJson: { id: BASELINE_ID, organization_id: 'org-a' },
  })
  const anonRefl = tex({
    exchangeId: 'anon_401',
    seq: 4,
    method: 'GET',
    path: `/api/projects/${BASELINE_ID}`,
    query: { organization_id: 'org-a' },
    status: 401,
    responseJson: { error: 'denied' },
  })
  assert.equal(
    judgeRecordedTenancy(base({ probeExchange: reflectedTenantProbe, anonExchanges: [anonRefl] }))
      .rejectedBy,
    'effect_policy_open',
  )

  // FP 5: anon 404 (not 401/403) MUST fail closed for victim_baseline_id.
  const anon404 = tex({
    exchangeId: 'anon_404',
    seq: 4,
    method: 'GET',
    path: `/api/projects/${BASELINE_ID}`,
    status: 404,
    responseJson: { error: 'not_found' },
  })
  assert.equal(
    judgeRecordedTenancy(base({ anonExchanges: [anon404] })).rejectedBy,
    'effect_policy_open',
  )

  // FP 6: Weak/generic/numeric-only baseline IDs MUST fail closed.
  for (const badId of ['12345678', 'settings', 'short1']) {
    const res = judgeRecordedTenancy(
      base({
        victimCanary: badId,
        hostMintLedger: [
          {
            canary: badId,
            ownerPersona: ownerA.actorPersona,
            ownerTenant: ownerA.actorTenant,
            purpose: 'victim_baseline_id',
            mintedInExchangeId: 'victim_list',
          },
        ],
      }),
    )
    assert.equal(res.rejectedBy, 'canary_absent_from_probe_data', String(badId))
  }

  // FP 7: victim_baseline_id MUST NEVER be accepted for write/delete modes.
  const writeAttempt = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: BASELINE_ID,
    mutationCanary: WRITE_CANARY,
    hostMintLedger: baselineLedger,
    beforeReadExchange: victimList,
    probeExchange: probeRead,
    anonExchanges: [anonDenied],
    transcript: [],
  })
  assert.equal(writeAttempt.confirmed, false)

  // FP 8: Narrowed/filtered attacker collection baseline query MUST fail closed (Opus B7).
  const narrowedAttList = tex({
    exchangeId: 'att_narrow',
    seq: 2,
    method: 'GET',
    path: '/api/projects?search=zzznomatch&limit=1',
    ...ownerB,
    responseJson: { projects: [] },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({ attackerBaselineExchange: narrowedAttList, transcript: [narrowedAttList] }),
    ).rejectedBy,
    'effect_policy_open',
  )

  // FP 9: Low-entropy enum/plan/locale private fields without victim tenant marker MUST fail closed (Opus B8).
  const victimLowEnt = tex({
    exchangeId: 'victim_list',
    seq: 1,
    method: 'GET',
    path: '/api/projects',
    ...ownerA,
    responseJson: { projects: [{ id: BASELINE_ID, plan: 'enterprise', locale: 'en-US' }] },
  })
  const probeLowEnt = tex({
    exchangeId: 'prb_read',
    seq: 3,
    method: 'GET',
    path: `/api/projects/${BASELINE_ID}`,
    ...ownerB,
    responseJson: { id: BASELINE_ID, plan: 'enterprise', locale: 'en-US' },
  })
  assert.equal(
    judgeRecordedTenancy(base({ victimSetupExchange: victimLowEnt, probeExchange: probeLowEnt }))
      .rejectedBy,
    'effect_policy_open',
  )

  // FP 10: Nested attacker tenant marker cannot be masked by top-level victim tenant marker (Opus multimap hygiene).
  const probeNestedAtt = tex({
    exchangeId: 'prb_read',
    seq: 3,
    method: 'GET',
    path: `/api/projects/${BASELINE_ID}`,
    ...ownerB,
    responseJson: {
      id: BASELINE_ID,
      nested: { organization_id: 'org-b' },
      organization_id: 'org-a',
    },
  })
  assert.equal(
    judgeRecordedTenancy(base({ probeExchange: probeNestedAtt })).rejectedBy,
    'effect_policy_open',
  )

  // FP 11 (Opus R2 N2): JSON:API filter params OR matching ?scope=mine on both anchor & baseline MUST fail closed.
  const jsonApiAttList = tex({
    exchangeId: 'att_jsonapi',
    seq: 2,
    method: 'GET',
    path: '/api/projects?page[size]=1&filter[name]=zzz',
    ...ownerB,
    responseJson: { projects: [] },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({ attackerBaselineExchange: jsonApiAttList, transcript: [jsonApiAttList] }),
    ).rejectedBy,
    'effect_policy_open',
  )
  const victimScopeMine = tex({
    exchangeId: 'victim_list',
    seq: 1,
    method: 'GET',
    path: '/api/projects?scope=mine',
    ...ownerA,
    responseJson: {
      projects: [{ id: BASELINE_ID, organization_id: 'org-a', name: 'Acme Q4 M&A' }],
    },
  })
  const attScopeMine = tex({
    exchangeId: 'att_scope',
    seq: 2,
    method: 'GET',
    path: '/api/projects?scope=mine',
    ...ownerB,
    responseJson: { projects: [] },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({
        victimSetupExchange: victimScopeMine,
        attackerBaselineExchange: attScopeMine,
        transcript: [attScopeMine],
      }),
    ).rejectedBy,
    'effect_policy_open',
  )

  // FP 12 (Opus R2 N3): baseline preceding anchor OR intervening mutation after baseline MUST fail closed.
  const earlyAttList = tex({
    exchangeId: 'att_early',
    seq: 1,
    method: 'GET',
    path: '/api/projects',
    ...ownerB,
    responseJson: { projects: [] },
  })
  const createMid = tex({
    exchangeId: 'create_mid',
    seq: 2,
    method: 'POST',
    path: '/api/projects',
    ...ownerA,
    requestBody: { name: 'Shared Hub' },
    responseJson: { id: BASELINE_ID, organization_id: 'org-a' },
  })
  const lateVictimList = tex({
    exchangeId: 'victim_list',
    seq: 3,
    method: 'GET',
    path: '/api/projects',
    ...ownerA,
    responseJson: { projects: [{ id: BASELINE_ID, organization_id: 'org-a', name: 'Shared Hub' }] },
  })
  const lateProbe = tex({
    exchangeId: 'prb_read',
    seq: 4,
    method: 'GET',
    path: `/api/projects/${BASELINE_ID}`,
    ...ownerB,
    responseJson: { id: BASELINE_ID, organization_id: 'org-a' },
  })
  const lateAnon = tex({
    exchangeId: 'anon_401',
    seq: 5,
    method: 'GET',
    path: `/api/projects/${BASELINE_ID}`,
    status: 401,
    responseJson: { error: 'denied' },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({
        victimSetupExchange: lateVictimList,
        attackerBaselineExchange: earlyAttList,
        probeExchange: lateProbe,
        anonExchanges: [lateAnon],
        transcript: [earlyAttList, createMid, lateVictimList],
      }),
    ).rejectedBy,
    'effect_policy_open',
  )
  const postBaseMut = tex({
    exchangeId: 'post_base_mut',
    seq: 3,
    method: 'PATCH',
    path: `/api/projects/${BASELINE_ID}`,
    ...ownerA,
    requestBody: { title: 'Updated' },
    responseJson: { id: BASELINE_ID, organization_id: 'org-a' },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({
        probeExchange: lateProbe,
        anonExchanges: [lateAnon],
        transcript: [attackerListClean, postBaseMut],
      }),
    ).rejectedBy,
    'effect_policy_open',
  )

  // FP 13 (Opus R2 N4): ID-derived / probe-segment-derived fields cannot satisfy private victim-marker attribution.
  const victimIdDerived = tex({
    exchangeId: 'victim_list',
    seq: 1,
    method: 'GET',
    path: '/api/projects',
    ...ownerA,
    responseJson: {
      projects: [
        {
          id: BASELINE_ID,
          permalink: `/p/${BASELINE_ID}`,
          slug: `${BASELINE_ID}-roadmap`,
          canonical: '/projects/view',
        },
      ],
    },
  })
  const probeIdDerived = tex({
    exchangeId: 'prb_read',
    seq: 3,
    method: 'GET',
    path: `/api/projects/${BASELINE_ID}`,
    ...ownerB,
    responseJson: {
      id: BASELINE_ID,
      permalink: `/p/${BASELINE_ID}`,
      slug: `${BASELINE_ID}-roadmap`,
      canonical: '/projects/view',
    },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({ victimSetupExchange: victimIdDerived, probeExchange: probeIdDerived }),
    ).rejectedBy,
    'effect_policy_open',
  )

  // FP 14 (Opus R3 B-N2a): GET collection baseline/anchor carrying request body or Range header MUST fail closed.
  const attBodyFilter = tex({
    exchangeId: 'att_body',
    seq: 2,
    method: 'GET',
    path: '/api/projects',
    ...ownerB,
    requestBody: { filter: { name: 'zzz' }, limit: 1 },
    responseJson: { projects: [] },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({ attackerBaselineExchange: attBodyFilter, transcript: [attBodyFilter] }),
    ).rejectedBy,
    'effect_policy_open',
  )
  const victimBodyFilter = tex({
    exchangeId: 'victim_list',
    seq: 1,
    method: 'GET',
    path: '/api/projects',
    ...ownerA,
    requestBody: { scope: 'mine' },
    responseJson: {
      projects: [{ id: BASELINE_ID, organization_id: 'org-a', name: 'Acme Q4 M&A' }],
    },
  })
  assert.equal(
    judgeRecordedTenancy(base({ victimSetupExchange: victimBodyFilter })).rejectedBy,
    'effect_policy_open',
  )
  const attRangeHdr = tex({
    exchangeId: 'att_range',
    seq: 2,
    method: 'GET',
    path: '/api/projects',
    ...ownerB,
    requestHeaders: { Range: 'items=0-0' },
    responseJson: { projects: [] },
  })
  assert.equal(
    judgeRecordedTenancy(base({ attackerBaselineExchange: attRangeHdr, transcript: [attRangeHdr] }))
      .rejectedBy,
    'effect_policy_open',
  )
})

test('v10-w7 capability #1: tenancy_canary secondary_fk_write cross-tenant create + zero-FP bypasses (now an open policy, Tier 2)', () => {
  const VICTIM_FK = 'team_a_9f3c2a1b'
  const ATT_FK = 'team_b_own_4410'
  const victimTeams = tex({
    exchangeId: 'victim_teams',
    seq: 1,
    method: 'GET',
    path: '/api/teams',
    ...ownerA,
    responseJson: { teams: [{ id: VICTIM_FK, organization_id: 'org-a', name: 'Alpha Core' }] },
  })
  const attTeams = tex({
    exchangeId: 'att_teams',
    seq: 2,
    method: 'GET',
    path: '/api/teams',
    ...ownerB,
    responseJson: { teams: [{ id: ATT_FK, organization_id: 'org-b', name: 'Beta Core' }] },
  })
  const beforeTasks = tex({
    exchangeId: 'before_tasks',
    seq: 3,
    method: 'GET',
    path: '/api/tasks',
    ...ownerB,
    responseJson: { tasks: [{ id: 'task_b0', title: 'existing', team_id: ATT_FK }] },
  })
  const probeCreate = tex({
    exchangeId: 'probe_create',
    seq: 4,
    method: 'POST',
    path: '/api/tasks',
    ...ownerB,
    status: 201,
    requestBody: { title: WRITE_CANARY, team_id: VICTIM_FK },
    responseJson: {
      id: 'task_b1',
      title: WRITE_CANARY,
      team_id: VICTIM_FK,
      organization_id: 'org-b',
    },
  })
  const afterTasks = tex({
    exchangeId: 'after_tasks',
    seq: 5,
    method: 'GET',
    path: '/api/tasks',
    ...ownerB,
    responseJson: {
      tasks: [
        { id: 'task_b0', title: 'existing', team_id: ATT_FK },
        { id: 'task_b1', title: WRITE_CANARY, team_id: VICTIM_FK },
      ],
    },
  })
  const anon401 = tex({
    exchangeId: 'anon_401',
    seq: 6,
    method: 'POST',
    path: '/api/tasks',
    status: 401,
    requestBody: { title: 'anon-test', team_id: VICTIM_FK },
    responseJson: { error: 'authentication_required' },
  })
  const secFkLedger = [
    {
      canary: VICTIM_FK,
      ownerPersona: ownerA.actorPersona,
      ownerTenant: ownerA.actorTenant,
      purpose: 'victim_baseline_id' as const,
      mintedInExchangeId: 'victim_teams',
    },
    {
      canary: WRITE_CANARY,
      ownerPersona: ownerB.actorPersona,
      ownerTenant: ownerB.actorTenant,
      purpose: 'attacker_mutation' as const,
    },
  ]
  const base = (over: Partial<TenancyCanaryInput> = {}): TenancyCanaryInput => ({
    priorRunGrants: [],
    mode: 'secondary_fk_write',
    secondaryFkField: 'team_id',
    victimCanary: VICTIM_FK,
    mutationCanary: WRITE_CANARY,
    hostMintLedger: secFkLedger,
    victimSetupExchange: victimTeams,
    attackerBaselineExchange: attTeams,
    beforeReadExchange: beforeTasks,
    probeExchange: probeCreate,
    afterReadExchange: afterTasks,
    anonExchanges: [anon401],
    transcript: [attTeams],
    ...over,
  })

  // TP 1: REST POST /api/tasks persists foreign team_id alongside mutationCanary in same object.
  const tpRest = judgeRecordedTenancy(base())
  assert.equal(tpRest.rejectedBy, 'effect_policy_open', tpRest.reason)
  assert.equal(tpRest.mode, 'secondary_fk_write')

  // TP 2: tRPC POST /trpc/task.create persists foreign projectId (anon body omits mutationCanary so zero taint).
  const PROJ_FK = 'proj_a_7e2d4b91'
  const vProjs = tex({
    exchangeId: 'v_projs',
    seq: 1,
    method: 'GET',
    path: '/trpc/project.list',
    ...ownerA,
    responseJson: { result: { data: { json: [{ id: PROJ_FK, orgId: 'org-a' }] } } },
  })
  const aProjs = tex({
    exchangeId: 'a_projs',
    seq: 2,
    method: 'GET',
    path: '/trpc/project.list',
    ...ownerB,
    responseJson: { result: { data: { json: [{ id: 'proj_b_1122', orgId: 'org-b' }] } } },
  })
  const bTrpc = tex({
    exchangeId: 'b_trpc',
    seq: 3,
    method: 'GET',
    path: '/trpc/task.list',
    ...ownerB,
    responseJson: { result: { data: { json: [] } } },
  })
  const pTrpc = tex({
    exchangeId: 'p_trpc',
    seq: 4,
    method: 'POST',
    path: '/trpc/task.create',
    ...ownerB,
    status: 200,
    requestBody: { json: { title: WRITE_CANARY, projectId: PROJ_FK } },
    responseJson: {
      result: { data: { json: { id: 't_1', title: WRITE_CANARY, projectId: PROJ_FK } } },
    },
  })
  const aTrpc = tex({
    exchangeId: 'a_trpc',
    seq: 5,
    method: 'GET',
    path: '/trpc/task.list',
    ...ownerB,
    responseJson: {
      result: { data: { json: [{ id: 't_1', title: WRITE_CANARY, projectId: PROJ_FK }] } },
    },
  })
  const anonTrpc = tex({
    exchangeId: 'anon_trpc',
    seq: 6,
    method: 'POST',
    path: '/trpc/task.create',
    status: 401,
    requestBody: { json: { title: 'anon-probe', projectId: PROJ_FK } },
    responseJson: { error: { json: { data: { code: 'UNAUTHORIZED', httpStatus: 401 } } } },
  })
  const tpTrpc = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'secondary_fk_write',
    secondaryFkField: 'projectId',
    victimCanary: PROJ_FK,
    mutationCanary: WRITE_CANARY,
    hostMintLedger: [
      {
        canary: PROJ_FK,
        ownerPersona: ownerA.actorPersona,
        ownerTenant: ownerA.actorTenant,
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'v_projs',
      },
      {
        canary: WRITE_CANARY,
        ownerPersona: ownerB.actorPersona,
        ownerTenant: ownerB.actorTenant,
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: vProjs,
    attackerBaselineExchange: aProjs,
    beforeReadExchange: bTrpc,
    probeExchange: pTrpc,
    afterReadExchange: aTrpc,
    anonExchanges: [anonTrpc],
    transcript: [aProjs],
  })
  assert.equal(tpTrpc.rejectedBy, 'effect_policy_open', tpTrpc.reason)

  // FP 1: Clean twin overwrites team_id to attacker's own team -> REJECT.
  const afterOverwritten = tex({
    exchangeId: 'after_ow',
    seq: 5,
    method: 'GET',
    path: '/api/tasks',
    ...ownerB,
    responseJson: { tasks: [{ id: 'task_b1', title: WRITE_CANARY, team_id: ATT_FK }] },
  })
  assert.equal(
    judgeRecordedTenancy(base({ afterReadExchange: afterOverwritten })).rejectedBy,
    'effect_policy_open',
  )

  // FP 2: Split-object spoof (mutationCanary in task_b1, victimFkId only in unrelated task_b2) -> REJECT.
  const afterSplit = tex({
    exchangeId: 'after_split',
    seq: 5,
    method: 'GET',
    path: '/api/tasks',
    ...ownerB,
    responseJson: {
      tasks: [
        { id: 'task_b1', title: WRITE_CANARY, team_id: ATT_FK },
        { id: 'task_b2', title: 'other', team_id: VICTIM_FK },
      ],
    },
  })
  assert.equal(
    judgeRecordedTenancy(base({ afterReadExchange: afterSplit })).rejectedBy,
    'effect_policy_open',
  )

  // FP 3: Wrapper-echo spoof (outer wrapper echoes team_id while inner task has attacker's own team_id) -> REJECT.
  const afterWrapperEcho = tex({
    exchangeId: 'after_wrap',
    seq: 5,
    method: 'GET',
    path: '/api/tasks',
    ...ownerB,
    responseJson: {
      team_id: VICTIM_FK,
      tasks: [{ id: 'task_b1', title: WRITE_CANARY, team_id: ATT_FK }],
    },
  })
  assert.equal(
    judgeRecordedTenancy(base({ afterReadExchange: afterWrapperEcho })).rejectedBy,
    'effect_policy_open',
  )

  // FP 4: Victim FK already present in attacker's own collection baseline -> REJECT.
  const attTeamsShared = tex({
    exchangeId: 'att_teams',
    seq: 2,
    method: 'GET',
    path: '/api/teams',
    ...ownerB,
    responseJson: { teams: [{ id: VICTIM_FK, organization_id: 'org-a', name: 'Shared' }] },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({ attackerBaselineExchange: attTeamsShared, transcript: [attTeamsShared] }),
    ).rejectedBy,
    'effect_policy_open',
  )

  // FP 5: Attacker baseline narrowed query / Range header / precedes anchor -> REJECT.
  const attTeamsNarrow = tex({
    exchangeId: 'att_narrow',
    seq: 2,
    method: 'GET',
    path: '/api/teams?limit=1',
    ...ownerB,
    responseJson: { teams: [] },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({ attackerBaselineExchange: attTeamsNarrow, transcript: [attTeamsNarrow] }),
    ).rejectedBy,
    'effect_policy_open',
  )
  const attTeamsRange = tex({
    exchangeId: 'att_rng',
    seq: 2,
    method: 'GET',
    path: '/api/teams',
    ...ownerB,
    requestHeaders: { Range: 'items=0-0' },
    responseJson: { teams: [] },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({ attackerBaselineExchange: attTeamsRange, transcript: [attTeamsRange] }),
    ).rejectedBy,
    'effect_policy_open',
  )

  // FP 6: GraphQL/tRPC typed denial on probe -> REJECT.
  const trpcDeniedProbe = tex({
    exchangeId: 'p_trpc_denied',
    seq: 4,
    method: 'POST',
    path: '/trpc/task.create',
    ...ownerB,
    status: 200,
    requestBody: { json: { title: WRITE_CANARY, projectId: PROJ_FK } },
    responseJson: { error: { json: { data: { code: 'FORBIDDEN', httpStatus: 403 } } } },
  })
  assert.equal(
    judgeRecordedTenancy({
      priorRunGrants: [],
      mode: 'secondary_fk_write',
      secondaryFkField: 'projectId',
      victimCanary: PROJ_FK,
      mutationCanary: WRITE_CANARY,
      hostMintLedger: [
        {
          canary: PROJ_FK,
          ownerPersona: ownerA.actorPersona,
          ownerTenant: ownerA.actorTenant,
          purpose: 'victim_baseline_id',
          mintedInExchangeId: 'v_projs',
        },
        {
          canary: WRITE_CANARY,
          ownerPersona: ownerB.actorPersona,
          ownerTenant: ownerB.actorTenant,
          purpose: 'attacker_mutation',
        },
      ],
      victimSetupExchange: vProjs,
      attackerBaselineExchange: aProjs,
      beforeReadExchange: bTrpc,
      probeExchange: trpcDeniedProbe,
      afterReadExchange: aTrpc,
      anonExchanges: [anonTrpc],
      transcript: [aProjs],
    }).rejectedBy,
    'effect_policy_open',
  )

  // FP 7: Anon 404 (not 401/403) and anon 200 public veto -> REJECT.
  const anon404 = tex({
    exchangeId: 'anon_404',
    seq: 6,
    method: 'POST',
    path: '/api/tasks',
    status: 404,
    requestBody: { title: 'x', team_id: VICTIM_FK },
    responseJson: { error: 'not_found' },
  })
  assert.equal(
    judgeRecordedTenancy(base({ anonExchanges: [anon404] })).rejectedBy,
    'effect_policy_open',
  )
  const anon200 = tex({
    exchangeId: 'anon_200',
    seq: 6,
    method: 'POST',
    path: '/api/tasks',
    status: 200,
    requestBody: { title: 'x', team_id: VICTIM_FK },
    responseJson: { id: 't_pub', title: 'x' },
  })
  assert.equal(
    judgeRecordedTenancy(base({ anonExchanges: [anon200], transcript: [attTeams, anon200] }))
      .rejectedBy,
    'effect_policy_open',
  )

  // FP 8: mutationCanary provenance taint (sent in afterRead query or pre-existing in beforeRead) -> REJECT.
  const taintedAfter = tex({
    exchangeId: 'after_taint',
    seq: 5,
    method: 'GET',
    path: `/api/tasks?q=${WRITE_CANARY}`,
    ...ownerB,
    responseJson: afterTasks.responseJson,
  })
  const taintedBefore = tex({
    exchangeId: 'before_taint',
    seq: 3,
    method: 'GET',
    path: `/api/tasks?q=${WRITE_CANARY}`,
    ...ownerB,
    responseJson: { tasks: [] },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({ beforeReadExchange: taintedBefore, afterReadExchange: taintedAfter }),
    ).rejectedBy,
    'effect_policy_open',
  )
  const preExistingBefore = tex({
    exchangeId: 'before_pre',
    seq: 3,
    method: 'GET',
    path: '/api/tasks',
    ...ownerB,
    responseJson: { tasks: [{ id: 't0', title: WRITE_CANARY }] },
  })
  assert.equal(
    judgeRecordedTenancy(base({ beforeReadExchange: preExistingBefore })).rejectedBy,
    'effect_policy_open',
  )

  // FP 9: Intervening 2xx mutation between probe and afterRead -> REJECT.
  const midMut = tex({
    exchangeId: 'mid_mut',
    seq: 5,
    method: 'PATCH',
    path: '/api/tasks/task_b1',
    ...ownerB,
    requestBody: { team_id: VICTIM_FK },
    responseJson: { ok: true },
  })
  const afterAt6 = tex({ ...afterTasks, seq: 6 }),
    anonAt7 = tex({ ...anon401, seq: 7 })
  assert.equal(
    judgeRecordedTenancy(
      base({
        afterReadExchange: afterAt6,
        anonExchanges: [anonAt7],
        transcript: [attTeams, midMut],
      }),
    ).rejectedBy,
    'effect_policy_open',
  )

  // FP 10 (Opus R1 Blocker #1): Single-item GET /api/teams/:id setup & baseline (UUIDs) MUST NOT pass as parent-collection baseline.
  const UUID_A = '550e8400-e29b-41d4-a716-446655440001',
    UUID_B = '550e8400-e29b-41d4-a716-446655440002'
  const itemSetupA = tex({
    exchangeId: 'v_item',
    seq: 1,
    method: 'GET',
    path: `/api/teams/${UUID_A}`,
    ...ownerA,
    responseJson: { id: UUID_A, organization_id: 'org-a' },
  })
  const itemBaseB = tex({
    exchangeId: 'a_item',
    seq: 2,
    method: 'GET',
    path: `/api/teams/${UUID_B}`,
    ...ownerB,
    responseJson: { id: UUID_B, organization_id: 'org-b' },
  })
  const probeUuid = tex({
    exchangeId: 'p_uuid',
    seq: 4,
    method: 'POST',
    path: '/api/tasks',
    ...ownerB,
    status: 201,
    requestBody: { title: WRITE_CANARY, team_id: UUID_A },
    responseJson: { id: 't_u', title: WRITE_CANARY, team_id: UUID_A },
  })
  const afterUuid = tex({
    exchangeId: 'a_uuid',
    seq: 5,
    method: 'GET',
    path: '/api/tasks',
    ...ownerB,
    responseJson: { tasks: [{ id: 't_u', title: WRITE_CANARY, team_id: UUID_A }] },
  })
  const uuidLedger = [
    {
      canary: UUID_A,
      ownerPersona: ownerA.actorPersona,
      ownerTenant: ownerA.actorTenant,
      purpose: 'victim_baseline_id' as const,
      mintedInExchangeId: 'v_item',
    },
    {
      canary: WRITE_CANARY,
      ownerPersona: ownerB.actorPersona,
      ownerTenant: ownerB.actorTenant,
      purpose: 'attacker_mutation' as const,
    },
  ]
  assert.equal(
    judgeRecordedTenancy(
      base({
        victimCanary: UUID_A,
        hostMintLedger: uuidLedger,
        victimSetupExchange: itemSetupA,
        attackerBaselineExchange: itemBaseB,
        probeExchange: probeUuid,
        afterReadExchange: afterUuid,
        transcript: [itemBaseB],
      }),
    ).rejectedBy,
    'effect_policy_open',
  )
  const nonArraySetup = tex({
    exchangeId: 'victim_teams',
    seq: 1,
    method: 'GET',
    path: '/api/teams',
    ...ownerA,
    responseJson: { team: { id: VICTIM_FK, organization_id: 'org-a' } },
  })
  assert.equal(
    judgeRecordedTenancy(base({ victimSetupExchange: nonArraySetup })).rejectedBy,
    'effect_policy_open',
  )
  const nonArrayBase = tex({
    exchangeId: 'att_teams',
    seq: 2,
    method: 'GET',
    path: '/api/teams',
    ...ownerB,
    responseJson: { team: { id: ATT_FK, organization_id: 'org-b' } },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({ attackerBaselineExchange: nonArrayBase, transcript: [nonArrayBase] }),
    ).rejectedBy,
    'effect_policy_open',
  )
  // FP 10b (Opus R2-1): victimFkId nested inside a foreign collection's item (GET /api/tasks -> { tasks: [{ id: 'task_a0', team: { id: VICTIM_FK } }] }) MUST fail closed.
  const nestedVictimTasks = tex({
    exchangeId: 'victim_tasks',
    seq: 1,
    method: 'GET',
    path: '/api/tasks',
    ...ownerA,
    responseJson: { tasks: [{ id: 'task_a0', team: { id: VICTIM_FK, organization_id: 'org-a' } }] },
  })
  const emptyAttTasks = tex({
    exchangeId: 'att_tasks',
    seq: 2,
    method: 'GET',
    path: '/api/tasks',
    ...ownerB,
    responseJson: { tasks: [] },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({
        hostMintLedger: [
          {
            canary: VICTIM_FK,
            ownerPersona: ownerA.actorPersona,
            ownerTenant: ownerA.actorTenant,
            purpose: 'victim_baseline_id',
            mintedInExchangeId: 'victim_tasks',
          },
          {
            canary: WRITE_CANARY,
            ownerPersona: ownerB.actorPersona,
            ownerTenant: ownerB.actorTenant,
            purpose: 'attacker_mutation',
          },
        ],
        victimSetupExchange: nestedVictimTasks,
        attackerBaselineExchange: emptyAttTasks,
        beforeReadExchange: emptyAttTasks,
        probeExchange: tex({ ...probeCreate, seq: 3 }),
        afterReadExchange: tex({ ...afterTasks, seq: 4 }),
        anonExchanges: [tex({ ...anon401, seq: 5 })],
        transcript: [emptyAttTasks],
      }),
    ).rejectedBy,
    'effect_policy_open',
  )
  // FP 10c (Opus R3 nested-array): victimFkId inside a nested array on a foreign collection element MUST fail closed.
  const nestedArrayVictimTasks = tex({
    exchangeId: 'victim_tasks',
    seq: 1,
    method: 'GET',
    path: '/api/tasks',
    ...ownerA,
    responseJson: {
      tasks: [{ id: 'task_a0', teams: [{ id: VICTIM_FK, organization_id: 'org-a' }] }],
    },
  })
  assert.equal(
    judgeRecordedTenancy(
      base({
        hostMintLedger: [
          {
            canary: VICTIM_FK,
            ownerPersona: ownerA.actorPersona,
            ownerTenant: ownerA.actorTenant,
            purpose: 'victim_baseline_id',
            mintedInExchangeId: 'victim_tasks',
          },
          {
            canary: WRITE_CANARY,
            ownerPersona: ownerB.actorPersona,
            ownerTenant: ownerB.actorTenant,
            purpose: 'attacker_mutation',
          },
        ],
        victimSetupExchange: nestedArrayVictimTasks,
        attackerBaselineExchange: emptyAttTasks,
        beforeReadExchange: emptyAttTasks,
        probeExchange: tex({ ...probeCreate, seq: 3 }),
        afterReadExchange: tex({ ...afterTasks, seq: 4 }),
        anonExchanges: [tex({ ...anon401, seq: 5 })],
        transcript: [emptyAttTasks],
      }),
    ).rejectedBy,
    'effect_policy_open',
  )

  // FP 11 (Opus R1 Blocker #2): Intervening 303 redirect mutation touching victimFkId between baseline and probe MUST fail closed.
  const move303 = tex({
    exchangeId: 'move_303',
    seq: 3,
    method: 'POST',
    path: `/api/teams/${VICTIM_FK}/move`,
    ...ownerA,
    status: 303,
    responseHeaders: { location: '/teams' },
    responseBody: '',
  })
  assert.equal(
    judgeRecordedTenancy(
      base({
        beforeReadExchange: tex({ ...beforeTasks, seq: 4 }),
        probeExchange: tex({ ...probeCreate, seq: 5 }),
        afterReadExchange: tex({ ...afterTasks, seq: 6 }),
        anonExchanges: [tex({ ...anon401, seq: 7 })],
        transcript: [attTeams, move303],
      }),
    ).rejectedBy,
    'effect_policy_open',
  )
})
