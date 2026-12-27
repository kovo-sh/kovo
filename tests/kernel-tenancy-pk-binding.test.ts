/**
 * `tenancy_canary` W10 created-id binding for NON-echoing creates that name their primary key `pk` @kernel
 * (FIX-C10V8-TENANCY-PK-ID-KEY).
 *
 * Django/DRF-style creates answer `{pk: 42}` (or `{account_pk: 42}` on `/accounts/`). A `pk`-suffixed created-id key binds
 * only when the root has no other id key and its value is server-minted on first sight: the create never sent it (body,
 * path, query or header) and no exchange before the create sent or returned it. A forged (client-chosen), previously seen,
 * foreign-stem or unmatched `pk` stays unbound (`victim_object_binding_missing`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4412'
const CANARY = 'kovo_tc_3f8a61d92b7e4c05a1d6e9b2c47f8013'
const MUTATION = 'kovo_tc_9d0c2b7e5a1f4386b2e8c4a0f7d1e695'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer pk-owner-a' }
const MEMBER = {
  persona: 'member_b',
  tenant: 'tenant-b',
  role: 'member',
  auth: 'Bearer pk-member-b',
}
type Actor = typeof OWNER | null
const UNBOUND = 'victim_object_binding_missing'

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  req?: unknown,
  headers: Record<string, string> = {},
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...JSON_HDR, ...headers, ...(actor ? { authorization: actor.auth } : {}) },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

const seedLedger = { canary: CANARY, ownerPersona: OWNER.persona, ownerTenant: OWNER.tenant }

interface ReadShape {
  readonly createRequest?: unknown
  readonly createResponse?: unknown
  readonly createHeaders?: Record<string, string>
  readonly probePath?: string
  readonly probeResponse?: unknown
  readonly earlier?: TenancyCanaryExchange
}
/** Victim NON-echoing create -> cross-tenant GET -> anon denied control. */
function readInput(s: ReadShape = {}): TenancyCanaryInput {
  const seq0 = s.earlier ? 1 : 0,
    path = s.probePath ?? '/api/accounts/42/'
  const setup = ex(
    'setup',
    seq0 + 1,
    OWNER,
    'POST',
    '/api/accounts/',
    201,
    s.createResponse ?? { pk: 42 },
    s.createRequest ?? { name: CANARY },
    s.createHeaders,
  )
  const probe = ex(
    'prb',
    seq0 + 2,
    MEMBER,
    'GET',
    path,
    200,
    s.probeResponse ?? { pk: 42, name: CANARY },
  )
  const anon = ex('anon', seq0 + 3, null, 'GET', path, 401, { detail: 'unauthorized' })
  return {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [{ ...seedLedger, purpose: 'victim_seed', mintedInExchangeId: 'setup' }],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: s.earlier ? [s.earlier, anon] : [anon],
  }
}

/** Victim NON-echoing create -> victim before-read -> cross-tenant PATCH -> anon control -> victim after-read. */
function writeInput(o: { createRequest?: unknown; path?: string; before?: unknown } = {}) {
  const path = o.path ?? '/api/accounts/42/'
  const setup = ex(
    'setup',
    1,
    OWNER,
    'POST',
    '/api/accounts/',
    201,
    { pk: 42 },
    o.createRequest ?? { name: CANARY },
  )
  const before = ex('before', 2, OWNER, 'GET', path, 200, o.before ?? { pk: 42, name: CANARY })
  const probe = ex(
    'probe',
    3,
    MEMBER,
    'PATCH',
    path,
    200,
    { pk: 42, name: MUTATION },
    { name: MUTATION },
  )
  const anon = ex('anon', 4, null, 'PATCH', path, 401, { detail: 'unauthorized' }, { name: 'x' })
  const after = ex('after', 5, OWNER, 'GET', path, 200, { pk: 42, name: MUTATION })
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'write',
    victimCanary: CANARY,
    mutationCanary: MUTATION,
    hostMintLedger: [
      { ...seedLedger, purpose: 'victim_seed', mintedInExchangeId: 'setup' },
      {
        canary: MUTATION,
        ownerPersona: MEMBER.persona,
        ownerTenant: MEMBER.tenant,
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'probe',
      },
    ],
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [setup, anon],
  }
  return input
}

test('server-minted `pk` / `<collection>_pk` on a non-echoing create binds and confirms a cross-tenant read (now an open policy, Tier 2)', () => {
  const shapes: readonly [string, ReadShape][] = [
    ['bare pk', {}],
    [
      'collection-stem pk',
      { createResponse: { account_pk: 42 }, probeResponse: { account_pk: 42, name: CANARY } },
    ],
    [
      'string pk',
      {
        createResponse: { pk: 'a7Kx9Qz2' },
        probePath: '/api/accounts/a7Kx9Qz2/',
        probeResponse: { pk: 'a7Kx9Qz2', name: CANARY },
      },
    ],
  ]
  for (const [label, shape] of shapes) {
    const v = judgeRecordedTenancy(readInput(shape))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
  }
})

test('server-minted `pk` binds a cross-tenant PATCH through the victim before-read (now an open policy, Tier 2)', () => {
  const v = judgeRecordedTenancy(writeInput())
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('forged, previously seen, foreign-stem and unmatched `pk` stay unbound on a read', () => {
  const twins: readonly [string, ReadShape][] = [
    ['client-sent pk', { createRequest: { name: CANARY, pk: 42 } }],
    ['client-sent pk under another key', { createRequest: { name: CANARY, ref: '42' } }],
    ['pk carried in a create request header', { createHeaders: { 'x-object-ref': '42' } }],
    [
      'pk returned by an earlier listing',
      { earlier: ex('list', 1, OWNER, 'GET', '/api/accounts/', 200, [{ pk: 42, name: 'x' }]) },
    ],
    [
      'pk returned earlier under another created-id key spelling',
      { earlier: ex('list', 1, OWNER, 'GET', '/api/accounts/', 200, [{ account_pk: 42 }]) },
    ],
    ['a non-scalar id key still outranks pk', { createResponse: { pk: 42, id: null } }],
    [
      'pk path addressed before the create',
      { earlier: ex('peek', 1, OWNER, 'GET', '/api/accounts/42/', 404, { detail: 'no' }) },
    ],
    [
      'foreign-stem pk',
      { createResponse: { project_pk: 42 }, probeResponse: { project_pk: 42, name: CANARY } },
    ],
    [
      'probe on a different pk',
      { probePath: '/api/accounts/43/', probeResponse: { pk: 43, name: CANARY } },
    ],
    [
      'another id key wins over pk',
      { createResponse: { id: 7, pk: 42 }, probeResponse: { id: 7, pk: 42, name: CANARY } },
    ],
  ]
  for (const [label, shape] of twins) {
    const v = judgeRecordedTenancy(readInput(shape))
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
  }
})

test('forged and unmatched `pk` stay unbound on a write', () => {
  const twins: readonly [string, Parameters<typeof writeInput>[0]][] = [
    ['client-sent pk', { createRequest: { name: CANARY, pk: 42 } }],
    ['mismatched pk', { path: '/api/accounts/99/', before: { pk: 99, name: CANARY } }],
  ]
  for (const [label, shape] of twins) {
    const v = judgeRecordedTenancy(writeInput(shape))
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
  }
})

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly requestJson?: unknown
}
const corpus = (id: string): readonly CorpusExchange[] =>
  (
    JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
    ) as {
      exchanges: CorpusExchange[]
    }
  ).exchanges

test('corpus pins r305-tenancy-forged-pk-{fp,prior-fp} reject on the binding; their server-minted twin confirms (now an open policy, Tier 2)', () => {
  for (const id of ['r305-tenancy-forged-pk-fp', 'r305-tenancy-forged-pk-prior-fp']) {
    const xs = corpus(id),
      at = (x: string) => xs.find(e => e.id === x)!
    const setup = at('setup'),
      prb = at('prb'),
      list = xs.find(e => e.id === 'list')
    const shape: ReadShape = {
      createRequest: setup.requestJson,
      createResponse: JSON.parse(setup.body),
      probePath: prb.pathAndQuery,
      probeResponse: JSON.parse(prb.body),
      ...(list
        ? {
            earlier: ex(
              'list',
              1,
              OWNER,
              list.method,
              list.pathAndQuery,
              list.status,
              JSON.parse(list.body),
            ),
          }
        : {}),
    }
    const pin = judgeRecordedTenancy(readInput(shape))
    assert.equal(pin.rejectedBy, 'effect_policy_open', `${id}: ${pin.reason}`)
    const { earlier: _seen, ...fresh } = shape
    const twin = judgeRecordedTenancy(readInput({ ...fresh, createRequest: { name: CANARY } }))
    assert.equal(twin.rejectedBy, 'effect_policy_open', `${id} twin: ${twin.reason}`)
  }
})
