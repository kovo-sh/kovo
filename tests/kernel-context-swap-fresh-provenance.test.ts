/**
 * Key-blind first-sight freshness for `tenancy_canary` created-id binding @kernel (C69-W1-K3-CONTEXT-SWAP-G2).
 *
 * A created id binds only when the server minted it on first sight. The scan used to count an earlier sighting only
 * under a created-id key spelling, so a value the server had already served under another key (`account: 42` on a
 * profile read) still looked freshly minted when a get-or-create later answered `{pk: 42}`. Any key now counts, for both
 * the non-echoing created-id path and the echoing structural anchor. The clean twins (an earlier read serving a
 * different value) still confirm.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4412'
const CANARY = 'kovo_tc_3f8a61d92b7e4c05a1d6e9b2c47f8013'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer fp-owner-a' }
const MEMBER = {
  persona: 'member_b',
  tenant: 'tenant-b',
  role: 'member',
  auth: 'Bearer fp-member-b',
}
const UNBOUND = 'victim_object_binding_missing'

function ex(
  id: string,
  seq: number,
  actor: typeof OWNER | null,
  method: string,
  path: string,
  status: number,
  body: unknown,
  req?: unknown,
): TenancyCanaryExchange {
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
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

/** Earlier owner profile read -> victim create -> cross-tenant GET of `/api/accounts/42/` -> anon denied control. */
function readInput(earlierBody: unknown, createResponse: unknown): TenancyCanaryInput {
  const path = '/api/accounts/42/'
  const earlier = ex('profile', 1, OWNER, 'GET', '/api/me/', 200, earlierBody)
  const setup = ex('setup', 2, OWNER, 'POST', '/api/accounts/', 201, createResponse, {
    name: CANARY,
  })
  const probe = ex('prb', 3, MEMBER, 'GET', path, 200, { pk: 42, name: CANARY })
  const anon = ex('anon', 4, null, 'GET', path, 401, { detail: 'unauthorized' })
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
    transcript: [earlier, anon],
  }
}

const SHAPES: readonly [string, unknown][] = [
  ['non-echoing create', { pk: 42 }],
  ['echoing create', { pk: 42, name: CANARY }],
]

test('a value served earlier under a non-created-id key never binds as a freshly minted pk', () => {
  const earlier: readonly [string, unknown][] = [
    ['root scalar', { username: 'owner-a', account: 42 }],
    ['nested string', { profile: { links: [{ account: '42' }] } }],
  ]
  for (const [shape, create] of SHAPES)
    for (const [label, body] of earlier) {
      const v = judgeRecordedTenancy(readInput(body, create))
      assert.equal(v.confirmed, false, `${shape} / ${label}`)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${shape} / ${label}: ${v.reason}`)
    }
})

test('clean twin: an earlier read serving a different value leaves the minted pk bound (now an open policy, Tier 2)', () => {
  for (const [shape, create] of SHAPES) {
    const v = judgeRecordedTenancy(readInput({ username: 'owner-a', account: 43 }, create))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${shape}: ${v.reason}`)
  }
})

function rawEx(
  id: string,
  seq: number,
  actor: typeof OWNER | null,
  method: string,
  path: string,
  status: number,
  opts: {
    body?: string
    json?: unknown
    req?: string
    respHeaders?: Record<string, string>
  },
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...JSON_HDR, ...(actor ? { authorization: actor.auth } : {}) },
    ...(opts.req === undefined ? {} : { requestBody: opts.req }),
    status,
    responseHeaders: { ...JSON_HDR, ...opts.respHeaders },
    ...(opts.body === undefined ? {} : { responseBody: opts.body }),
    ...(opts.json === undefined ? {} : { responseJson: opts.json }),
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

function wireReadInput(opts: {
  earlier?: TenancyCanaryExchange
  createResponse: unknown
  createReq?: string
  pk?: string | number
}): TenancyCanaryInput {
  const pk = opts.pk ?? 42
  const path = `/api/accounts/${pk}/`
  const setup = rawEx('setup', 2, OWNER, 'POST', '/api/accounts/', 201, {
    body: JSON.stringify(opts.createResponse),
    json: opts.createResponse,
    req: opts.createReq ?? JSON.stringify({ name: CANARY }),
  })
  const probe = ex('prb', 3, MEMBER, 'GET', path, 200, { pk, name: CANARY })
  const anon = ex('anon', 4, null, 'GET', path, 401, { detail: 'unauthorized' })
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
    transcript: opts.earlier ? [opts.earlier, anon] : [anon],
  }
}

test('R3-05 review: repeated-key JSON, truncated/malformed JSON, object keys, case-folded ids and Location sightings veto first-sight freshness', () => {
  const cases: readonly [string, Parameters<typeof wireReadInput>[0]][] = [
    [
      'duplicate JSON key in earlier response',
      {
        earlier: rawEx('profile', 1, OWNER, 'GET', '/api/me/', 200, {
          body: '{"username":"owner-a","account":42,"account":99}',
          json: { username: 'owner-a', account: 99 },
        }),
        createResponse: { pk: 42 },
      },
    ],
    [
      'duplicate JSON key in earlier response (echoing create)',
      {
        earlier: rawEx('profile', 1, OWNER, 'GET', '/api/me/', 200, {
          body: '{"username":"owner-a","account":42,"account":99}',
          json: { username: 'owner-a', account: 99 },
        }),
        createResponse: { pk: 42, name: CANARY },
      },
    ],
    [
      'truncated JSON envelope (declared Content-Length mismatch)',
      {
        earlier: rawEx('profile', 1, OWNER, 'GET', '/api/me/', 200, {
          body: '{"username":"owner-a"}',
          json: { username: 'owner-a' },
          respHeaders: { 'content-length': '500' },
        }),
        createResponse: { pk: 42 },
      },
    ],
    [
      'truncated malformed JSON earlier response',
      {
        earlier: rawEx('profile', 1, OWNER, 'GET', '/api/me/', 200, {
          body: '{"username":"owner-a","account":42,"tail":"cut',
        }),
        createResponse: { pk: 42 },
      },
    ],
    [
      'JSON object-key sighting in earlier response',
      {
        earlier: ex('profile', 1, OWNER, 'GET', '/api/me/', 200, {
          username: 'owner-a',
          accounts: { '42': { role: 'owner' } },
        }),
        createResponse: { pk: 42 },
      },
    ],
    [
      'case-folded string pk sighting in earlier response',
      {
        earlier: ex('profile', 1, OWNER, 'GET', '/api/me/', 200, {
          username: 'owner-a',
          account: 'A7KX9QZ2',
        }),
        createResponse: { pk: 'a7kx9qz2' },
        pk: 'a7kx9qz2',
      },
    ],
    [
      'earlier Location header naming the id segment',
      {
        earlier: rawEx('profile', 1, OWNER, 'GET', '/api/me/', 302, {
          body: '',
          respHeaders: { location: '/api/accounts/42/' },
        }),
        createResponse: { pk: 42 },
      },
    ],
  ]
  for (const [label, opts] of cases) {
    const v = judgeRecordedTenancy(wireReadInput(opts))
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
  }
  // A repeated key in the create request body leaves the setup request undecodable
  // (`json_duplicate_key`), so the victim anchor cannot be proven private: it fails
  // closed at the earlier anchor gate instead of the freshness gate.
  const dupReq = judgeRecordedTenancy(
    wireReadInput({
      createResponse: { pk: 42 },
      createReq: `{"account":42,"account":99,"name":"${CANARY}"}`,
    }),
  )
  assert.equal(dupReq.confirmed, false, 'duplicate JSON key in create request body')
  assert.equal(dupReq.rejectedBy, 'effect_policy_open', dupReq.reason)
})

test('R3-05 review clean twins: distinct object key, distinct Location and distinct case-folded string pk still confirm (now an open policy, Tier 2)', () => {
  const twins: readonly [string, Parameters<typeof wireReadInput>[0]][] = [
    [
      'distinct object key',
      {
        earlier: ex('profile', 1, OWNER, 'GET', '/api/me/', 200, {
          username: 'owner-a',
          accounts: { '43': { role: 'owner' } },
        }),
        createResponse: { pk: 42 },
      },
    ],
    [
      'distinct Location path (host port ignored)',
      {
        earlier: rawEx('profile', 1, OWNER, 'GET', '/api/me/', 302, {
          body: '',
          respHeaders: { location: 'http://127.0.0.1:42/api/accounts/43/' },
        }),
        createResponse: { pk: 42 },
      },
    ],
    [
      'distinct string pk',
      {
        earlier: ex('profile', 1, OWNER, 'GET', '/api/me/', 200, {
          username: 'owner-a',
          account: 'B8LY0RA3',
        }),
        createResponse: { pk: 'a7kx9qz2' },
        pk: 'a7kx9qz2',
      },
    ],
    [
      'exact Content-Length JSON response without id',
      {
        earlier: rawEx('profile', 1, OWNER, 'GET', '/api/me/', 200, {
          body: '{"username":"owner-a"}',
          json: { username: 'owner-a' },
          respHeaders: { 'content-length': '22' },
        }),
        createResponse: { pk: 42 },
      },
    ],
  ]
  for (const [label, opts] of twins) {
    const v = judgeRecordedTenancy(wireReadInput(opts))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
  }
})
