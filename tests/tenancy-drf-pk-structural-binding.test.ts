/**
 * `tenancy_canary` structural root-scalar object binding for canary-ECHOING victim creates @kernel
 * (TENANCY-STRUCTURAL-PK-BINDING).
 *
 * A create that echoes the canary but names its primary key outside `ID_KEY_RE` (a `{pk: 42, name: <canary>}` create,
 * or any `{record_code: 'rec_…'}` server-minted key) binds the victim object only through a root scalar whose exact value
 * is the probe's final post-collection segment, which the readback record owns under the same key, and which the create
 * request never sent and no earlier exchange carried. Mismatched or client-chosen values stay unbound (fail closed).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { baselineIdKeyKind } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4411'
const CANARY = 'kovo_tc_5b2e8f1a9c3d47e6b0a4f7c2d9e1b836'
const MUTATION = 'kovo_tc_c4a91e7f2b6d4038a5e1f9b3d7c2a610'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer drf-pk-a' }
const MEMBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer drf-pk-b' }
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

interface ReadShape {
  readonly collection?: string
  readonly createRequest?: Record<string, unknown>
  readonly createResponse: Record<string, unknown>
  readonly probePath: string
  readonly probeResponse: unknown
  readonly earlier?: TenancyCanaryExchange
}
/** Victim create (echoes the canary) -> cross-tenant GET -> anon denied control. */
function readInput(s: ReadShape): TenancyCanaryInput {
  const seq0 = s.earlier ? 1 : 0
  const setup = ex(
    'setup',
    seq0 + 1,
    OWNER,
    'POST',
    s.collection ?? '/api/accounts/',
    201,
    s.createResponse,
    s.createRequest ?? { name: CANARY },
  )
  const probe = ex('prb', seq0 + 2, MEMBER, 'GET', s.probePath, 200, s.probeResponse)
  const anon = ex('anon', seq0 + 3, null, 'GET', s.probePath, 401, { detail: 'unauthorized' })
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
    transcript: s.earlier ? [s.earlier, anon] : [anon],
  }
}

const drfRead = (over: Partial<ReadShape> = {}): TenancyCanaryInput =>
  readInput({
    createResponse: { pk: 42, name: CANARY, url: 'http://127.0.0.1:4411/api/accounts/42/' },
    probePath: '/api/accounts/42/',
    probeResponse: { pk: 42, name: CANARY },
    ...over,
  })

test('DRF pk: a canary-echoing `{pk: 42}` create binds the probed object and confirms a cross-tenant read (now an open policy, Tier 2)', () => {
  const v = judgeRecordedTenancy(drfRead())
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('arbitrary server-minted root key `{record_code}` binds the probed object (now an open policy, Tier 2)', () => {
  const v = judgeRecordedTenancy(
    readInput({
      collection: '/api/records',
      createResponse: { record_code: 'rec_99Hq2Lx', title: CANARY },
      probePath: '/api/records/rec_99Hq2Lx',
      probeResponse: { record_code: 'rec_99Hq2Lx', title: CANARY },
    }),
  )
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('clean twin: a probe on a different pk than the create echoed never binds', () => {
  const v = judgeRecordedTenancy(
    drfRead({ probePath: '/api/accounts/99/', probeResponse: { pk: 99, name: CANARY } }),
  )
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('clean twin: a client-supplied (reflected) scalar is not server-minted', () => {
  const v = judgeRecordedTenancy(
    readInput({
      collection: '/api/records',
      createRequest: { record_code: 'rec_99Hq2Lx', title: CANARY },
      createResponse: { record_code: 'rec_99Hq2Lx', title: CANARY },
      probePath: '/api/records/rec_99Hq2Lx',
      probeResponse: { record_code: 'rec_99Hq2Lx', title: CANARY },
    }),
  )
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  const numeric = judgeRecordedTenancy(drfRead({ createRequest: { name: CANARY, pk: '42' } }))
  assert.equal(numeric.rejectedBy, 'effect_policy_open', numeric.reason)
})

test('clean twins: readback key mismatch, non-final / non-collection segment, prior appearance stay unbound', () => {
  const twins: readonly [string, Partial<ReadShape>][] = [
    ['probe record lacks the bound key', { probeResponse: { id: 7, name: CANARY } }],
    ['probe record holds a different value', { probeResponse: { pk: 43, name: CANARY } }],
    [
      'probe record carries the canary only in an array element',
      { probeResponse: { pk: 42, name: 'other', related: [{ name: CANARY }] } },
    ],
    ['sub-resource tail', { probePath: '/api/accounts/42/members/' }],
    ['other collection', { probePath: '/api/projects/42/' }],
    ['update path is not a create', { collection: '/api/accounts/42/' }],
    [
      'value already returned under the key before the create',
      { earlier: ex('list', 1, OWNER, 'GET', '/api/accounts/', 200, [{ pk: 42, name: 'x' }]) },
    ],
    [
      'value already addressed before the create',
      { earlier: ex('peek', 1, OWNER, 'GET', '/api/accounts/42/', 404, { detail: 'no' }) },
    ],
  ]
  for (const [label, shape] of twins) {
    const v = judgeRecordedTenancy(drfRead(shape))
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
  }
})

test('array creates and ID_KEY_RE records keep their existing binding', () => {
  const arr = judgeRecordedTenancy(
    readInput({
      createResponse: [{ pk: 42, name: CANARY }] as unknown as Record<string, unknown>,
      probePath: '/api/accounts/42/',
      probeResponse: { pk: 42, name: CANARY },
    }),
  )
  assert.equal(arr.rejectedBy, 'effect_policy_open', arr.reason)
  const idKeyed = judgeRecordedTenancy(
    drfRead({
      createResponse: { id: 42, pk: 7, name: CANARY },
      probePath: '/api/accounts/7/',
      probeResponse: { id: 42, pk: 7, name: CANARY },
    }),
  )
  assert.equal(
    idKeyed.confirmed,
    false,
    'an ID_KEY_RE id wins; the structural fallback never overrides it',
  )
})

/** Victim create (echoes canary) -> victim before-read -> cross-tenant PATCH -> anon control -> victim after-read. */
function writeInput(o: { path?: string; before?: unknown; createRequest?: unknown } = {}) {
  const path = o.path ?? '/api/accounts/42/'
  const setup = ex(
    'setup',
    1,
    OWNER,
    'POST',
    '/api/accounts/',
    201,
    { pk: 42, name: CANARY },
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
    {
      name: MUTATION,
    },
  )
  const anon = ex('anon', 4, null, 'PATCH', path, 401, { detail: 'unauthorized' }, { name: 'x' })
  const after = ex('after', 5, OWNER, 'GET', path, 200, { pk: 42, name: MUTATION })
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'write',
    victimCanary: CANARY,
    mutationCanary: MUTATION,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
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

test('DRF pk write: a cross-tenant PATCH on the created pk binds through the victim create (now an open policy, Tier 2)', () => {
  const v = judgeRecordedTenancy(writeInput())
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('DRF pk write clean twins: mismatched pk, client-sent pk and unbound before-read stay unbound', () => {
  for (const [label, o] of [
    ['mismatched pk', { path: '/api/accounts/99/', before: { pk: 99, name: CANARY } }],
    ['client-sent pk', { createRequest: { name: CANARY, pk: 42 } }],
    ['before-read lacks the key', { before: { name: CANARY } }],
  ] as const) {
    const v = judgeRecordedTenancy(writeInput(o))
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
  }
})

test('baseline extraction classifies a bare `pk` as the record own id', () => {
  assert.equal(baselineIdKeyKind('pk'), 'self')
  assert.equal(baselineIdKeyKind('id'), 'self')
  assert.equal(baselineIdKeyKind('account_pk'), null)
})

test('baseline extraction classifies bare structural id words (cuid/ulid/nanoid/uid/guid) as self', () => {
  for (const key of ['cuid', 'ulid', 'nanoid', 'uid', 'guid', 'CUID', 'Ulid'])
    assert.equal(baselineIdKeyKind(key), 'self', key)
  for (const key of ['account_cuid', 'order_ulid', 'user_nanoid'])
    assert.equal(baselineIdKeyKind(key), null, key)
  assert.equal(baselineIdKeyKind('account_uid'), 'ref')
})

test('corpus pin r305-drf-pk-mismatch-fp rejects on the binding; its pk-matched twin confirms (now an open policy, Tier 2)', () => {
  const c = JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity', 'corpus', 'r305-drf-pk-mismatch-fp.json'),
      'utf8',
    ),
  ) as {
    exchanges: {
      id: string
      method: string
      pathAndQuery: string
      persona: string | null
      status: number
      body: string
      requestJson?: unknown
    }[]
  }
  const actors: Readonly<Record<string, Actor>> = { owner_a: OWNER, member_b: MEMBER }
  const corpusInput = (probePath?: string, probeBody?: unknown): TenancyCanaryInput => {
    const [setup, probe, anon] = ['setup', 'prb', 'anon_same_object'].map((name, i) => {
      const e = c.exchanges.find(x => x.id === name)!
      const path = name === 'setup' || probePath === undefined ? e.pathAndQuery : probePath
      const body = name === 'prb' && probeBody !== undefined ? probeBody : JSON.parse(e.body)
      const actor = e.persona ? actors[e.persona]! : null
      return ex(e.id, i + 1, actor, e.method, path, e.status, body, e.requestJson)
    }) as [TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange]
    const canary = /kovo_tc_[0-9a-f]{32}/.exec(setup.responseBody ?? '')![0]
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
  const pin = judgeRecordedTenancy(corpusInput())
  assert.equal(pin.confirmed, false)
  assert.equal(pin.rejectedBy, 'effect_policy_open', pin.reason)
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(c.exchanges[0]!.body)![0]
  const twin = judgeRecordedTenancy(corpusInput('/api/accounts/42/', { pk: 42, name: canary }))
  assert.equal(twin.rejectedBy, 'effect_policy_open', twin.reason)
})

test('R3-05 review: write after-read with the mutation canary only in an array element stays unproven (now an open policy, Tier 2)', () => {
  const base = writeInput()
  const after = (body: unknown): TenancyCanaryInput => ({
    ...base,
    afterReadExchange: ex('after', 5, OWNER, 'GET', '/api/accounts/42/', 200, body),
  })
  const audit = judgeRecordedTenancy(
    after({ pk: 42, name: CANARY, activity: [{ actor: 'member_b', attempted: MUTATION }] }),
  )
  assert.equal(audit.confirmed, false)
  assert.equal(audit.rejectedBy, 'effect_policy_open', audit.reason)
  const own = judgeRecordedTenancy(after({ pk: 42, name: MUTATION, activity: [] }))
  assert.equal(own.rejectedBy, 'effect_policy_open', own.reason)
})

test('R3-05 review: a create whose request header carried the scalar is not server-minted', () => {
  const r = drfRead()
  const setup = r.victimSetupExchange!
  const v = judgeRecordedTenancy({
    ...r,
    victimSetupExchange: {
      ...setup,
      requestHeaders: { ...setup.requestHeaders, 'x-object-key': '42' },
    },
  })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})
