/**
 * FIX-C10V9-NESTED-ENTITY-ID-BINDING @kernel (post-merge R2 fix-forward PMR-E9AED9593BE3): `tenancy_canary` read-mode
 * nested-entity FK binding decides on wire / custody evidence, never on key vocabulary. A server-minted own `<noun>_id`
 * FK binds identically whatever its noun spells (`media_id`, `user_id`, `project_id`, ...), and an FK that any
 * non-victim 2xx response (other than the probe) returned is never victim custody, so it never binds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { canaryEntityIds } from '../src/server/kernel/support/canary-object-custody.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4411'
const CANARY = 'kovo_tc_7d2e4f6a8b0c1d3e5f7a9b1c3d5e7f9a'
const FK = 'mx7f3a2c'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer fk-a' }
const MEMBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer fk-b' }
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
  hdrs: Record<string, string> = {},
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
    responseHeaders: { ...JSON_HDR, ...hdrs },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

/** Victim create minting record `41` and its own FK under `key`; `between` runs after the create, before the probe. */
function input(
  key: string,
  between: readonly TenancyCanaryExchange[] = [],
  extra: Record<string, unknown> = {},
  prior: readonly TenancyCanaryExchange[] = [],
  fk = FK,
): TenancyCanaryInput {
  const setup = ex(
    'setup',
    1,
    OWNER,
    'POST',
    '/api/entries',
    201,
    { id: 41, [key]: fk, ...extra, notes: CANARY },
    { notes: CANARY },
  )
  const n = between.length
  const probe = ex('prb', n + 2, MEMBER, 'GET', `/api/things/${fk}`, 200, {
    [key]: fk,
    notes: CANARY,
  })
  const anon = ex('anon', n + 3, null, 'GET', `/api/things/${fk}`, 401, { error: 'unauthorized' })
  return {
    priorRunGrants: prior,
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
    transcript: [...between, anon],
  }
}

const NOUNS = [
  'media_id',
  'user_id',
  'owner_id',
  'project_id',
  'team_id',
  'org_id',
  'created_by_id',
]

describe('tenancy_canary nested FK binding: custody, not vocabulary (R2)', () => {
  it('canaryEntityIds returns every syntactic <noun>_id FK, whatever its noun', () => {
    for (const key of NOUNS) {
      const ids = canaryEntityIds({ id: 41, [key]: FK, notes: CANARY }, CANARY)
      assert.deepEqual(ids, { chain: ['41'], fks: [FK] }, key)
    }
  })

  it('TP: a probe addressing the server-minted FK binds identically for every key noun (now an open policy, Tier 2)', () => {
    for (const key of NOUNS) {
      const v = judgeRecordedTenancy(input(key))
      assert.equal(v.rejectedBy, 'effect_policy_open', `${key}: ${v.reason}`)
      assert.equal(v.rejectedBy, 'effect_policy_open', key)
    }
  })

  it('FP: an FK a non-victim 2xx response returned after the create is not victim custody', () => {
    for (const key of ['media_id', 'inbox_ref_id']) {
      const held = ex('att_list', 2, MEMBER, 'GET', '/api/things', 200, { items: [{ id: FK }] })
      const v = judgeRecordedTenancy(input(key, [held]))
      assert.equal(v.confirmed, false, key)
      assert.equal(v.rejectedBy, 'effect_policy_open', key)
    }
  })

  it('a non-victim denial that never returned the FK keeps the binding (now an open policy, Tier 2)', () => {
    const denied = ex('att_try', 2, MEMBER, 'GET', `/api/entries/41`, 404, { error: 'not_found' })
    const v = judgeRecordedTenancy(input('media_id', [denied]))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('FP (R3-05 review): an FK served to the prober in a header or redirect is not victim custody', () => {
    const served = [
      ex('att_me', 2, MEMBER, 'GET', '/api/session', 200, { name: 'b' }, undefined, {
        'set-cookie': `ws=${FK}; Path=/`,
      }),
      ex('att_go', 2, MEMBER, 'GET', '/api/home', 302, {}, undefined, { location: `/w/${FK}` }),
      ex(
        'att_new',
        2,
        MEMBER,
        'POST',
        '/api/joins',
        201,
        {},
        {},
        { location: `/api/things/${FK}` },
      ),
    ]
    for (const held of served) {
      const v = judgeRecordedTenancy(input('workspace_id', [held]))
      assert.equal(v.confirmed, false, held.exchangeId)
      assert.equal(v.rejectedBy, 'effect_policy_open', held.exchangeId)
    }
  })

  it('FP (R3-05 review): an exchange reusing the probe exchangeId under another seq still counts', () => {
    const twin = ex('prb', 2, null, 'GET', '/api/public', 200, { items: [{ ref: FK }] })
    const v = judgeRecordedTenancy(input('workspace_id', [twin]))
    assert.equal(v.confirmed, false)
  })

  it('FP (R3-05 review): a foreign-served sibling never resolves two minted FKs into one', () => {
    const THIRD = { persona: 'member_c', tenant: 'tenant-c', role: 'member', auth: 'Bearer fk-c' }
    const aux = ex('c_aux', 2, THIRD, 'GET', '/api/aux', 200, { items: [{ id: 'qz9k4w1p' }] })
    const v = judgeRecordedTenancy(input('media_id', [aux], { aux_id: 'qz9k4w1p' }))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('FP (R3-05 review 2): a non-victim response of any status that serves the FK is not victim custody', () => {
    const served = [
      ex(
        'att_acc',
        2,
        MEMBER,
        'POST',
        '/api/invites/accept',
        409,
        { error: 'dup', ws: FK },
        { t: 'x' },
      ),
      ex('att_bad', 2, MEMBER, 'POST', '/api/forms', 422, { field: FK }, { t: 'x' }),
      ex('att_err', 2, MEMBER, 'GET', '/api/home', 500, { trace: FK }),
      ex('att_deny', 2, MEMBER, 'GET', '/api/admin', 403, { scope: FK }),
    ]
    for (const held of served) {
      const v = judgeRecordedTenancy(input('workspace_id', [held]))
      assert.equal(v.confirmed, false, held.exchangeId)
      assert.equal(v.rejectedBy, 'effect_policy_open', held.exchangeId)
    }
  })

  it('FP (R3-05 review 2): a prior-run exchange serving the FK in a header is not victim custody', () => {
    const prior = [
      ex('pr_ck', 0, MEMBER, 'GET', '/api/session', 200, { n: 1 }, undefined, {
        'set-cookie': `ws=${FK}`,
      }),
      ex('pr_go', 0, MEMBER, 'GET', '/api/home', 302, {}, undefined, { location: `/w/${FK}` }),
    ]
    for (const p of prior) {
      const v = judgeRecordedTenancy(input('workspace_id', [], {}, [p]))
      assert.equal(v.confirmed, false, p.exchangeId)
    }
  })

  it('FP (R3-05 review 2): a percent-encoded serving of the FK is not victim custody', () => {
    const id = 'ws:b7x9k2m4'
    const enc = encodeURIComponent(id)
    const served = [
      ex('att_go', 2, MEMBER, 'GET', '/api/home', 302, {}, undefined, { location: `/w/${enc}` }),
      ex('att_ck', 2, MEMBER, 'GET', '/api/session', 200, { n: 1 }, undefined, {
        'set-cookie': `ws=${enc}`,
      }),
    ]
    for (const held of served) {
      const v = judgeRecordedTenancy(input('workspace_id', [held], {}, [], id))
      assert.equal(v.confirmed, false, held.exchangeId)
    }
  })

  it('TP: an anon denial echoing the FK its own request addressed keeps the binding (now an open policy, Tier 2)', () => {
    const shape = input('workspace_id')
    const anon = {
      ...shape.anonExchanges?.[0]!,
      responseBody: JSON.stringify({ error: `no ${FK}` }),
    }
    const v = judgeRecordedTenancy({ ...shape, anonExchanges: [anon], transcript: [anon] })
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('FP (R3-05 review 3): a non-anon denial whose request sent the FK never launders custody', () => {
    const W = FK
    const gql = {
      data: { workspace: { id: W, name: 'Acme' } },
      errors: [{ message: 'FORBIDDEN', path: ['b'] }],
    }
    const served = [
      ex('att_403', 2, MEMBER, 'GET', `/api/workspaces/${W}/settings`, 403, {
        workspace: { id: W },
      }),
      ex('att_env', 2, MEMBER, 'GET', `/api/workspaces/${W}`, 200, { ok: false, data: { id: W } }),
      ex('att_gql', 2, MEMBER, 'POST', '/graphql', 200, gql, { query: `{w(id:"${W}"){id}}` }),
      ex(
        'att_ck',
        2,
        MEMBER,
        'POST',
        '/api/switch',
        403,
        { e: 1 },
        { workspace_id: W },
        { 'set-cookie': `ws=${W}` },
      ),
    ]
    for (const held of served) {
      const v = judgeRecordedTenancy(input('workspace_id', [held]))
      assert.equal(v.confirmed, false, held.exchangeId)
      assert.equal(v.rejectedBy, 'effect_policy_open', held.exchangeId)
    }
  })
})
