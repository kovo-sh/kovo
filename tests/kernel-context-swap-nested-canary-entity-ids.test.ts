/**
 * C10V12-P1-4-NESTED-CANARY-ENTITY-IDS @kernel: `canaryEntityIds` harvests `<noun>_id` FKs from the innermost canary
 * record AND its id-less plain sub-objects along the canary path (`{ id, item: { media_id, title: <canary> } }`), but
 * never from a sibling subtree or array element that does not hold the canary, never through an array, never past an
 * ambiguous fork (two entries holding the canary), and never from another id-bearing record.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { canaryEntityIds } from '../src/server/kernel/support/canary-object-custody.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4412'
const CANARY = 'kovo_tc_8a1c3e5f7b9d2f4a6c8e0b1d3f5a7c9e'
const FK = 'mx42ab7c'
const SIBLING_FK = 'mx99ee1f'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer nest-a' }
const MEMBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer nest-b' }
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

/** Owner create (server mints every id; the request sends only the canary) then a cross-tenant read of `probePath`. */
function verdict(created: unknown, probePath: string, probeBody: unknown) {
  const setup = ex('setup', 1, OWNER, 'POST', '/api/entries', 201, created, { title: CANARY })
  const input: TenancyCanaryInput = {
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
    probeExchange: ex('prb', 2, MEMBER, 'GET', probePath, 200, probeBody),
    anonExchanges: [ex('anon', 3, null, 'GET', probePath, 401, { error: 'unauthorized' })],
    transcript: [],
  }
  return judgeRecordedTenancy(input)
}

describe('canaryEntityIds: FKs of id-less sub-objects on the canary path', () => {
  it('nested plain object on the canary path binds its <noun>_id', () => {
    const ids = canaryEntityIds({ id: 10, item: { media_id: FK, title: CANARY } }, CANARY)
    assert.deepEqual(ids, { chain: ['10'], fks: [FK] })
  })

  it('descends several id-less levels, innermost record FKs first', () => {
    const body = { id: 10, list_id: 'ls5c0d9e', item: { meta: { media_id: FK, title: CANARY } } }
    assert.deepEqual(canaryEntityIds(body, CANARY), { chain: ['10'], fks: ['ls5c0d9e', FK] })
  })

  it('FP: an unrelated sibling object never binds', () => {
    const body = { id: 10, other: { media_id: SIBLING_FK }, item: { title: CANARY } }
    assert.deepEqual(canaryEntityIds(body, CANARY), { chain: ['10'], fks: [] })
  })

  it('FP: never crosses an array (sibling element or the canary element itself)', () => {
    const body = {
      id: 10,
      items: [
        { media_id: SIBLING_FK, title: 'other' },
        { media_id: FK, title: CANARY },
      ],
    }
    assert.deepEqual(canaryEntityIds(body, CANARY), { chain: ['10'], fks: [] })
  })

  it('FP: two entries holding the canary fork the path; neither branch binds', () => {
    const body = {
      id: 10,
      a: { media_id: SIBLING_FK, title: CANARY },
      b: { media_id: FK, title: CANARY },
    }
    assert.deepEqual(canaryEntityIds(body, CANARY), { chain: ['10'], fks: [] })
  })

  it('FP: a canary scalar on the record beside a canary sub-object stops the descent', () => {
    const body = { id: 10, title: CANARY, item: { media_id: SIBLING_FK, note: CANARY } }
    assert.deepEqual(canaryEntityIds(body, CANARY), { chain: ['10'], fks: [] })
  })

  it('FP (R3-05 review): an id-bearing sub-record with a public or overlong id never binds its FK', () => {
    for (const id of ['public', 'anonymous', 'none', 'a'.repeat(129)]) {
      const body = { id: 10, item: { id, media_id: FK, title: CANARY } }
      assert.deepEqual(canaryEntityIds(body, CANARY), { chain: ['10'], fks: [] }, id)
      const wrapped = { id: 10, wrapper: { media_id: FK, item: { id, title: CANARY } } }
      assert.deepEqual(canaryEntityIds(wrapped, CANARY), { chain: ['10'], fks: [] }, `wrap:${id}`)
    }
  })

  it('FP (R3-05 review): an id-less wrapper whose canary lives only inside an array never binds its FK', () => {
    const body = {
      id: 10,
      wrapper: {
        media_id: FK,
        items: [{ id: 99, title: 'other' }, { title: CANARY }],
      },
    }
    assert.deepEqual(canaryEntityIds(body, CANARY), { chain: ['10'], fks: [] })
  })

  it('TP (R3-05 review): two canary scalars or a sibling id-bearing record on the item still bind its FK', () => {
    assert.deepEqual(
      canaryEntityIds({ id: 10, item: { media_id: FK, title: CANARY, slug: CANARY } }, CANARY),
      { chain: ['10'], fks: [FK] },
    )
    assert.deepEqual(
      canaryEntityIds(
        { id: 10, item: { media_id: FK, title: CANARY, author: { id: 99, name: 'alice' } } },
        CANARY,
      ),
      { chain: ['10'], fks: [FK] },
    )
  })
})

describe('tenancy_canary read: nested canary-path FK binding', () => {
  it('TP: a probe addressing the server-minted nested FK binds it (now an open policy, Tier 2)', () => {
    const v = verdict({ id: 41, item: { media_id: FK, title: CANARY } }, `/api/media/${FK}`, {
      media_id: FK,
      title: CANARY,
    })
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('FP: a probe addressing an FK from a sibling branch without the canary never binds', () => {
    const created = { id: 41, related: { media_id: SIBLING_FK }, item: { title: CANARY } }
    const v = verdict(created, `/api/media/${SIBLING_FK}`, { media_id: SIBLING_FK, title: CANARY })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('FP: a probe addressing an FK from a sibling array element never binds', () => {
    const created = {
      id: 41,
      items: [{ media_id: SIBLING_FK, title: 'other' }, { title: CANARY }],
    }
    const v = verdict(created, `/api/media/${SIBLING_FK}`, { media_id: SIBLING_FK, title: CANARY })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('FP: an own FK plus a nested FK name no one object (uniqueness: none binds)', () => {
    const created = { id: 41, list_id: 'ls5c0d9e', item: { media_id: FK, title: CANARY } }
    const v = verdict(created, `/api/media/${FK}`, { media_id: FK, title: CANARY })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('FP (R3-05 review): an FK inside a public-id or overlong-id sub-record never binds', () => {
    for (const id of ['public', 'a'.repeat(129)]) {
      const created = { id: 41, item: { id, media_id: FK, title: CANARY } }
      const v = verdict(created, `/api/media/${FK}`, { media_id: FK, title: CANARY })
      assert.equal(v.confirmed, false, id)
      assert.equal(v.rejectedBy, 'effect_policy_open', id)
    }
  })

  it('FP (R3-05 review): an FK on a wrapper above an array holding the canary never binds', () => {
    const created = {
      id: 41,
      wrapper: { media_id: FK, items: [{ id: 99, title: 'other' }, { title: CANARY }] },
    }
    const v = verdict(created, `/api/media/${FK}`, { media_id: FK, title: CANARY })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })
})
