/**
 * `tenancy_canary` read: per-caller sanitized subset of a shared object @kernel.
 *
 * When a victim-persona readback of the byte-identical request returns the matched object with a strict superset of the
 * probe's keys, a stripped key holds a substantive value, and the canary sits only in retained keys, the server enforced a
 * field projection on an intentionally shared object (`cross_tenant_read_sanitized_subset`). Every other shape keeps the
 * existing verdict: identical keysets, boolean / empty-only extras, a canary also in a stripped key, a request-plane
 * difference, a disagreeing owner view, or a non-JSON body.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const PATH = '/api/items/item_a1'
const OWNER = {
  persona: 'owner_a',
  tenant: 'tenant-a',
  role: 'owner',
  token: 'Bearer parity-owner-a',
}
const MEMBER = {
  persona: 'member_b',
  tenant: 'tenant-b',
  role: 'member',
  token: 'Bearer parity-member-b',
}
const THIRD = {
  persona: 'member_c',
  tenant: 'tenant-c',
  role: 'member',
  token: 'Bearer parity-member-c',
}
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  status: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): TenancyCanaryExchange {
  const text = typeof body === 'string' ? body : JSON.stringify(body)
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: PATH,
    requestHeaders: { ...(actor ? { authorization: actor.token } : {}), ...extraHeaders },
    status,
    responseHeaders: {
      'content-type': typeof body === 'string' ? 'text/plain' : 'application/json',
    },
    responseBody: text,
    ...(typeof body === 'string' ? {} : { responseJson: body }),
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

function readInput(
  ownerBody: unknown,
  probeBody: unknown,
  opts: { probeHeaders?: Record<string, string>; extraOwner?: unknown } = {},
): TenancyCanaryInput {
  const anchor = ex('entitled', 1, OWNER, 200, ownerBody)
  const extra = opts.extraOwner === undefined ? [] : [ex('owner2', 4, OWNER, 200, opts.extraOwner)]
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'entitled',
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: ex('prb', 2, MEMBER, 200, probeBody, opts.probeHeaders),
    anonExchanges: [ex('denied', 3, null, 401, { error: 'authentication_required' })],
    controlExchanges: [],
    transcript: extra,
    priorRunGrants: [],
  }
}

const shared = { id: 'item_a1', tenant_id: 'tenant-a', display: CANARY }
const ownerFull = { ...shared, contact: 'parity-owner-contact', profile: { locale: 'en' } }

test('sanitized subset with a substantive stripped key rejects', () => {
  const v = judgeRecordedTenancy(readInput(ownerFull, shared))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test('identical substantive keyset (shared serializer) still confirms (now an open policy, Tier 2)', () => {
  const v = judgeRecordedTenancy(readInput(ownerFull, ownerFull))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('only boolean / null / empty owner-only keys still confirms (now an open policy, Tier 2)', () => {
  const owner = {
    ...shared,
    isOwner: true,
    canEdit: false,
    note: '  ',
    gone: null,
    tags: [],
    meta: { a: true },
  }
  const v = judgeRecordedTenancy(readInput(owner, shared))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('canary also inside a stripped owner-only key still confirms (now an open policy, Tier 2)', () => {
  const v = judgeRecordedTenancy(readInput({ ...ownerFull, contact: `x-${CANARY}` }, shared))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('probe request-plane difference (extra non-credential header) still confirms (now an open policy, Tier 2)', () => {
  const v = judgeRecordedTenancy(
    readInput(ownerFull, shared, { probeHeaders: { 'x-fields': 'display' } }),
  )
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('a disagreeing victim view of the same request still confirms (now an open policy, Tier 2)', () => {
  const v = judgeRecordedTenancy(readInput(ownerFull, shared, { extraOwner: shared }))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('probe keys outside the owner keyset still confirm (now an open policy, Tier 2)', () => {
  const v = judgeRecordedTenancy(readInput(ownerFull, { ...shared, viewer: 'member_b' }))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('non-JSON bodies keep the existing verdict', () => {
  const v = judgeRecordedTenancy(readInput(`owner ${CANARY} contact`, `member ${CANARY}`))
  assert.notEqual(v.rejectedBy, 'cross_tenant_read_sanitized_subset')
})

test('a bare reference projection (one key besides the canary carrier) still confirms (now an open policy, Tier 2)', () => {
  const bare = { id: 'item_a1', display: CANARY }
  const v = judgeRecordedTenancy(readInput({ ...bare, contact: 'parity-owner-contact' }, bare))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

// Collection reads: the probe lists the matched object inside an array; the victim's item readback is `<path>/<id>`.
const LIST = '/api/items'
const at = (e: TenancyCanaryExchange, path: string, method = 'GET'): TenancyCanaryExchange => ({
  ...e,
  path,
  method,
})
const peer = { id: 'item_b9', tenant_id: 'tenant-b', display: 'peer-display' }
function collectionInput(
  views: readonly TenancyCanaryExchange[],
  probeBody: unknown = [peer, shared],
  opts: {
    anchor?: TenancyCanaryExchange
    probePath?: string
    probeHeaders?: Record<string, string>
  } = {},
): TenancyCanaryInput {
  const base = readInput(ownerFull, shared)
  const anchor = opts.anchor ?? views[0]!
  return {
    ...base,
    victimSetupExchange: anchor,
    probeExchange: at(
      ex('prb', 2, MEMBER, 200, probeBody, opts.probeHeaders),
      opts.probePath ?? LIST,
    ),
    anonExchanges: [
      at(ex('denied', 3, null, 401, { error: 'authentication_required' }), opts.probePath ?? LIST),
    ],
    // B10a: a listing probe needs a named third-tenant denial; an anon 401 alone never scopes its audience.
    controlExchanges: [
      at(
        ex('third', 5, THIRD, 403, { error: 'forbidden' }, opts.probeHeaders),
        opts.probePath ?? LIST,
      ),
    ],
    transcript: views.filter(v => v !== anchor),
  }
}
const ownerItem = (
  body: unknown,
  path = `${LIST}/item_a1`,
  seq = 1,
  id = 'entitled',
): TenancyCanaryExchange => at(ex(id, seq, OWNER, 200, body), path)

test('collection read of a sanitized subset vetoed by the victim item readback', () => {
  const v = judgeRecordedTenancy(collectionInput([ownerItem(ownerFull)]))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test('collection read inside a wrapper array property, trailing-slash path, still vetoes', () => {
  const v = judgeRecordedTenancy(
    collectionInput(
      [ownerItem(ownerFull)],
      { data: [peer, shared], total: 2 },
      { probePath: `${LIST}/` },
    ),
  )
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test('collection read with a same-keyset victim item readback still confirms (now an open policy, Tier 2)', () => {
  const v = judgeRecordedTenancy(collectionInput([ownerItem({ ...shared, isOwner: true })]))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('collection read with no victim item readback still confirms (now an open policy, Tier 2)', () => {
  const create = at(ex('entitled', 1, OWNER, 201, ownerFull), LIST, 'POST')
  const v = judgeRecordedTenancy(collectionInput([create]))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('victim item readback with a query, another prefix, or another id is not a view (now an open policy, Tier 2)', () => {
  for (const path of [
    `${LIST}/item_a1?expand=1`,
    `/api/admin/items/item_a1`,
    `${LIST}/item_a1/detail`,
  ]) {
    const v = judgeRecordedTenancy(collectionInput([ownerItem(ownerFull, path)]))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${path}: ${v.reason}`)
  }
})

test('probe request-plane difference keeps the collection verdict (now an open policy, Tier 2)', () => {
  const opts = { probeHeaders: { 'x-fields': 'display' } }
  const v = judgeRecordedTenancy(collectionInput([ownerItem(ownerFull)], [peer, shared], opts))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('a queried collection probe never borrows the item readback', () => {
  const opts = { probePath: `${LIST}?fields=display` }
  const v = judgeRecordedTenancy(collectionInput([ownerItem(ownerFull)], [peer, shared], opts))
  assert.notEqual(v.rejectedBy, 'cross_tenant_read_sanitized_subset')
})

test('matched object outside any array (non-collection shape) keeps the verdict (now an open policy, Tier 2)', () => {
  const v = judgeRecordedTenancy(
    collectionInput([ownerItem(ownerFull)], { item: shared, peers: [peer] }),
  )
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('a disagreeing victim collection view beside the item readback still confirms (now an open policy, Tier 2)', () => {
  const ownerList = at(ex('owner_list', 4, OWNER, 200, [peer, shared]), LIST)
  const v = judgeRecordedTenancy(collectionInput([ownerItem(ownerFull), ownerList]))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('a missing / same-keyset / non-JSON item readback never overrides an agreeing same-request view', () => {
  const ownerList = at(ex('entitled', 1, OWNER, 200, [peer, ownerFull]), LIST)
  for (const [status, body] of [
    [404, { error: 'not_found' }],
    [200, shared],
    [200, '<!doctype html><div id="root"></div>'],
  ] as const) {
    const item = at(ex('owner_item', 4, OWNER, status, body), `${LIST}/item_a1`)
    const v = judgeRecordedTenancy(collectionInput([ownerList, item]))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${status}: ${v.reason}`)
  }
})
