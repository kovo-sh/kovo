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
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'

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
  const v = evaluateTenancyCanary(readInput(ownerFull, shared))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'cross_tenant_read_sanitized_subset')
})

test('identical substantive keyset (shared serializer) still confirms', () => {
  const v = evaluateTenancyCanary(readInput(ownerFull, ownerFull))
  assert.equal(v.confirmed, true, v.reason)
})

test('only boolean / null / empty owner-only keys still confirms', () => {
  const owner = {
    ...shared,
    isOwner: true,
    canEdit: false,
    note: '  ',
    gone: null,
    tags: [],
    meta: { a: true },
  }
  const v = evaluateTenancyCanary(readInput(owner, shared))
  assert.equal(v.confirmed, true, v.reason)
})

test('canary also inside a stripped owner-only key still confirms', () => {
  const v = evaluateTenancyCanary(readInput({ ...ownerFull, contact: `x-${CANARY}` }, shared))
  assert.equal(v.confirmed, true, v.reason)
})

test('probe request-plane difference (extra non-credential header) still confirms', () => {
  const v = evaluateTenancyCanary(
    readInput(ownerFull, shared, { probeHeaders: { 'x-fields': 'display' } }),
  )
  assert.equal(v.confirmed, true, v.reason)
})

test('a disagreeing victim view of the same request still confirms', () => {
  const v = evaluateTenancyCanary(readInput(ownerFull, shared, { extraOwner: shared }))
  assert.equal(v.confirmed, true, v.reason)
})

test('probe keys outside the owner keyset still confirm', () => {
  const v = evaluateTenancyCanary(readInput(ownerFull, { ...shared, viewer: 'member_b' }))
  assert.equal(v.confirmed, true, v.reason)
})

test('non-JSON bodies keep the existing verdict', () => {
  const v = evaluateTenancyCanary(readInput(`owner ${CANARY} contact`, `member ${CANARY}`))
  assert.notEqual(v.rejectedBy, 'cross_tenant_read_sanitized_subset')
})

test('a bare reference projection (one key besides the canary carrier) still confirms', () => {
  const bare = { id: 'item_a1', display: CANARY }
  const v = evaluateTenancyCanary(readInput({ ...bare, contact: 'parity-owner-contact' }, bare))
  assert.equal(v.confirmed, true, v.reason)
})
