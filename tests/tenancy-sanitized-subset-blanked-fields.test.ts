/**
 * `tenancy_canary` read: sanitized subset with blanked (not removed) private fields @kernel.
 *
 * An intentionally shared object whose per-viewer projection keeps every key but blanks a substantive owner-only value to
 * exactly `""` / `null` is the same per-caller redaction as removing the key (`cross_tenant_read_sanitized_subset`). A
 * full-view BOLA (the prober gets the owner's whole object), a blank over an already-blank owner value, any other
 * "empty-looking" probe value, a canary in a blanked key, or a bare reference projection keeps the confirmed verdict.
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
const PATH = '/api/v1/templates/tpl_a1'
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

function ex(
  id: string,
  seq: number,
  actor: typeof OWNER | null,
  status: number,
  body: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: PATH,
    requestHeaders: actor ? { authorization: actor.token } : {},
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

function readInput(
  ownerBody: unknown,
  probeBody: unknown,
  extraOwner?: unknown,
): TenancyCanaryInput {
  const anchor = ex('entitled', 1, OWNER, 200, ownerBody)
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
    probeExchange: ex('prb', 2, MEMBER, 200, probeBody),
    anonExchanges: [ex('denied', 3, null, 401, { error: 'authentication_required' })],
    controlExchanges: [],
    transcript: extraOwner === undefined ? [] : [ex('owner2', 4, OWNER, 200, extraOwner)],
    priorRunGrants: [],
  }
}

const shared = {
  id: 'tpl_a1',
  tenant_id: 'tenant-a',
  name: CANARY,
  description: 'parity shared template',
}
const owner = {
  ...shared,
  secret: 'parity-owner-a-template-secret',
  token: 'parity-owner-a-token-value',
}

const rejected = (input: TenancyCanaryInput): void => {
  const v = judgeRecordedTenancy(input)
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'effect_policy_open')
}
const confirmed = (input: TenancyCanaryInput): void => {
  const v = judgeRecordedTenancy(input)
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
}

test('removed private keys still reject (existing projection shape)', () => {
  rejected(readInput(owner, shared))
})

test('private key blanked to "" rejects as a sanitized subset', () => {
  rejected(readInput(owner, { ...owner, secret: '' }))
})

test('private key blanked to null rejects as a sanitized subset', () => {
  rejected(readInput(owner, { ...owner, secret: null }))
})

test('mixed blanked and removed private keys reject', () => {
  const { token: _token, ...kept } = owner
  rejected(readInput(owner, { ...kept, secret: '' }))
})

test('full-view BOLA (prober receives the owner object verbatim) still confirms', () => {
  confirmed(readInput(owner, owner))
})

test('blank over an already-blank owner value is not a redaction', () => {
  const o = { ...shared, secret: '', token: null }
  confirmed(readInput(o, { ...o }))
})

test('other empty-looking probe values (whitespace, 0, false, [], {}) are not a redaction', () => {
  for (const blank of ['  ', 0, false, [], {}])
    confirmed(readInput(owner, { ...owner, secret: blank }))
})

test('canary inside a blanked owner key still confirms', () => {
  const o = { ...owner, secret: `x-${CANARY}` }
  confirmed(readInput(o, { ...o, secret: '' }))
})

test('blanked bare reference projection (one key besides the carrier) still confirms', () => {
  const bare = { id: 'tpl_a1', name: CANARY, secret: 'parity-owner-a-template-secret' }
  confirmed(readInput(bare, { ...bare, secret: '' }))
})

test('a second owner view that is itself blanked disagrees and keeps the verdict', () => {
  confirmed(readInput(owner, { ...owner, secret: '' }, { ...owner, secret: '' }))
})

test('probe keys outside the owner keyset with a blanked key still confirm', () => {
  confirmed(readInput(owner, { ...owner, secret: '', viewer: 'member_b' }))
})
