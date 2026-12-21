/**
 * batch-5apps P0-2: a member's anti-forgery `403` on a state-changing request is not a role denial. The live role-denial
 * ledger admits an unsafe-method member denial only under host-observed anti-forgery control evidence on the same
 * request (owner control sent with the member's anti-forgery carriage, member's own non-denied `2xx`), never on
 * response wording: the refusal bodies below are deliberately identical between the anti-forgery and role cases.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'
import type { IntraTenantRbacExchange } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { resolveLiveDynamicRolePremise } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const O = 'http://127.0.0.1:4010'
const TENANT = 'org-a'
const PATH = '/api/orgs/org-a/api-keys/rotate'
const BODY = JSON.stringify({ label: 'primary' })
const JSON_HDR = { 'content-type': 'application/json' }
const REFUSED = JSON.stringify({ error: 'forbidden' })
/** A 422 validation refusal (not a structured authz code): the owner "fails differently" from the member's 403. */
const INVALID = JSON.stringify({ error: 'label is required' })
const OK = JSON.stringify({ keys: [{ id: 'key_2', label: 'primary' }] })
const COOKIE = { owner: 'sid=csrf403-owner-session', member: 'sid=csrf403-member-session' }
type Who = keyof typeof COOKIE

let n = 0
/** One recorded POST hop; `csrf: null` = the anti-forgery header was not sent. */
const post = (
  who: Who,
  status: number,
  csrf: string | null,
  over: Partial<SequentialDenialExchange> = {},
): SequentialDenialExchange => ({
  exchangeId: `csrf403_${(n += 1)}`,
  origin: O,
  method: 'POST',
  pathAndQuery: PATH,
  status,
  credKey: who,
  tenant: TENANT,
  requestHeaders: {
    accept: 'application/json',
    'content-type': 'application/json',
    cookie: COOKIE[who],
    ...(csrf ? { 'x-csrf-token': csrf } : {}),
  },
  requestBody: BODY,
  responseHeaders: JSON_HDR,
  responseBody: status === 200 ? OK : status === 422 ? INVALID : REFUSED,
  ...over,
})
const ledgerOf = (...hops: SequentialDenialExchange[]): LiveRoleDenialLedger => {
  const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
  for (const h of hops) recordSequential(ledger, h)
  return ledger
}

test('FP: member anti-forgery 403 + owner 2xx + member valid-token 2xx never yields a role-denial witness', () => {
  const ledger = ledgerOf(
    post('owner', 200, 'tok-owner-1'),
    post('member', 403, null),
    post('member', 200, 'tok-member-1'),
  )
  assert.equal(ledger.pairsRecorded, 0)
  assert.deepEqual(ledger.witnesses(), [])
  // Host spine: the resolver sees no denial witness, so `intra_tenant_rbac` has no dynamic premise to confirm on.
  const probe: IntraTenantRbacExchange = {
    exchangeId: 'probe',
    seq: 50,
    origin: O,
    method: 'POST',
    path: PATH,
    requestBody: BODY,
    status: 200,
    responseBody: OK,
    actorPersona: 'member',
    actorTenant: TENANT,
    actorRole: 'member',
    credentialFingerprint: 'fp-member',
  }
  const resolved = resolveLiveDynamicRolePremise({
    probe,
    probeReq: decodeProtocolRequest({ origin: O, method: 'POST', path: PATH, body: BODY }),
    allExchanges: [probe],
    witnesses: ledger.witnesses({ origin: O, tenant: TENANT }),
    roleOf: p =>
      p === 'owner'
        ? { role: 'owner', roleRank: 3, tenant: TENANT }
        : p === 'member'
          ? { role: 'member', roleRank: 1, tenant: TENANT }
          : undefined,
    probeRank: 1,
    sameOriginExchanges: noSameOriginHops,
    tenant: TENANT,
  })
  assert.equal(resolved.premise, null)
  assert.equal(resolved.unresolved, 'no_denial_witnesses')
})

test('FP: a later member valid-token 2xx retracts an already-emitted anti-forgery 403 witness', () => {
  const ledger = ledgerOf(
    post('owner', 200, 'tok-owner-1'),
    post('member', 403, null),
    post('owner', 422, null),
  )
  assert.equal(
    ledger.witnesses().length,
    1,
    'owner without the token fails differently: admitted for now',
  )
  recordSequential(ledger, post('member', 200, 'tok-member-1'))
  assert.deepEqual(ledger.witnesses(), [])
  assert.deepEqual(ledger.pairs(), [])
})

test('FP: member omitted the anti-forgery header and no owner control explains the gap (fail closed)', () => {
  const ledger = ledgerOf(post('owner', 200, 'tok-owner-1'), post('member', 403, null))
  assert.equal(ledger.pairsRecorded, 0)
  assert.deepEqual(ledger.witnesses(), [])
})

test('FP: owner sent with the member carriage gets the same denial class (denial tracks the token, not the role)', () => {
  const ledger = ledgerOf(
    post('owner', 200, 'tok-owner-1'),
    post('member', 403, null),
    post('owner', 403, null),
  )
  assert.equal(ledger.pairsRecorded, 0)
  // Mismatched (present but stale) member token: the owner's own stale-token 403 refutes it too.
  const stale = ledgerOf(
    post('owner', 200, 'tok-owner-1'),
    post('member', 403, 'tok-stale'),
    post('owner', 403, 'tok-stale-owner'),
  )
  assert.equal(stale.pairsRecorded, 0)
})

test('TP: member with a valid anti-forgery token still gets 403 while the owner succeeds', () => {
  const ledger = ledgerOf(post('owner', 200, 'tok-owner-1'), post('member', 403, 'tok-member-1'))
  assert.equal(ledger.pairsRecorded, 1)
  const [w] = ledger.witnesses({ origin: O, tenant: TENANT })
  assert.equal(w?.kind, 'operation_denial')
  assert.equal(w?.memberExchange.status, 403)
  // The anti-forgery value never reaches the witness snapshot.
  assert.equal(
    Object.keys(w!.memberExchange.requestHeaders ?? {}).some(k => k === 'x-csrf-token'),
    false,
  )
})

test('TP: member missing token 403 is admitted when the owner without the token fails differently', () => {
  for (const ownerStripped of [422, 200]) {
    const ledger = ledgerOf(
      post('owner', 200, 'tok-owner-1'),
      post('member', 403, null),
      post('owner', ownerStripped, null),
    )
    assert.equal(ledger.witnesses().length >= 1, true, `owner stripped -> ${ownerStripped}`)
    assert.ok(ledger.pairs().every(p => p.memberStatus === 403))
  }
})

test('TP: no anti-forgery carriage on either side (bearer API) keeps the plain owner/member differential', () => {
  const bearer = (who: Who, status: number) =>
    post(who, status, null, {
      requestHeaders: { accept: 'application/json', authorization: `Bearer ${who}-token` },
    })
  const ledger = ledgerOf(bearer('owner', 200), bearer('member', 403))
  assert.equal(ledger.pairsRecorded, 1)
  // Safe methods never run the anti-forgery control.
  const get = ledgerOf(
    post('owner', 200, 'tok-owner-1', { method: 'GET', requestBody: null }),
    post('member', 403, null, { method: 'GET', requestBody: null }),
  )
  assert.equal(get.pairsRecorded, 1)
})
