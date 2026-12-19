// @kernel @fixes FIX-QA-03AAD72E4-CREDENTIAL-READER-BINDING
/**
 * QA 03aad72e4: a removal readback (a DELETE tombstone) and a readback request key bind their reader by CREDENTIAL
 * CUSTODY, never by persona label alone. A post-probe 404 read under the victim's label but another session (or with
 * no credential while the baseline read was authenticated) never saw the object, so it witnesses no deletion; two
 * unlabeled actors never alias as one `''` actor in `exactReadKey`. Each rejecting pin confirmed on the base; each
 * same-custody twin still confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { parseBodyFromCarrierText } from '../src/server/host-fact-log.ts'
import {
  credentialCustodyKey,
  exactReadKey,
} from '../src/server/kernel/support/resource-identity.ts'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const actor = (handle: string | null, tenant: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant,
  auth: 'bearer',
  sameSite: null,
})
const A = actor('member_a', 'tenant-a')
const B = actor('member_b', 'tenant-b')
const bearer = (token: string) => ({ authorization: `Bearer ${token}` })

function st(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  who: ActorIdentity,
  status: number,
  headers: Record<string, string> | null,
  json?: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: path.split('?')[0]!,
    pathAndQuery: path,
    status,
    actor: who,
    requestHeaders: headers,
    ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
  }
}

const ITEM = '/api/items/it_42'
const record = { id: 'it_42', tenant_id: 'tenant-b', title: 'victim record' }
const removal = (afterHeaders: Record<string, string> | null) =>
  assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: [
      st('victim_before', 'control', 'GET', ITEM, B, 200, bearer('victim-session-one'), record),
      st('prb', 'probe', 'DELETE', ITEM, A, 204, bearer('attacker-session')),
      // A bodyless 404 is no JSON readback, so it reaches the DELETE tombstone path (`deletedRead`).
      st('victim_after', 'control', 'GET', ITEM, B, 404, afterHeaders),
    ],
  })

describe('DELETE tombstone binds its reader by credential custody (bh-proof-03aad72e4-7)', () => {
  test('same label, another session credential: the 404 witnesses no deletion (rejects)', () => {
    const r = removal(bearer('other-session-two'))
    assert.equal(r.evidence?.persisted, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('same label, the tombstone read carries no credential at all: rejects', () => {
    const r = removal(null)
    assert.equal(r.evidence?.persisted, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('same label, a repeated credential header name has no single custody: rejects', () => {
    const r = removal({ Authorization: 'Bearer victim-session-one', authorization: 'Bearer x' })
    assert.equal(r.evidence?.persisted, false, r.reason)
  })

  test('clean twin: the same reader under the same credential still confirms the removal', () => {
    const r = removal(bearer('victim-session-one'))
    assert.equal(r.evidence?.persisted, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })

  test('clean twin: header-name case and value padding are one custody', () => {
    const r = removal({ Authorization: '  Bearer victim-session-one ' })
    assert.equal(r.evidence?.persisted, true, r.reason)
  })

  test('R3-05 review: a pre-probe 404 by the same principal under another custody or repeated header is never skipped', () => {
    for (const [label, pre404Headers] of [
      [
        'extra cookie beside same bearer',
        { authorization: 'Bearer victim-session-one', cookie: 'theme=dark' },
      ],
      ['rotated session credential', bearer('victim-session-rotated')],
      [
        'repeated non-credential header',
        { authorization: 'Bearer victim-session-one', Accept: 'application/json', accept: '*/*' },
      ],
      ['empty credential header', { authorization: '' }],
    ] as const) {
      const r = assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          st('victim_before', 'control', 'GET', ITEM, B, 200, bearer('victim-session-one'), record),
          st('victim_pre_404', 'control', 'GET', ITEM, B, 404, pre404Headers),
          st('prb', 'probe', 'DELETE', ITEM, A, 204, bearer('attacker-session')),
          st('victim_after', 'control', 'GET', ITEM, B, 404, bearer('victim-session-one')),
        ],
      })
      assert.equal(r.evidence?.persisted, false, `${label}: ${r.reason}`)
      assert.equal(r.satisfied, false, `${label}: ${r.reason}`)
    }
  })
})

describe('credentialCustodyKey / exactReadKey never alias unlabeled actors', () => {
  type Entry = Parameters<typeof exactReadKey>[0]
  const entry = (
    exchangeId: string,
    handle: string | null,
    headers: Record<string, string> | null,
    wireCredentialProvenance?: Entry['wireCredentialProvenance'],
  ): Entry => ({
    exchangeId,
    ...(wireCredentialProvenance ? { wireCredentialProvenance } : {}),
    step: {
      method: 'GET',
      route: '/api/wallet',
      pathAndQuery: '/api/wallet?id=A',
      actor: { handle },
      requestHeaders: headers,
    },
  })
  const key = (e: Entry) => exactReadKey(e, parseBodyFromCarrierText)

  test('two unlabeled actors with distinct credentials never share a key', () => {
    assert.notEqual(
      key(entry('x1', null, bearer('wallet-a'))),
      key(entry('x2', null, bearer('wallet-b'))),
    )
    assert.notEqual(key(entry('x1', '', bearer('wallet-a'))), key(entry('x2', null, null)))
    assert.notEqual(key(entry('x1', '  ', bearer('wallet-a'))), key(entry('x2', '', null)))
  })

  test('a label never stands in for another credential', () => {
    assert.notEqual(
      key(entry('x1', 'member_a', bearer('wallet-a'))),
      key(entry('x2', 'member_a', bearer('wallet-b'))),
    )
    assert.notEqual(
      key(entry('x1', 'member_a', bearer('wallet-a'))),
      key(entry('x2', 'member_a', null)),
    )
  })

  test('a repeated credential header name keys to its own exchange', () => {
    const dup = { Cookie: 'sid=a', cookie: 'sid=b' }
    assert.equal(credentialCustodyKey({ requestHeaders: dup }), null)
    assert.notEqual(key(entry('x1', null, dup)), key(entry('x2', null, dup)))
  })

  test('R3-05 review: broker-attested custom credential headers bind custody without aliasing anonymous_wire', () => {
    const prov = {
      headerNames: ['apikey'],
      vaultHeaderNames: ['apikey'],
      callerAuthHeaderNames: [],
    }
    assert.notEqual(
      key(entry('x1', null, { apikey: 'wallet-a-custody' }, prov)),
      key(entry('x2', null, { apikey: 'wallet-b-custody' }, prov)),
    )
    assert.notEqual(
      key(entry('x1', null, { apikey: 'wallet-a-custody' }, prov)),
      key(entry('x2', null, null)),
    )
    assert.notEqual(
      key(entry('x1', 'member_a', { apikey: 'wallet-a-custody' }, prov)),
      key(entry('x2', 'member_a', { apikey: 'wallet-b-custody' }, prov)),
    )
    // Clean twin: same attested custom header keys identically, and shaping headers stay excluded fail-closed.
    const withShaping = {
      headerNames: ['apikey', 'x-csrf-token'],
      vaultHeaderNames: ['apikey'],
      callerAuthHeaderNames: [],
    }
    assert.equal(
      key(entry('x1', null, { apikey: 'wallet-a-custody' }, prov)),
      key(
        entry('x2', null, { ApiKey: ' wallet-a-custody ', 'x-csrf-token': 'nonce-1' }, withShaping),
      ),
    )
  })

  test('clean twin: one custody keys alike across exchanges', () => {
    assert.equal(
      key(entry('x1', null, bearer('wallet-a'))),
      key(entry('x2', null, { Authorization: 'Bearer wallet-a ' })),
    )
    assert.equal(
      key(entry('x1', 'member_a', bearer('wallet-a'))),
      key(entry('x2', 'member_a', bearer('wallet-a'))),
    )
    assert.equal(credentialCustodyKey({ requestHeaders: { accept: '*/*' } }), '[]')
  })
})
