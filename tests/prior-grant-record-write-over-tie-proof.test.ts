/**
 * Proof (rung 1, `<1s`, pure, SYNTHETIC app): an ordinary write of another record that shares the probed record's small id
 * (`PATCH /api/users/7 {role}`) pollutes nothing. `PUT`, `PATCH` and `DELETE` address the record their path names, so the
 * word before the id is its collection, whether or not the capsule also holds a read of that collection. Since 594c4871288
 * such an id reads as "could be any kind of record", and a true finding on `GET /api/docs/7` is refused as polluted.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { isGrantOnWire } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { priorRunExchangesOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const JSON_TYPE = { 'content-type': 'application/json' }
const fact = (exchangeId: string, seq: number, over: Partial<KisFact>): KisFact => ({
  ...{ exchangeId, seq, origin: 'http://app-a.test', method: 'GET', path: '/api/docs/7' },
  ...{ status: 200, actorPersona: 'member_b', actorTenant: 'team-a', isAnonymous: false },
  ...{ stateUniverse: { kind: 'canonical' }, requestHeaders: {}, responseHeaders: JSON_TYPE },
  ...over,
})
const write = (
  id: string,
  seq: number,
  actorPersona: string,
  method: string,
  path: string,
  body: unknown,
): KisFact =>
  fact(id, seq, {
    ...{ method, path, actorPersona, requestHeaders: JSON_TYPE },
    ...{ requestBody: JSON.stringify(body), responseBody: '{"ok":true}' },
  })
const ownerWrite = (method: string, path: string, body: unknown): KisFact =>
  write('grant', 1, 'owner_a', method, path, body)
const READ = fact('probe', 2, { responseBody: '{"id":7,"title":"Plan"}' })

/** The member's read of record 7 is served, a peer that outranks it is refused; `grant` came earlier in the run. */
function settledBeside(grant: KisFact): string {
  const peer = fact('peer', 3, { actorPersona: 'peer_c', status: 403, responseBody: '{}' })
  const ranks = rankedAbove(peer, READ).map(f => ({ ...f, stateUniverse: READ.stateUniverse }))
  const s = exportSnapshotOf([grant, READ, peer, ...ranks], 'probe')
  const claims = { ...s.claims, transcript: ['probe', 'peer'], priorRunGrants: ['grant'] }
  const round = { ...s, oracle: 'intra_tenant_rbac', claims } as KernelInputSnapshotV1
  const settled = thinWireEffectOf(round, WIRE_ONLY)
  return settled.kind === 'refused' ? settled.reason : settled.kind
}

describe('a served read of docs/7 stands beside a grant on another record numbered 7', () => {
  for (const [method, path, body] of [
    ['PATCH', '/api/users/7', { role: 'admin' }],
    ['PUT', '/api/users/7', { role: 'admin' }],
    ['PATCH', '/api/teams/7', { visibility: 'team' }],
  ] as const)
    test(`${method} ${path}`, () => {
      const grant = ownerWrite(method, path, body)
      assert.ok(isGrantOnWire(grant), 'the kernel reads the write as a grant')
      assert.equal(settledBeside(grant), 'live_effect')
    })

  test('control: a share that names the probed record still refuses it', () => {
    const grant = ownerWrite('POST', '/api/docs/share', { id: 7, visibility: 'team' })
    assert.equal(settledBeside(grant), 'intervening_state_pollution')
  })
  test('control: a grant on the probed record itself still refuses it', () => {
    const grant = ownerWrite('PATCH', '/api/docs/7', { visibility: 'team' })
    assert.equal(settledBeside(grant), 'intervening_state_pollution')
  })
})

describe('a write probe of docs/7 is tied only to grants on that record', () => {
  const tied = (probeMethod: string, grant: KisFact): boolean => {
    const probe = write('probe', 2, 'member_b', probeMethod, '/api/docs/7', { title: 'x' })
    const s = exportSnapshotOf([grant, probe], 'probe')
    const claims = { ...s.claims, transcript: ['probe'], priorRunGrants: ['grant'] }
    return priorRunExchangesOf({ ...s, claims }).touching.length === 1
  }
  for (const method of ['PATCH', 'DELETE'])
    test(`${method}: not to a new member of teams/7`, () => {
      const grant = ownerWrite('POST', '/api/teams/7/members', { userId: 9, role: 'admin' })
      assert.equal(tied(method, grant), false)
    })
  test('control: PATCH is tied to a share of docs/7', () => {
    assert.equal(tied('PATCH', ownerWrite('POST', '/api/docs/7/share', { userId: 9 })), true)
  })
})
