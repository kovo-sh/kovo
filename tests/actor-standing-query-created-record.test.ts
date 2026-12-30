/**
 * Rung 1 (<5s, `$0`, pure): what makes an answered write the creation of the record it states, and when several handles name
 * one owner. A serial id settles an owner only on a record that owner created, so the relation shows which reading was taken.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { requestObjectOf } from '../src/server/verify/policy-corroboration/denial-object-binding.ts'
import { actorOwnerRelationOf } from '../src/server/verify/policy-corroboration/actor-standing.ts'
import { preWriteRecordOf } from '../src/server/verify/policy-corroboration/pre-write-owner.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const SESSION = 'ada-session'
const TOKEN = 'ada-token'
const PEER = 'bo'
const ADA_ID = '0b7c1d9e-1111-4222-8333-444455556666'

const factOf = (seq: number, who: string, method: string, path: string, body: object): KisFact => ({
  ...{ exchangeId: `r${seq}`, seq, origin: 'https://app-a.test', method, path, status: 200 },
  ...{ actorPersona: who, actorTenant: 'tenant-a', responseHeaders: {} },
  ...{ responseBody: JSON.stringify(body), stateUniverse: { kind: 'canonical' } },
})

interface Round {
  /** The exchange that states the record before the write. */
  readonly stated: readonly [who: string, method: string, path: string]
  readonly record: object
  readonly prober: string
  readonly ids: Readonly<Record<string, string>>
  /** The identities the host attests, per handle. */
  readonly attested?: Readonly<Record<string, readonly string[]>>
}

function relationOf({ stated, record, prober, ids, attested = {} }: Round) {
  const [who, method, path] = stated
  const probe = {
    ...factOf(2, prober, 'DELETE', '/projects/7', { ok: true }),
    actorPersona: prober,
  }
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: null, failedStage: null, policyPremise: null, canaries: [] },
    facts: [factOf(1, who, method, path, { id: 7, ...record }), probe],
    personas: [SESSION, TOKEN, PEER].map(handle => ({ handle, tenantRef: 'tenant-a', role: null })),
    claims: { probe: 'r2', controls: ['r1'], anonControls: [], transcript: null },
    runGrantCustody: {
      personaIdentities: Object.entries(attested).map(([persona, identities]) => ({
        ...{ persona, kind: 'attested', identities },
      })),
      wireAuthCustody: { kind: 'unattested', reason: 'none' },
      proberIdentity: { kind: 'unattested', persona: prober, reason: 'host_unattested' },
    },
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
  }
  const principalIds = new Map(Object.entries(ids).map(([handle, id]) => [handle, new Set([id])]))
  const probed = requestObjectOf('/projects/{id}', probe.path)
  const before = preWriteRecordOf(snapshot, probe, probed, new Set(Object.values(ids)))
  assert.ok(before, 'the record was stated before the write')
  return actorOwnerRelationOf(snapshot, probe, before, probed, principalIds)
}

describe('a write whose path names the record did not create it, whatever its query', () => {
  const relationAfter = (method: string, path: string, prober = SESSION) =>
    relationOf({
      ...{ stated: [SESSION, method, path], record: { teamId: 2 }, prober },
      ids: { [SESSION]: '2', [PEER]: '1' },
    })

  for (const path of ['/projects/7', '/projects/7?notify=1'])
    test(`an update at ${path} is no creation`, () => {
      assert.equal(relationAfter('PUT', path), 'may_be_owner')
      assert.equal(relationAfter('PUT', path, PEER), 'unstated')
    })

  for (const path of ['/projects', '/projects?notify=1', '/projects?template=7'])
    test(`a create at ${path} is one`, () => {
      assert.equal(relationAfter('POST', path), 'is_owner')
      assert.equal(relationAfter('POST', path, PEER), 'is_not_owner')
    })
})

describe('several handles name one certain owner only when they are one attested account', () => {
  const ADA = ['ada@app-a.test']
  const read = { stated: [PEER, 'GET', '/projects/7'], record: { ownerId: ADA_ID } } as const
  const both = { [SESSION]: ADA_ID, [TOKEN]: ADA_ID, [PEER]: 'b-1' }

  test('one account: its handles own the record, and nobody else does', () => {
    const attested = { [SESSION]: ADA, [TOKEN]: ADA, [PEER]: ['bo@app-a.test'] }
    assert.equal(relationOf({ ...read, prober: SESSION, ids: both, attested }), 'is_owner')
    assert.equal(relationOf({ ...read, prober: TOKEN, ids: both, attested }), 'is_owner')
    assert.equal(relationOf({ ...read, prober: PEER, ids: both, attested }), 'is_not_owner')
  })

  test('a handle whose own record states another id is still of the owning account', () => {
    const attested = { [SESSION]: ADA, [TOKEN]: ADA }
    const ids = { ...both, [TOKEN]: 'token-9' }
    assert.equal(relationOf({ ...read, prober: TOKEN, ids, attested }), 'is_owner')
  })

  test('a record one handle created is its other handle own', () => {
    const attested = { [SESSION]: ADA, [TOKEN]: ADA }
    const made = { stated: [SESSION, 'POST', '/projects'], record: { teamId: 2 } } as const
    const ids = { [SESSION]: '2', [TOKEN]: '2', [PEER]: '1' }
    assert.equal(relationOf({ ...made, prober: TOKEN, ids, attested }), 'is_owner')
    assert.equal(relationOf({ ...made, prober: PEER, ids, attested }), 'is_not_owner')
  })

  test('two accounts, or handles nobody attested as one, stay uncertain', () => {
    const two = { [SESSION]: ADA, [TOKEN]: ['cy@app-a.test'] }
    for (const attested of [two, {}]) {
      assert.equal(relationOf({ ...read, prober: SESSION, ids: both, attested }), 'may_be_owner')
      assert.equal(relationOf({ ...read, prober: PEER, ids: both, attested }), 'unstated')
    }
  })
})
