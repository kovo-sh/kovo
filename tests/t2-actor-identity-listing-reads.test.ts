/**
 * Rung 1 (<5s, $0, no network): a selectorless read that answers a JSON listing of records (role assignments, token
 * scopes, memberships) shows a Tier 2 reviewer who the actor is, by structure and value alone:
 *   - across personas, when the same request was answered differently, as for a `{"results": [...]}` wrapper;
 *   - of one persona alone, only when every record states a distinctive attested identity of that persona.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { actorIdentityReadsOf } from '../src/server/verify/policy-corroboration/actor-identity-reads.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ACTOR = 'principal_b'
const OWNER = 'principal_a'
const MAIL = 'bo@app-a.test'
const SERIAL = '41'

const read = (exchangeId: string, who: string, body: unknown, path = '/api/mine'): KisFact => ({
  ...{ exchangeId, seq: null, origin: 'https://app-a.test', method: 'GET', path, status: 200 },
  ...{ actorPersona: who, actorTenant: 'team-a', stateUniverse: { kind: 'canonical' } },
  responseBody: JSON.stringify(body),
})

const PROBE = { ...read('p', ACTOR, { id: 7, title: 'Plan' }, '/api/docs/7'), actorPersona: ACTOR }
const SNAPSHOT: KernelInputSnapshotV1 = {
  ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
  ...{ reasonCode: null, failedStage: null, policyPremise: null, canaries: [] },
  ...{ facts: [PROBE], personas: [] },
  claims: {
    ...{ probe: 'p', anonControls: [], controls: [], transcript: null },
    probeIdentifiers: [SERIAL, MAIL],
  },
  verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
}

const picked = (...reads: readonly KisFact[]): readonly string[] =>
  actorIdentityReadsOf(SNAPSHOT, PROBE, new Map(), reads).map(f => f.exchangeId)

/** What is picked when the actor was answered `mine` and the other persona `theirs`. */
const across = (mine: unknown, theirs: unknown): readonly string[] =>
  picked(read('own', ACTOR, mine), read('other', OWNER, theirs))
const alone = (mine: unknown): readonly string[] => picked(read('own', ACTOR, mine))

describe('a listing answered differently per persona', () => {
  const cases: readonly (readonly [string, readonly object[], readonly object[]])[] = [
    ['token scopes', [{ scope: 'docs:read' }], [{ scope: 'docs:read' }, { scope: 'docs:write' }]],
    ['numeric user-role rows', [{ user: 41, role: 3 }], [{ user: 12, role: 1 }]],
    ['no record for the actor', [], [{ role: 1 }]],
    ['no record for the other persona', [{ role: 1 }], []],
  ]
  for (const [name, mine, theirs] of cases)
    test(`TP: ${name}, bare or wrapped alike`, () => {
      assert.deepEqual(across(mine, theirs), ['own'])
      assert.deepEqual(across({ results: mine }, { results: theirs }), ['own'])
    })

  test('CLEAN: the same listing for everyone, even one that names the actor alone', () => {
    for (const rows of [[], [{ scope: 'docs:read' }], [{ login: MAIL }]]) {
      assert.deepEqual(across(rows, rows), [])
      assert.deepEqual(across({ results: rows }, { results: rows }), [])
    }
  })

  test('CLEAN: an array that holds anything but records is no listing', () => {
    for (const other of ['x', 1, null, [{ role: 1 }]])
      assert.deepEqual(across([{ role: 3 }, other], [{ role: 1 }, other]), [])
  })
})

describe('a listing one persona alone read', () => {
  const both = (rows: readonly object[]) => [alone(rows), alone({ results: rows, count: 2 })]

  test('TP: every record states a distinctive identity of the actor', () => {
    const rows = [
      { login: MAIL.toUpperCase(), role: 'x' },
      { member: ACTOR, role: 'y' },
    ]
    assert.deepEqual(both(rows), [['own'], ['own']])
  })

  test('CLEAN: a directory of several users, where only some record names the actor', () => {
    assert.deepEqual(both([{ login: MAIL }, { login: 'al@app-a.test' }]), [[], []])
  })

  test('CLEAN: a bare number equal to the actor serial id, or no record at all', () => {
    for (const rows of [[{ id: 41 }], [{ user: SERIAL, role: 3 }], []])
      assert.deepEqual(both(rows), [[], []])
  })
})
