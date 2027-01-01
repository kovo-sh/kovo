/**
 * Rung-1 (<5s, no network, no LLM): `victim_canary_not_deleted` in a recorded tenancy capsule names both an object the owner
 * still reads and an owner read nobody could judge (429, 5xx, 401, cut). Only the first shows a safe target, so only it
 * vetoes the object; the second leaves a source lead and a sibling attempt on the object open for review. The kernel that
 * sealed the code is gone, but a resumed run still reads its capsules. Selector and capsule readers are the real ones.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ORIGIN } from './helpers/wire-veto-intake.ts'

const NOTE = '/api/notes/42'
const CANARY = 'kovo-note-7f3a91c2'
const SERVED: Partial<KisFact> = { responseBody: JSON.stringify({ id: 42, body: CANARY }) }
const GONE: Partial<KisFact> = { status: 404, responseBody: '{"error":"not found"}' }

const fact = (
  exchangeId: string,
  seq: number,
  method: string,
  persona: 'owner_a' | 'member_b',
  over: Partial<KisFact>,
): KisFact => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  path: NOTE,
  requestHeaders: {},
  status: 200,
  actorPersona: persona,
  actorTenant: persona === 'owner_a' ? 'team-a' : 'team-b',
  isAnonymous: false,
  ...over,
})
const laterRead = (over: Partial<KisFact>): KisFact => fact('later', 4, 'GET', 'owner_a', over)

/** SYNTHETIC: a recorded cross-tenant delete answered 200, with the owner's reads around it. */
function deletion(
  after: Partial<KisFact>,
  later: readonly KisFact[] = [],
  reasonCode = 'victim_canary_not_deleted',
): KernelInputSnapshotV1 {
  return {
    schemaVersion: 1,
    oracle: 'tenancy_canary',
    opId: null,
    outcome: 'rejected',
    reasonCode,
    failedStage: null,
    facts: [
      fact('before', 1, 'GET', 'owner_a', SERVED),
      fact('probe', 2, 'DELETE', 'member_b', { responseBody: '{"ok":true}' }),
      fact('after', 3, 'GET', 'owner_a', after),
      ...later,
    ],
    personas: [],
    claims: {
      mode: 'delete',
      probe: 'probe',
      anchor: 'before',
      after: 'after',
      victimCanary: CANARY,
      anonControls: [],
      controls: [],
      transcript: null,
    },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason: 'rejected' },
  }
}

const select = (...snapshots: KernelInputSnapshotV1[]) =>
  selectWireLeads({
    rows: snapshots.map((snapshot, i) => ({ id: `kis-${i}`, snapshot })),
    confirmed: [],
  })

const UNREAD: Readonly<Record<string, KernelInputSnapshotV1>> = {
  throttled: deletion({ status: 429, responseBody: '{"error":"slow down"}' }),
  unavailable: deletion({ status: 503, responseBody: '' }),
  'session lapsed': deletion({ status: 401, responseBody: '{"error":"sign in"}' }),
  'an error page that echoes the canary': deletion({ ...SERVED, status: 500 }),
  'cut before the canary': deletion({
    responseHeaders: { 'x-kovo-truncated': '1' },
    responseBody: '{"id":42,',
  }),
  'throttled, then gone': deletion({ status: 429, responseBody: '' }, [laterRead(GONE)]),
  'gone, then throttled': deletion(GONE, [laterRead({ status: 429, responseBody: '' })]),
}
/** The object is still there: the owner was served it after the delete. */
const STILL_THERE: Readonly<Record<string, KernelInputSnapshotV1>> = {
  'after-read': deletion(SERVED),
  'a later read of a flaky 404': deletion(GONE, [laterRead(SERVED)]),
  'a later read of a throttled one': deletion({ status: 429, responseBody: '' }, [
    laterRead(SERVED),
  ]),
}
/** An admissible attempt on the same object by the same persona. */
const SIBLING = deletion(GONE, [], 'effect_policy_open')

test('TP twin: an owner after-read nobody could judge vetoes nothing and holds back no sibling attempt', () => {
  for (const [name, unread] of Object.entries(UNREAD)) {
    const alone = select(unread)
    assert.deepEqual(alone.wireVetoes, [], name)
    assert.equal(alone.refutingCapsules, 0, name)
    for (const rows of [
      [unread, SIBLING],
      [SIBLING, unread],
    ]) {
      const { leads, wireVetoes } = select(...rows)
      // One lead per object: which attempt stands for it depends on whether the unread one sealed a deletion too.
      assert.equal(leads.length, 1, name)
      assert.deepEqual(wireVetoes, [], name)
    }
  }
})

test('an unreadable after-read alone, with no deletion shown, is still no lead', () => {
  for (const name of ['throttled', 'unavailable', 'session lapsed'])
    assert.deepEqual(select(UNREAD[name]!).leads, [], name)
})

test('a delete the owner read as gone once is reviewed on that effect, though a later read was throttled', () => {
  const { leads } = select(UNREAD['gone, then throttled']!)
  assert.deepEqual(
    leads.map(l => l.admitClass),
    ['control_gap'],
  )
})

test('clean twin: an object the owner is still served stays a veto, alone or beside a sibling attempt', () => {
  for (const [name, safe] of Object.entries(STILL_THERE)) {
    for (const rows of [[safe], [safe, SIBLING], [SIBLING, safe]]) {
      const { leads, wireVetoes } = select(...rows)
      assert.deepEqual(leads, [], name)
      assert.deepEqual(
        wireVetoes.map(v => [v.vulnClass, v.target.path]),
        [['tenancy_canary', NOTE]],
        name,
      )
    }
  }
})
