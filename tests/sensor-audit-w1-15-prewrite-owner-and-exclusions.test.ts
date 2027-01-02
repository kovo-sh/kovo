/**
 * Rung 1 (<5s, `$0`, no network): two facts the Tier 2 review lost.
 *   1. Whose record a write changed, when only an earlier round's read states it (`claims.priorRunGrants`): the case shows
 *      that read and names the owner from it. A read on another fork, of another record, or not
 *      surely before the write names nobody.
 *   2. Every exclusion reason is a counter of the run, so a lead dropped as `state_pollution` is counted by the real close.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type ObservedDenialFact,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { SOURCE_REVIEW_EXCLUSIONS } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { withProvenFlip } from './helpers/earlier-grants.ts'
import { close, CONVICTS, scripted } from './helpers/post-loop-close.ts'
import { kx } from './helpers/review-lead-premise-fixture.ts'

const ORIGIN = 'https://app-a.test'
const [ACTOR, OTHER] = ['principal_b', 'principal_a']
const ITEM = '/items/7'
const PROBED: NonNullable<KisFact['stateUniverse']> = { kind: 'fork', forkId: 'fork-b' }

/** An exchange with the run-axis stamps a round gives its own exchanges and the earlier ones it seals beside them. */
const hop = (
  exchangeId: string,
  seq: number,
  who: string,
  method: string,
  path: string,
  body: object,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq, origin: ORIGIN, method, path, status: 200, stateUniverse: PROBED },
  ...{ actorPersona: who, actorTenant: 'tenant-a', requestHeaders: {}, responseHeaders: {} },
  ...{ responseBody: JSON.stringify(body), responseJson: body },
  ...{ sentOrder: seq * 2, doneOrder: seq * 2 + 1 },
  ...over,
})
const me = (who: string, id: number, seq: number): ObservedDenialFact => ({
  kind: 'identity_read',
  read: hop(`me_${who}`, seq, who, 'GET', '/me', { id, login: who }),
})
const before = (owner: object, over: Partial<KisFact> = {}): KisFact =>
  hop('pre', 3, OTHER, 'GET', ITEM, { id: 7, ...owner }, over)
const PROBE = hop('p', 5, ACTOR, 'DELETE', ITEM, { deleted: true })

/** The case of `PROBE`, alone in its round: `runWide` are an earlier round's exchanges, beside each persona's own record. */
function caseOf(...runWide: readonly KisFact[]) {
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: null, failedStage: null, policyPremise: null, canaries: [] },
    facts: [PROBE, ...runWide],
    personas: [ACTOR, OTHER].map(handle => ({ handle, tenantRef: 'tenant-a', role: null })),
    claims: {
      ...{ probe: 'p', anonControls: [], controls: [] },
      transcript: ['p'],
      priorRunGrants: runWide.map(f => f.exchangeId),
    },
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
  }
  return defenseCaseDocOf({
    lead: { method: 'DELETE', pathTemplate: '/items/{id}' },
    ...{ snapshot, secrets: [] },
    observedDenials: [me(OTHER, 1, 1), me(ACTOR, 2, 2)],
    draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
  })
}

describe('1. a record read only by an earlier round still says whose it was', () => {
  for (const [name, stated, id, relation] of [
    ['a serial id equal to the id of the actor', { userId: 2 }, '2', 'may_be_owner'],
    ["CLEAN: the actor's own record", { user: { id: 2, login: ACTOR } }, '2', 'is_owner'],
    ["TP: another persona's record", { user: { id: 1, login: OTHER } }, '1', 'is_not_owner'],
  ] as const)
    test(name, () => {
      const doc = caseOf(before(stated))
      const { preWriteOwner: owner } = doc
      assert.ok(owner !== 'none')
      assert.equal(owner.actor, relation)
      assert.deepEqual(owner.references, [{ name: 'user', value: id }])
      const row = doc.timeline.find(t => t.exchangeId === owner.exchangeId)
      assert.deepEqual([row?.method, row?.path], ['GET', ITEM])
      const shown = doc.exchanges.find(x => x.step === row?.step)
      const text = JSON.stringify({ id: 7, ...stated })
      assert.deepEqual(shown?.response, { kind: 'full', text })
      assert.ok(projectDefenseCaseFile(doc).includes(`host-recorded, exchange ${owner.exchangeId}`))
    })

  test('CLEAN: a read on another fork, of another record or not surely before the write names nobody and stays left out', () => {
    for (const [name, read] of [
      [
        'another fork',
        before({ userId: 2 }, { stateUniverse: { kind: 'fork', forkId: 'fork-a' } }),
      ],
      ['another record', before({ userId: 2 }, { path: '/items/8' })],
      ['after the write', before({ userId: 2 }, { seq: 9, sentOrder: 18, doneOrder: 19 })],
      ['no order against the write', before({ userId: 2 }, { sentOrder: null, doneOrder: null })],
    ] as const) {
      const doc = caseOf(read)
      assert.equal(doc.preWriteOwner, 'none', name)
      assert.equal(doc.timeline.length, 1, name)
    }
  })

  test('an unrelated earlier read beside it stays left out', () => {
    const unrelated = hop('x', 4, OTHER, 'GET', '/items/8', { id: 8, userId: 1 })
    const doc = caseOf(before({ userId: 2 }), unrelated)
    assert.ok(doc.preWriteOwner !== 'none')
    assert.deepEqual(
      doc.timeline.map(t => t.path),
      [ITEM, ITEM],
    )
  })
})

describe('2. every exclusion is counted by the real close', () => {
  /** The rotation of `stripped`, refused to the member until the owner's role write, then served. */
  const polluted = (): KernelInputSnapshotV1 => {
    const s = stripped()
    const grant = {
      ...kx('grant', 0, 'PUT', '/api/orgs/org-a/members/member_a/role', 'owner_a', 200),
      requestBody: { role: 'owner' },
    } as KisFact
    return withProvenFlip({ ...s, facts: [grant, ...s.facts] }, 'grant')
  }

  for (const [name, snapshot, excluded, argued] of [
    ['CLEAN: a state-polluted lead is counted and never argued', polluted, 1, 0],
    ['TP: the same lead with no such write is argued', stripped, 0, 1],
  ] as const)
    test(name, async t => {
      const s = await closeScan(t)
      s.seal(snapshot())
      const session = s.open()
      let briefs = 0
      const argue = async () => {
        briefs += 1
        return CONVICTS
      }
      await close(s, scripted(argue), { session })
      const { trace } = session.graph
      assert.equal(briefs, argued)
      for (const reason of SOURCE_REVIEW_EXCLUSIONS)
        assert.equal(
          trace.get(`policy.review.excluded.${reason}`) ?? 0,
          reason === 'state_pollution' ? excluded : 0,
          reason,
        )
    })
})
