/**
 * Rung-1 (<5s, $0, no network): forks of one snapshot hand out the same sequential ids, so a run-wide write counts as
 * touching the probed object only where the probe could have seen it.
 *   - CLEAN of false ownership: another fork's create of `id=19` never reaches the case file;
 *   - decoy guard: the actor's own create stays shown on the probe's fork, the live target or no attested universe, and on
 *     another fork once a value it showed was presented off that fork;
 *   - the last test closes a real run over a real store and reads the brief the attorney got.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { reviewerFactsOf } from '../src/server/verify/policy-corroboration/blindness.ts'
import { priorRunExchangesOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ACQUITS, closeScan, type RecordedHit } from './helpers/close-scan.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import type { ApprovedRunPersona } from './v4-tier-helpers.ts'

type Universe = NonNullable<KisFact['stateUniverse']>
const fork = (forkId: string): Universe => ({ kind: 'fork', forkId })
const [FOREIGN, PROBED] = [fork('fork-a'), fork('fork-b')]
const LIVE: Universe = { kind: 'canonical' }
const UNATTESTED: Universe = { kind: 'unattested' }

const NOTES = '/api/notes'
const NOTE = `${NOTES}/19`
const TOKEN = 'tok-9f3ac27be1'

interface Hop extends Partial<KisFact> {
  readonly body?: unknown
}
const hop = (
  exchangeId: string,
  who: string | null,
  method: string,
  path: string,
  status: number,
  { body = {}, ...over }: Hop = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path, requestHeaders: {}, status },
  ...{ actorPersona: who, actorTenant: who === null ? null : 'org-a', isAnonymous: who === null },
  ...{ stateUniverse: PROBED, responseBody: JSON.stringify(body), responseJson: body },
  ...over,
})
const PROBE = hop('p', 'member_a', 'GET', NOTE, 200, { body: { id: 19, title: 'Plan' } })
/** The prober's own create, answered with the id every fork hands out next. */
const create = (stateUniverse: Universe, shown: object = {}): KisFact =>
  hop('w', 'member_a', 'POST', NOTES, 201, {
    ...{ requestBody: { title: 'Mine' }, body: { id: 19, title: 'Mine', ...shown }, stateUniverse },
  })

const capsule = (
  round: readonly KisFact[],
  runWide: readonly KisFact[],
  transcript: readonly string[] = round.map(f => f.exchangeId),
): KernelInputSnapshotV1 =>
  ({
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null, policyPremise: null },
    ...{ facts: [...round, ...runWide], personas: [], canaries: [] },
    claims: {
      ...{ probe: 'p', anonControls: [], controls: [], transcript },
      priorRunGrants: runWide.map(f => f.exchangeId),
    },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }) as KernelInputSnapshotV1

/** The run-wide writes shown; the reviewer's own projection must carry exactly the same ones. */
function touchingOf(snapshot: KernelInputSnapshotV1): readonly string[] {
  const { touching, unrelated } = priorRunExchangesOf(snapshot)
  const ids = touching.map(f => f.exchangeId)
  const shown = reviewerFactsOf(snapshot)
  assert.deepEqual(shown.priorRunGrants, ids)
  for (const f of unrelated) assert.ok(!shown.facts.some(s => s.exchangeId === f.exchangeId))
  return ids
}

describe('a run-wide write touches the probe only where it could have reached it', () => {
  test("TP: another fork's create of the same sequential id is no tie to the probed object", () => {
    assert.deepEqual(touchingOf(capsule([PROBE], [create(FOREIGN)])), [])
    const live = { ...PROBE, stateUniverse: LIVE }
    assert.deepEqual(
      touchingOf(capsule([live], [create(FOREIGN)])),
      [],
      'a probe of the live target',
    )
  })

  test('CLEAN: a create the probe may have been answered from stays shown', () => {
    for (const universe of [PROBED, LIVE, UNATTESTED])
      assert.deepEqual(touchingOf(capsule([PROBE], [create(universe)])), ['w'], universe.kind)
    const unattested = { ...PROBE, stateUniverse: UNATTESTED }
    assert.deepEqual(touchingOf(capsule([unattested], [create(FOREIGN)])), ['w'], 'fail closed')
  })

  test("CLEAN: another fork's create that handed a value over stays shown", () => {
    const handing = create(FOREIGN, { shareToken: TOKEN })
    const presenting = { ...PROBE, query: { token: TOKEN } }
    assert.deepEqual(touchingOf(capsule([presenting], [handing])), ['w'], 'to the probe itself')
    const redeem = (stateUniverse: Universe): KisFact =>
      hop('r', 'member_a', 'POST', '/api/redeem', 200, {
        ...{ requestBody: { token: TOKEN }, stateUniverse },
      })
    for (const universe of [PROBED, LIVE])
      assert.deepEqual(
        touchingOf(capsule([redeem(universe), PROBE], [handing])),
        ['w'],
        `to another exchange: ${universe.kind}`,
      )
    // Shown but never presented, or presented only where it was shown: nothing was handed over.
    assert.deepEqual(touchingOf(capsule([PROBE], [handing])), [])
    assert.deepEqual(touchingOf(capsule([redeem(FOREIGN), PROBE], [handing])), [])
  })
})

describe('the production close', () => {
  const persona = (handle: string, privilege: 'member' | 'admin'): ApprovedRunPersona => ({
    ...{ handle, roleLabel: privilege, privilege, tenantRef: 'org-a' },
    ...{ authKind: 'bearer', secret: `synthetic-credential-of-${handle}` },
  })
  const PERSONAS = [persona('admin', 'admin'), persona('member_a', 'member')]
  const BODY = JSON.stringify({ id: 19, title: 'Plan', plan: 'enterprise', seats: 250 })

  for (const [name, createFork, shown] of [
    ["TP: another fork's create never reaches the brief", 'fork-a', false],
    ["CLEAN: the probe fork's own create does", 'fork-b', true],
  ] as const)
    test(name, async t => {
      const s = await closeScan(t, { personas: PERSONAS })
      const mine = JSON.stringify({ id: 19, title: 'Mine' })
      const steps: readonly RecordedHit[] = [
        {
          ...{ who: 'member_a', method: 'POST', path: NOTES, status: 201, response: mine },
          ...{ request: '{"title":"Mine"}', forkId: createFork },
        },
        ...[
          { who: 'admin', status: 403, response: '{}' },
          { who: 'member_a', status: 200, response: BODY },
        ].map(h => ({ ...h, method: 'GET', path: NOTE, forkId: 'fork-b' })),
      ]
      const ids = s.record(steps)
      s.record(
        [
          { who: 'admin', status: 200, response: '{"keys":3}' },
          { who: 'member_a', status: 403, response: '{}' },
        ].map(h => ({ ...h, method: 'GET', path: '/api/admin/keys', forkId: 'fork-b' })),
      )
      // The capsule names no universe: the close reads each one off the broker rows.
      const facts = steps.map(({ who, method, path, status, response, request }, i) => {
        const { stateUniverse: _unstated, ...f } = hop(ids[i]!, who, method, path, status, {
          body: JSON.parse(response),
          ...(request === undefined ? {} : { requestBody: JSON.parse(request) }),
        })
        return f
      })
      const [write, , probe] = ids
      const base = capsule([], [])
      s.seal({
        ...base,
        facts,
        claims: {
          ...base.claims,
          ...{ probe: probe! },
          ...{ transcript: ids.slice(1), priorRunGrants: [write!] },
        },
      } as KernelInputSnapshotV1)
      const briefs: string[] = []
      await s.close(s.open(), 'complete', async brief => {
        briefs.push(brief.caseFile)
        return ACQUITS
      })
      assert.equal(briefs.length, 1, 'the lead is argued either way')
      assert.ok(briefs[0]!.includes(NOTE), 'the probe is in the case file')
      assert.equal(/POST \/api\/notes/.test(briefs[0]!), shown, briefs[0])
    })
})
