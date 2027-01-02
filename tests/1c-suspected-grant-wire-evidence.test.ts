/**
 * Rung-1 (<5s, $0, no network): a grant that only its place in the round's window holds against the probe is raw evidence
 * for the reviewer, never a silent drop.
 *
 *   TP     such a lead is argued, and its case file shows the raw exchange and asks the reviewer to weigh it, whichever
 *          attempt of the lead recorded it;
 *   CLEAN  a grant a recorded fact ties to the probe, a kernel-cited pollution, a persona authority flip and an unreadable
 *          witness still keep the lead out of review.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import type { StateUniverse } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { priorExchangeBodiesOf } from '../src/server/verify/policy-corroboration/prior-exchange-bodies.ts'
import {
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
  SEALED_GRANT_BEFORE_PROBE,
  statePollutionOf,
  type RunAuthority,
  type SuspectedGrantFact,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  selectUnifiedReviewCandidates,
  type LeadWitnesses,
  type ReviewIntake,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ACQUITS, closeScan, stripped } from './helpers/close-scan.ts'
import { shownEventsOf } from './helpers/earlier-grants.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const DOC = '/api/docs/7'
const ACTOR = 'principal_b'
const LIVE: StateUniverse = { kind: 'canonical' }
const FORK_B: StateUniverse = { kind: 'fork', forkId: 'fork-b' }

const fact = (
  exchangeId: string,
  who: string,
  method: string,
  path: string,
  status: number,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status, stateUniverse: LIVE },
  ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
  ...over,
})
const answering = (body: unknown): Partial<KisFact> => ({ responseBody: JSON.stringify(body) })

/** The probe discloses a record a higher-ranked peer is refused; `inWindow` landed in the round itself. */
const round = (
  inWindow: readonly KisFact[] = [],
  {
    at = LIVE,
    probeId = 'p',
    probed = {},
  }: { at?: StateUniverse; probeId?: string; probed?: Partial<KisFact> } = {},
): KernelInputSnapshotV1 => {
  const probe = fact(probeId, ACTOR, 'GET', DOC, 200, {
    ...answering({ id: 7, title: 'Plan' }),
    stateUniverse: at,
    ...probed,
  })
  const peer = fact('peer', 'principal_c', 'GET', DOC, 403, { stateUniverse: at })
  const ranks = rankedAbove(peer, probe).map(f => ({ ...f, stateUniverse: at }))
  return {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    facts: [probe, peer, ...ranks, ...inWindow],
    personas: [],
    claims: {
      ...{ probe: probeId, anonControls: [], controls: [] },
      transcript: [probeId, 'peer', ...inWindow.map(f => f.exchangeId)],
      priorRunGrants: [],
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }
}

/** The owner shares another team's folder with somebody else: it names neither the actor nor the probed record. */
const grant = (over: Partial<KisFact> = {}, id = 'g', path = '/api/folders/31/shares'): KisFact =>
  fact(id, 'owner_a', 'POST', path, 201, {
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: '{"to":"viewer_z"}',
    ...answering({ id: 9031, ok: true }),
    ...over,
  })

const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/{id}' },
  ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac' },
  ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
  kisSnapshotId: 'kis-0',
} as StoredVerificationLead

function decide(
  attempts: readonly KernelInputSnapshotV1[],
  {
    authority = NO_RUN_AUTHORITY,
    read = (w: LeadWitnesses): LeadWitnesses => w,
  }: { authority?: RunAuthority; read?: (w: LeadWitnesses) => LeadWitnesses } = {},
): ReviewIntake {
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: lead =>
        read(leadWitnessesOf(attempts.map((s, i) => leadWitness(lead, s, `kis-${i}`)))),
      settledChoices: new Map(),
      ...{ observedDenialsOf: () => [], authority, effects: WIRE_ONLY, secrets: [] },
      source: NO_SOURCE_FACTS,
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry)
  return entry
}
function argued(...args: Parameters<typeof decide>) {
  const entry = decide(...args)
  assert.ok(entry.kind === 'review', JSON.stringify(entry))
  return { doc: entry.case.doc, probe: entry.case.effect.probeExchangeId }
}
const exclusionOf = (...args: Parameters<typeof decide>): string => {
  const entry = decide(...args)
  return entry.kind === 'excluded' ? entry.reason : entry.kind
}
/** The raw targets of the exchanges a case lists as possible grants. */
const listedIn = ({ timeline, suspectedGrants }: ReturnType<typeof argued>['doc']) =>
  timeline.filter(t => suspectedGrants.includes(t.exchangeId)).map(t => `${t.method} ${t.path}`)

describe('TP: an earlier grant is shown, not dropped', () => {
  test('the lead is argued beside the raw exchange, and the case file asks about it', () => {
    const { doc } = argued([round([grant()])])
    assert.deepEqual(listedIn(doc), ['POST /api/folders/31/shares'])
    const [step] = doc.suspectedGrants
    const row = doc.exchanges.find(x => `x${x.step}` === step)
    assert.ok(row)
    assert.equal(row.slot, 'prior')
    assert.equal(row.status, 201)
    assert.deepEqual(row.request, { kind: 'full', text: '{"to":"viewer_z"}' })
    assert.deepEqual(row.response, { kind: 'full', text: '{"id":9031,"ok":true}' })
    const text = projectDefenseCaseFile(doc)
    assert.ok(text.includes(`none provably after the probe): ${step}\n`), text)
    assert.ok(text.includes('POST "/api/folders/31/shares"'))
    assert.ok(!text.includes(SEALED_GRANT_BEFORE_PROBE), 'no host code reaches the reviewer')
    const bodies = JSON.stringify(priorExchangeBodiesOf(doc))
    assert.ok(text.includes('viewer_z') || bodies.includes('viewer_z'), 'the raw body is readable')
  })

  test('its clean twin lists nothing', () => {
    const { doc } = argued([round()])
    assert.deepEqual(doc.suspectedGrants, [])
    assert.ok(!projectDefenseCaseFile(doc).includes('may be active grants'))
  })

  test('the structured fact keeps its exchange id, which names the raw event, and its fork scope', () => {
    const told: SuspectedGrantFact[] = []
    const onSuspected = (g: SuspectedGrantFact): void => void told.push(g)
    const authority: RunAuthority = {
      ...NO_RUN_AUTHORITY,
      windowGrants: { kind: 'shown_to_reviewer', onSuspected },
    }
    assert.equal(statePollutionOf(round([grant()]), authority), null)
    assert.deepEqual(told, [
      {
        code: SEALED_GRANT_BEFORE_PROBE,
        forkScope: ['live_target'],
        exchangeIds: ['g'],
      },
    ])
    assert.deepEqual(shownEventsOf(round([grant()]), told[0]!), [
      'POST /api/folders/31/shares -> 201',
    ])
    // Read on its own, with no run around it, the capsule is refused for nothing the host only suspects.
    assert.equal(statePollutionOf(round([grant()]), NO_RUN_AUTHORITY), null)
  })

  test('a grant another attempt recorded is attached to the argued one it may have reached', () => {
    const other = round([grant({}, 'g2', '/api/folders/32/shares')], { probeId: 'p2' })
    const both = argued([round([grant()]), other])
    assert.equal(both.probe, 'p')
    assert.deepEqual(listedIn(both.doc).toSorted(), [
      'POST /api/folders/31/shares',
      'POST /api/folders/32/shares',
    ])
    for (const attempts of [
      [round([grant()]), round([], { probeId: 'clean' })],
      [round([], { probeId: 'clean' }), round([grant()])],
    ]) {
      const { doc, probe } = argued(attempts)
      assert.equal(probe, 'clean', 'an attempt with no such grant is argued first')
      assert.deepEqual(listedIn(doc), ['POST /api/folders/31/shares'])
    }
  })

  test('of an overlapping attempt, only the grants not on the run record after the argued probe are attached', () => {
    const early = grant({}, 'early', '/api/folders/32/shares')
    const late = grant({}, 'late', '/api/folders/33/shares')
    const overlapping = round([early, late], { probeId: 'p2' })
    const listedUnder = (order: readonly string[]): readonly string[] => {
      const at = (id: string): number => order.indexOf(id)
      const recordedBefore: RunAuthority['recordedBefore'] = (a, b) =>
        at(a.exchangeId) >= 0 && at(a.exchangeId) < at(b.exchangeId)
      const authority = { ...NO_RUN_AUTHORITY, recordedBefore }
      const { doc, probe } = argued([round([], { probeId: 'clean' }), overlapping], { authority })
      assert.equal(probe, 'clean')
      return listedIn(doc).toSorted()
    }
    const [first, second] = ['POST /api/folders/32/shares', 'POST /api/folders/33/shares']
    assert.deepEqual(listedUnder(['early', 'clean', 'late', 'p2']), [first])
    // TP twins: a grant recorded before the probe, or one the run cannot place, still reaches the reviewer.
    assert.deepEqual(listedUnder(['early', 'late', 'clean', 'p2']), [first, second])
    assert.deepEqual(listedUnder(['early', 'clean', 'p2']), [first, second])
  })

  test('a grant on a fork the argued probe never ran on is not attached', () => {
    const onFork = round([grant({ stateUniverse: FORK_B })], { at: FORK_B })
    const { doc, probe } = argued([onFork, round([], { probeId: 'clean' })])
    assert.equal(probe, 'clean')
    assert.deepEqual(listedIn(doc), [])
  })

  test('a run closed for real argues the lead and counts the grant it showed', async t => {
    const s = await closeScan(t)
    const { origin } = stripped().facts[0]!
    // A stored capsule states no universe of its own: the broker rows do.
    const facts = round([grant()]).facts.map(({ stateUniverse: _, ...f }) => ({ ...f, origin }))
    s.seal({ ...round([grant()]), facts })
    const session = s.open()
    let caseFile = ''
    const { argued: reviewed } = await s.close(session, 'complete', async brief => {
      caseFile = brief.caseFile
      return ACQUITS
    })
    assert.equal(reviewed.length, 1)
    assert.match(caseFile, /may be active grants .*: x\d+\n/)
    assert.equal(session.graph.trace.get('policy.review.suspected_grants_shown'), 1)
  })
})

describe('what names the actor or the record is the reviewer’s to weigh as well', () => {
  test('an earlier write is shown whatever it names, and never ends the lead', () => {
    const token = 'zq81-Kd93x'
    const presents = { probed: { requestHeaders: { 'x-invite': token } } }
    const shares = `POST ${DOC}/shares`
    const folder = 'POST /api/folders/31/shares'
    const cases: readonly (readonly [string, KernelInputSnapshotV1, ...string[]])[] = [
      ['names the probed record', round([grant({}, 'g', `${DOC}/shares`)]), shares],
      ['names the actor', round([grant({ requestBody: `{"to":"${ACTOR}"}` })]), folder],
      ['sent by the actor itself', round([grant({ actorPersona: ACTOR })]), folder],
      ['handed the probe a token', round([grant(answering({ token }))], presents), folder],
      [
        'a cut answer',
        round([grant({ responseHeaders: { [BROKER_CUT_MARK_HEADER]: '1' } })]),
        folder,
      ],
      ['beside a window grant', round([grant(), grant({}, 'g2', `${DOC}/shares`)]), shares, folder],
    ]
    for (const [name, s, ...shown] of cases)
      assert.deepEqual(listedIn(argued([s]).doc).toSorted(), shown.toSorted(), name)
  })

  test('so is a change the kernel reports, unless no recorded exchange shows it', () => {
    const cited = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
      ...s,
      reasonCode: 'intervening_role_mutation',
    })
    const { doc } = argued([cited(round([grant()]))])
    assert.deepEqual(listedIn(doc), ['POST /api/folders/31/shares'])
    assert.equal(exclusionOf([cited(round())]), 'state_pollution', 'CLEAN: nothing to show')
  })
})

describe('CLEAN: what the host itself proves still keeps the lead out of review', () => {
  test('a persona authority flip, never hidden by a suspected grant beside it', () => {
    const event = `GET ${DOC} answered one persona 403, then 200, across a served write`
    const flip = {
      ...{ persona: ACTOR, origin: ORIGIN, forkId: 'canonical', path: DOC, event },
      ...{ target: { objectKey: null, document: null, calls: [] }, reach: 'exact_target' },
    } as unknown as Extract<ReturnType<RunAuthority['flips']>, { kind: 'flipped' }>['flip']
    const authority: RunAuthority = {
      ...NO_RUN_AUTHORITY,
      flips: () => ({ kind: 'flipped', flip, causedBy: ['w'] }),
    }
    for (const attempt of [round(), round([grant()])]) {
      const entry = decide([attempt], { authority })
      assert.ok(entry.kind === 'excluded' && entry.reason === 'state_pollution', entry.kind)
      assert.deepEqual(entry.pollution, [
        {
          ...{ code: PERSONA_AUTHORITY_CHANGED, events: [event] },
          scope: 'principal_authority',
          causes: { kind: 'exchanges', ids: ['w'] },
        },
      ])
    }
  })

  test('an unreadable or partial witness set', () => {
    const lost = leadWitness(LEAD, round(), 'kis-lost').ref
    const partial = (w: LeadWitnesses): LeadWitnesses =>
      w.kind === 'complete' ? { ...w, kind: 'partial', unreadable: [lost] } : w
    assert.equal(exclusionOf([round([grant()])], { read: partial }), 'snapshot_unresolved')
    const unreadable = (): LeadWitnesses => ({ kind: 'unreadable' })
    assert.equal(exclusionOf([round([grant()])], { read: unreadable }), 'snapshot_unresolved')
  })
})
