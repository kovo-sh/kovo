/**
 * Rung-1 (<5s, `$0`, no network): what the review intake does with a value the capsule seal hid, with a polluted lead that
 * witnessed nothing, and with two leads that hold the same attempts but argue different probes.
 *
 *   TP     a token minted on another fork that no recorded exchange presented is shown to the reviewer, never a silent drop;
 *   CLEAN  a token anybody presented, one that may have been presented, and a mint on the probe's own fork stay excluded.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import type { StateUniverse } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  contradictedCorrectionOf,
  unestablishedCorrectionOf,
} from '../src/server/verify/policy-corroboration/span-claim-review.ts'
import {
  NO_RUN_AUTHORITY,
  statePollutionOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  exclusionDetailOf,
  oneReviewPerProbeExchange,
  selectUnifiedReviewCandidates,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'
import { closeScan, type RecordedHit } from './helpers/close-scan.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { ORIGIN as SCAN_ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'
import type { ApprovedRunPersona } from './v4-tier-helpers.ts'

const ORIGIN = 'http://app-a.test'
const DOC = '/api/docs/7'
const [ACTOR, OWNER, PEER] = ['principal_b', 'owner_a', 'principal_c']
const TOKEN = 'Zk3Lq9XvB7nM2pR5'
const fork = (forkId: string): StateUniverse => ({ kind: 'fork', forkId })
const [A, B, C] = [fork('fork-a'), fork('fork-b'), fork('fork-c')]
const JSON_TYPE = { 'content-type': 'application/json' }

const fact = (
  exchangeId: string,
  who: string,
  method: string,
  status: number,
  at: StateUniverse,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path: DOC, status, stateUniverse: at },
  ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
  ...{ requestHeaders: {}, responseHeaders: JSON_TYPE },
  ...over,
})
const presenting = (token: string): Partial<KisFact> => ({ requestHeaders: { 'x-invite': token } })

interface Round {
  readonly probeId?: string
  readonly probed?: Partial<KisFact>
  readonly peerAt?: StateUniverse
  readonly oracle?: string
}

/** On `fork-b` the prober reads a record a higher-ranked peer is refused; `beside` are the round's other exchanges. */
function round(
  beside: readonly KisFact[] = [],
  { probeId = 'p', probed = {}, peerAt = B, oracle = 'intra_tenant_rbac' }: Round = {},
): KernelInputSnapshotV1 {
  const probe = fact(probeId, ACTOR, 'GET', 200, B, {
    responseBody: '{"id":7,"title":"Plan"}',
    ...probed,
  })
  const peer = fact('peer', PEER, 'GET', 403, peerAt)
  const ranks = rankedAbove(peer, probe).map(f => ({ ...f, stateUniverse: B }))
  return sanitizeKernelInputSnapshot({
    ...{ schemaVersion: 1, oracle, opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    facts: [probe, peer, ...ranks, ...beside],
    personas: [],
    claims: {
      ...{ probe: probeId, anonControls: [], controls: [] },
      transcript: [probeId, 'peer', ...beside.map(f => f.exchangeId)],
      priorRunGrants: [],
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  } as KernelInputSnapshotV1)
}

/** `who` mints an invite on `at`; its answer shows the token, which the capsule seal hides. */
const mint = (at: StateUniverse, who = OWNER, body = `{"token":"${TOKEN}"}`): KisFact =>
  fact('g', who, 'POST', 201, at, {
    ...{ path: '/api/folders/31/invites', requestHeaders: JSON_TYPE },
    ...{ requestBody: '{"to":"viewer_z"}', responseBody: body },
  })

const leadOf = (id: string, over: Partial<StoredVerificationLead> = {}): StoredVerificationLead =>
  ({
    ...{ id, origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/{id}' },
    ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac' },
    ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
    ...{ kisSnapshotId: `kis-${id}`, operatorDisposition: 'open' },
    ...over,
  }) as StoredVerificationLead

function decide(...attempts: readonly KernelInputSnapshotV1[]) {
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [leadOf('lead-1')],
      witnessesOf: lead =>
        leadWitnessesOf(attempts.map((s, i) => leadWitness(lead, s, `kis-${i}`))),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], secrets: [] },
      ...{ authority: NO_RUN_AUTHORITY, effects: WIRE_ONLY, source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry)
  return entry
}
function shownBeside(s: KernelInputSnapshotV1, name?: string): readonly string[] {
  const entry = decide(s)
  assert.ok(entry.kind === 'review', `${name}: ${JSON.stringify(entry)}`)
  assert.equal(entry.case.doc.suspectedGrants.length, entry.suspectedGrantIds.length)
  return entry.suspectedGrantIds
}
function excludedAs(s: KernelInputSnapshotV1, clause: string, name: string): void {
  const entry = decide(s)
  assert.ok(entry.kind === 'excluded' && entry.reason === 'state_pollution', `${name}: argued`)
  assert.deepEqual(
    entry.pollution.map(p => p.forkScope),
    [[clause]],
    name,
  )
}

describe('1. the mint matrix', () => {
  test('the fixture: the seal hides the token, and one fingerprint stands for it everywhere', () => {
    const [probe, , , , g] = round([mint(A)], { probed: presenting(TOKEN) }).facts
    assert.ok(!JSON.stringify([probe, g]).includes(TOKEN))
    const shown = JSON.parse(String(g?.responseBody)).token
    assert.equal(probe?.requestHeaders?.['x-invite'], shown)
  })

  test('TP: a foreign-fork mint nobody presented is argued, with the mint shown', () => {
    for (const who of [OWNER, ACTOR])
      assert.deepEqual(shownBeside(round([mint(A, who)]), who), ['g'], who)
    // Every reader but the review intake still counts it, by the same clause.
    const pollution = statePollutionOf(round([mint(A)]), NO_RUN_AUTHORITY)
    assert.deepEqual(pollution?.forkScope, ['hidden_value_shown'])
  })

  test("TP: the prober's own credential is no presented token", () => {
    const probed = { requestHeaders: { authorization: 'Bearer Sess9f8e7d6c5b4a' } }
    assert.deepEqual(shownBeside(round([mint(A)], { probed })), ['g'])
  })

  test('CLEAN: a foreign-fork mint its own persona presented is excluded', () => {
    const plain = mint(A, ACTOR, '{"note":"ZQ81x"}')
    excludedAs(round([plain], { probed: presenting('ZQ81x') }), 'shown_value_presented', 'plain')
    // The clause of a sealed one still says why it cannot be read, but it is no longer only suspected.
    const s = round([mint(A, ACTOR)], { probed: presenting(TOKEN) })
    excludedAs(s, 'hidden_value_shown', 'sealed')
  })

  test('CLEAN: a foreign-fork mint another persona presented is excluded', () => {
    const plain = mint(A, OWNER, '{"note":"ZQ81x"}')
    excludedAs(round([plain], { probed: presenting('ZQ81x') }), 'shown_value_presented', 'plain')
    for (const [name, probed] of [
      ['a header', presenting(TOKEN)],
      ['a query value', { query: { invite: TOKEN } }],
      ['a credential', { requestHeaders: { authorization: `Bearer ${TOKEN}` } }],
    ] as const)
      excludedAs(round([mint(A)], { probed }), 'hidden_value_shown', name)
  })

  test('CLEAN: a same-fork mint is excluded, presented or not', () => {
    excludedAs(round([mint(B)]), 'same_fork', 'unused')
    excludedAs(round([mint(B)], { probed: presenting(TOKEN) }), 'same_fork', 'presented')
  })
})

describe('1b. what may still tie a hidden value to the round', () => {
  const blank = mint(A, OWNER, '{"note":"[redacted]"}')

  test('CLEAN: a readable token shown beside the hidden one, and presented', () => {
    const both = mint(A, OWNER, `{"token":"${TOKEN}","code":"ZQ81x"}`)
    excludedAs(round([both], { probed: presenting('ZQ81x') }), 'hidden_value_shown', 'code')
    assert.deepEqual(shownBeside(round([both])), ['g'], 'its twin that presents none')
  })

  test('CLEAN: a placeholder equals nothing, so any token of unknown source may be it', () => {
    excludedAs(round([blank], { probed: presenting('ZQ81x') }), 'hidden_value_shown', 'unknown')
    assert.deepEqual(shownBeside(round([blank])), ['g'], 'its twin that presents none')
  })

  test('TP: a value of known source is not the hidden one', () => {
    const auth = { authorization: 'Bearer Sess9f8e7d6c5b4a' }
    const wireAuthCustody = {
      kind: 'projected' as const,
      custody: brokerWireCustody('run')({
        ...{ persona: ACTOR, headers: auth, url: new URL(DOC, ORIGIN), setCookie: [] },
      }),
    }
    const vaulted = {
      requestHeaders: auth,
      attestedAuthHeaders: ['authorization'],
      wireAuthCustody,
    }
    assert.deepEqual(shownBeside(round([blank], { probed: vaulted })), ['g'], 'the vault session')
    excludedAs(round([blank], { probed: { requestHeaders: auth } }), 'hidden_value_shown', 'CLEAN')
    const both = { ...vaulted, requestHeaders: { ...auth, 'x-invite': 'ZQ81x' } }
    excludedAs(round([blank], { probed: both }), 'hidden_value_shown', 'CLEAN: a token beside it')

    const marked = round([blank], { probed: presenting('mark-zq81kd93x7') })
    const mint_ = { value: 'mark-zq81kd93x7', purpose: 'attacker_mutation', ownerPersona: ACTOR }
    const canaries = [mint_] as unknown as KernelInputSnapshotV1['canaries']
    assert.deepEqual(shownBeside({ ...marked, canaries }), ['g'], 'a host mint')
    excludedAs(marked, 'hidden_value_shown', 'CLEAN: nobody minted it')
  })

  test('TP: a placeholder the round sent is no sealed value another fork showed', () => {
    const probed = presenting('[redacted]')
    assert.deepEqual(shownBeside(round([mint(A)], { probed })), ['g'])
    excludedAs(round([blank], { probed }), 'hidden_value_shown', 'CLEAN: two placeholders')
  })

  test("TP: the owner's own setup beside the probe redeems nothing for the prober", () => {
    const setup = (who: string, over: Partial<KisFact>): KisFact =>
      fact('s', who, 'POST', 201, B, { path: '/api/files', responseBody: '{"ok":true}', ...over })
    const uploaded = {
      requestHeaders: { 'content-type': 'multipart/form-data; boundary=b' },
      requestBody:
        '--b\r\ncontent-disposition: form-data; name="f"; filename="a.txt"\r\n\r\nhello\r\n--b--\r\n',
    }
    const password = { requestHeaders: JSON_TYPE, requestBody: '{"password":"Hq7!vXz92Lm"}' }
    const owned = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
      ...s,
      canaries: [
        { value: 'mark-1', purpose: 'victim_read', ownerPersona: OWNER },
      ] as unknown as KernelInputSnapshotV1['canaries'],
    })
    for (const over of [uploaded, password]) {
      assert.deepEqual(shownBeside(owned(round([blank, setup(OWNER, over)]))), ['g'])
      for (const who of [ACTOR, PEER])
        excludedAs(owned(round([blank, setup(who, over)])), 'hidden_value_shown', `CLEAN: ${who}`)
    }
  })

  test('CLEAN: a request nobody can read whole', () => {
    const probed = { method: 'POST', requestBody: 'opaque text' }
    const entry = decide(round([mint(A)], { probed }))
    assert.ok(entry.kind === 'excluded' && entry.reason === 'state_pollution')
  })

  test("CLEAN: another exchange on the probe's fork redeemed it", () => {
    const redeemed = fact('r', ACTOR, 'GET', 200, B, {
      ...{ path: '/api/session', responseBody: '{"ok":true}' },
      ...presenting(TOKEN),
    })
    excludedAs(round([mint(A), redeemed]), 'hidden_value_shown', 'redeemed')
  })

  test('CLEAN: the only denial the witness rests on ran on the fork of the mint', () => {
    excludedAs(round([mint(A)], { peerAt: A }), 'hidden_value_shown', 'moved')
    assert.deepEqual(shownBeside(round([mint(A)], { peerAt: C })), ['g'], 'TP twin: elsewhere')
  })

  test('CLEAN: a kernel code or a tied grant beside it still excludes', () => {
    const cited = { ...round([mint(A)]), reasonCode: 'intervening_role_mutation' }
    const tied = { ...mint(B), exchangeId: 'g2', path: `${DOC}/shares` }
    for (const s of [cited as KernelInputSnapshotV1, round([mint(A), tied])]) {
      const entry = decide(s)
      assert.ok(entry.kind === 'excluded' && entry.reason === 'state_pollution')
    }
  })
})

describe('2. a pollution never conceals that nothing was witnessed', () => {
  const pollutedBy = (probed: Partial<KisFact>) => {
    const entry = decide(round([mint(B)], { probed }))
    assert.ok(entry.kind === 'excluded' && entry.reason === 'state_pollution')
    return { wire: entry.wire, detail: exclusionDetailOf(entry) ?? '' }
  }

  test('a served probe with no body keeps `unwitnessed_source_only` beside the pollution', () => {
    const { wire, detail } = pollutedBy({ responseBody: '' })
    assert.equal(wire.kind, 'source_only')
    assert.match(detail, /^sealed_grant_before_probe: .* \| unwitnessed_source_only: 200/)
  })

  test('a refused probe keeps its refusal', () => {
    const { wire, detail } = pollutedBy({ status: 403 })
    assert.ok(wire.kind === 'refused' && wire.reason === 'probe_not_served')
    assert.match(detail, / \| probe_not_served: /)
  })

  test('a live effect is recorded as one, and only the pollution is told', () => {
    const { wire, detail } = pollutedBy({})
    assert.equal(wire.kind, 'live_effect')
    assert.ok(!detail.includes(' | '), detail)
  })
})

describe('3. one review per argued probe, whatever else the leads recorded', () => {
  const [a, b, c] = [leadOf('a'), leadOf('b'), leadOf('c')]
  const probedAs = (probeId: string, over: Round = {}) => round([], { probeId, ...over })
  function fold(
    ...cases: readonly (readonly [StoredVerificationLead, ...KernelInputSnapshotV1[]])[]
  ) {
    const attempts = new Map(cases.map(([lead, ...own]) => [lead, own]))
    const { leads, duplicates, settledChoices } = oneReviewPerProbeExchange(
      {
        witnessesOf: lead =>
          leadWitnessesOf(
            attempts.get(lead)!.map((s, i) => leadWitness(lead, s, `kis-${lead.id}-${i}`)),
          ),
        ...{ observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY },
        ...{
          effects: WIRE_ONLY,
          source: NO_SOURCE_FACTS,
          isAcquitted: () => false,
          isConvicted: () => false,
        },
      },
      cases.map(([lead]) => lead),
    )
    assert.deepEqual([...settledChoices.keys()], leads)
    return {
      kept: leads.map(l => l.id),
      folded: duplicates.map(d => [d.lead.id, d.reviewedAs.id, d.probeExchangeId]),
    }
  }
  const [one, two] = [probedAs('ex1'), probedAs('ex2', { oracle: 'tenancy_canary' })]

  const NONE_FOLDED = { kept: ['a', 'b'], folded: [] }

  test('TP: two leads of the same two attempts each keep the review of their own probe', () => {
    assert.deepEqual(fold([a, one, two], [b, two, one]), NONE_FOLDED)
    // One question over both probes: a verdict on `ex1` still says nothing about `ex2`.
    const sameQuestion = probedAs('ex2')
    assert.deepEqual(fold([a, one, sameQuestion], [b, sameQuestion, one]), NONE_FOLDED)
    const asked = leadOf('b', { operatorDisposition: 'reverify_requested' })
    assert.deepEqual(fold([a, one, two], [asked, two, one]), NONE_FOLDED)
  })

  test('CLEAN: a third lead on one of the two probes folds into the review of that probe', () => {
    assert.deepEqual(fold([a, one, two], [b, two, one], [c, two]), {
      kept: ['a', 'b'],
      folded: [['c', 'b', 'ex2']],
    })
  })

  test('TP twins: more evidence, another operation or another actor keeps its own review', () => {
    assert.deepEqual(fold([a, one, two], [b, two]), NONE_FOLDED)
    const elsewhere = leadOf('b', { operationKey: 'GET /api/files/:id' })
    assert.deepEqual(fold([a, one, two], [elsewhere, two, one]), NONE_FOLDED)
    const byOther = probedAs('ex2', { probed: { actorPersona: 'outsider' } })
    assert.deepEqual(fold([a, one, byOther], [b, byOther, one]), NONE_FOLDED)
  })
})

test('4. a correction asks for a fresh decision and steers toward no label', () => {
  for (const text of [contradictedCorrectionOf('L'), unestablishedCorrectionOf('L')]) {
    assert.ok(text.includes('choose the label'))
    assert.doesNotMatch(text, /another label|same\s+violation|reworded/)
  }
})

describe('5. the production close over a real store', () => {
  const persona = (handle: string, privilege: 'member' | 'admin'): ApprovedRunPersona => ({
    ...{ handle, roleLabel: privilege, privilege, tenantRef: 'org-a' },
    ...{ authKind: 'bearer', secret: `synthetic-credential-of-${handle}` },
  })
  const BILLING = '{"plan":"Enterprise","seats":48,"contact":"Harbour desk"}'
  const INVITES = '/api/folders/31/invites'

  for (const [name, forkId, query, shown] of [
    ['TP: a foreign-fork mint nobody presented is argued and counted', 'fork-a', '', 1],
    ['CLEAN: not when the probe presents its token', 'fork-a', `?invite=${TOKEN}`, 0],
    ['CLEAN: not when it was minted on the probed fork', 'fork-b', '', 0],
  ] as const)
    test(name, async t => {
      const s = await closeScan(t, {
        personas: [persona('admin', 'admin'), persona('member', 'member')],
      })
      const path = `/api/billing/config${query}`
      const read = { method: 'GET', path, forkId: 'fork-b' }
      const steps: readonly RecordedHit[] = [
        {
          ...{ who: 'admin', status: 201, method: 'POST', path: INVITES, forkId },
          ...{ request: '{"to":"viewer_z"}', response: `{"token":"${TOKEN}"}` },
        },
        { ...read, who: null, status: 401, response: '{}' },
        { ...read, who: 'admin', status: 200, response: BILLING },
        { ...read, who: 'member', status: 200, response: BILLING },
      ]
      const ids = s.record(steps)
      s.record(
        [
          { who: 'admin', status: 200, response: '{"keys":3}' },
          { who: 'member', status: 403, response: '{}' },
        ].map(h => ({ ...h, method: 'GET', path: '/api/admin/keys', forkId: 'fork-b' })),
      )
      // A stored capsule states no universe of its own: the broker rows do.
      const facts = steps.map((h, i): KisFact => {
        const { stateUniverse: _, ...f } = fact(ids[i]!, h.who ?? '', h.method, h.status, B, {
          ...{ origin: SCAN_ORIGIN, path: h.path, actorTenant: 'org-a', responseBody: h.response },
          ...{ isAnonymous: h.who === null, requestHeaders: h.request ? JSON_TYPE : {} },
          ...(h.request ? { requestBody: h.request } : {}),
          ...(h.who === null ? { actorPersona: null, actorTenant: null } : {}),
        })
        return f
      })
      const [g, anon, control, probe] = ids as [string, string, string, string]
      s.seal({
        ...round(),
        facts,
        oracle: 'access_control',
        claims: {
          ...{ probe, privilegedControl: control, anonControls: [anon], controls: [] },
          ...{ transcript: [g, anon, control, probe], priorRunGrants: [] },
        },
      } as KernelInputSnapshotV1)
      const session = s.open()
      const { argued } = await s.close(session, 'complete')
      assert.equal(argued.length, shown)
      assert.equal(session.graph.trace.get('policy.review.suspected_grants_shown') ?? 0, shown)
    })
})
