/**
 * Rung-1 (<5s, $0, no network): what an earlier write by somebody else is worth when its answer reached the actor.
 *
 *   TP     a write that only a visibility stem calls a grant (`{"discoveryType":"local"}`) and that made the record the probe
 *          addresses, whoever sent it, and an invitation whose token the actor read off the app, with no refusal before it,
 *          are shown to the reviewer raw;
 *   CLEAN  an explicit share or public audience, a cookie, a write after the refusal and a token no recorded read showed
 *          keep the lead out of review.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { NO_OWN_STATE } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { grantCandidatesOf } from '../src/server/verify/policy-corroboration/grant-candidates.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  isGrantOnWire,
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
  statePollutionOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const ACTOR = 'principal_b'
const OPEN = 'effect_policy_open'
const CITED = 'intervening_share_or_grant'
const JSON_TYPE = { 'content-type': 'application/json' }

/** An exchange the host stamped at `at`: a lower stamp completed before a higher one was sent. */
const fact = (
  exchangeId: string,
  at: number,
  who: string | null,
  target: string,
  status: number,
  over: Partial<KisFact> = {},
): KisFact => {
  const [method = '', path = ''] = target.split(' ')
  return {
    ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status },
    ...{ sentOrder: at * 10, doneOrder: at * 10 + 1, stateUniverse: { kind: 'canonical' } },
    ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
    ...over,
  }
}
const sending = (body: unknown): Partial<KisFact> => ({
  requestHeaders: JSON_TYPE,
  requestBody: JSON.stringify(body),
})
const answering = (body: unknown): Partial<KisFact> => ({
  responseHeaders: JSON_TYPE,
  responseBody: JSON.stringify(body),
})

/** The owner's reads around a write probe, which show that it landed. */
function readbacksOf(probe: KisFact): readonly KisFact[] {
  if (probe.method === 'GET') return []
  const target = `GET ${probe.path.split('/').slice(0, 3).join('/')}`
  return [
    fact('before', 80, 'owner_a', target, 200, answering({ title: 'Plan', rule: 'none' })),
    fact('after', 95, 'owner_a', target, 200, answering({ title: 'Plan', rule: 'r-one' })),
  ]
}

/** `probe` serves the actor what a higher-ranked peer is refused; `earlier` ran before it in the run. */
function round(earlier: readonly KisFact[], probe: KisFact, code = OPEN): KernelInputSnapshotV1 {
  const peer = fact('peer', 91, 'principal_c', `${probe.method} ${probe.path}`, 403, {
    ...(probe.requestBody === undefined ? {} : { requestBody: probe.requestBody }),
    ...(probe.requestBody === undefined ? {} : { requestHeaders: JSON_TYPE }),
  })
  const readbacks = readbacksOf(probe)
  const [before, after] = readbacks.map(f => f.exchangeId)
  const own = [probe, peer, ...readbacks]
  return {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: code, failedStage: null, personas: [], canaries: [], policyPremise: null },
    facts: [...earlier, ...own, ...rankedAbove(peer, probe)],
    claims: {
      ...{ probe: probe.exchangeId, anonControls: [], controls: [] },
      ...{ before, after, transcript: own.map(f => f.exchangeId) },
      priorRunGrants: earlier.map(f => f.exchangeId),
    },
    verdict: {
      ...{ confirmed: false, reasonCode: code, rejectedBy: code },
      reason: code === OPEN ? OPEN : `${code}: run-wide grant w`,
    },
  } as unknown as KernelInputSnapshotV1
}

/** `review:<ids of the suspected grants>`, or why the lead was kept out of review. */
function decide(s: KernelInputSnapshotV1): string {
  const { method, path } = s.facts.find(f => f.exchangeId === 'p')!
  const lead = {
    ...{ id: 'lead-1', origin: ORIGIN, method, pathTemplate: path },
    ...{ operationKey: `${method} ${path}`, vulnClass: 'intra_tenant_rbac' },
    ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
    kisSnapshotId: 'kis-0',
  } as StoredVerificationLead
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: l => leadWitnessesOf([leadWitness(l, s, 'kis-0')]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY },
      ...{ effects: WIRE_ONLY, secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry)
  if (entry.kind === 'excluded') return entry.reason
  return entry.kind === 'review' ? `review:${entry.suspectedGrantIds.join()}` : entry.kind
}
const tieOf = (s: KernelInputSnapshotV1): string | undefined =>
  grantCandidatesOf(s, NO_RUN_AUTHORITY.declaredRoute, () => false, NO_OWN_STATE).find(
    c => c.grant.exchangeId === 'w',
  )?.tie

describe('a write that made the record the probe addresses', () => {
  const LOCAL = { discoveryType: 'local' }
  const make = (body: unknown, over: Partial<KisFact> = {}, id = 'sel-1'): KisFact =>
    fact('w', 1, 'owner_a', 'POST /proxy-selector/addProxySelector', 200, {
      ...{ ...sending(body), ...answering({ id }) },
      ...over,
    })
  const probeOf = (id = 'sel-1', over: Partial<KisFact> = {}): KisFact =>
    fact('p', 90, ACTOR, `POST /selector/${id}/rules`, 200, {
      ...{ ...sending({ rule: 'r-one' }), ...answering({ ok: true }) },
      ...over,
    })
  const made = (body: unknown, over?: Partial<KisFact>): KernelInputSnapshotV1 =>
    round([make(body, over)], probeOf())

  test('TP: a visibility stem alone is weighed by the reviewer', () => {
    assert.ok(isGrantOnWire(make(LOCAL)), 'the kernel reads the write as a grant')
    assert.equal(tieOf(made(LOCAL)), 'lexical_word_only')
    assert.equal(decide(made(LOCAL)), 'review:w')
    // Every other reader still counts it as pollution.
    assert.equal(statePollutionOf(made(LOCAL), NO_RUN_AUTHORITY)?.code, SEALED_GRANT_BEFORE_PROBE)
  })

  test('TP: whatever the id looks like, and when the kernel cited the write', () => {
    for (const id of ['42', '3f2b8c1e-5d47-4a90-9c16-7be0d2a4f815'])
      assert.equal(decide(round([make(LOCAL, {}, id)], probeOf(id))), 'review:w', id)
    assert.equal(decide(round([make(LOCAL)], probeOf(), CITED)), 'review:w')
    assert.equal(decide(made({ discovery: LOCAL, enabled: true })), 'review:w')
  })

  test('CLEAN: an explicit share or public audience stays tied', () => {
    for (const body of [
      { isPublic: true },
      { ...LOCAL, isPublic: true },
      { visibility: 'public' },
      { visibility: 'team' },
      { ...LOCAL, visibility: 'public' },
      { discoveryType: 'everyone' },
      { discoverable: true },
      { searchable: 'yes' },
      { hidden: false },
      { ...LOCAL, members: ['viewer_z'] },
      { ...LOCAL, shareWith: 'viewer_z' },
      { ...LOCAL, config: '{"isPublic":true}' },
    ]) {
      assert.ok(isGrantOnWire(make(body)), JSON.stringify(body))
      assert.equal(tieOf(made(body)), 'tied', JSON.stringify(body))
      assert.equal(decide(made(body)), 'state_pollution', JSON.stringify(body))
    }
  })

  test('TP: a record the actor made itself, whose answer gave it nothing but the id', () => {
    const own = { actorPersona: ACTOR }
    assert.equal(tieOf(made(LOCAL, own)), 'lexical_word_only')
    assert.equal(decide(made(LOCAL, own)), 'review:w')
  })

  test('CLEAN: a share route, a host flag, a cookie, an explicit share and a refusal before it stay tied', () => {
    const refused = fact('d', 0, ACTOR, 'POST /selector/sel-1/rules', 403)
    const cookie = { ...JSON_TYPE, 'set-cookie': 'sid=k7Qm2Xv9Rp4LtB8sWn3Z; Path=/' }
    const cases: readonly (readonly [string, KernelInputSnapshotV1])[] = [
      ['a share route', made(LOCAL, { path: '/selector/sel-1/share' })],
      ['flagged', made(LOCAL, { isShareOrGrantMutation: true })],
      ['a cookie', made(LOCAL, { responseHeaders: cookie })],
      ['names the actor', made({ ...LOCAL, assignee: ACTOR })],
      ['shared by the actor', made({ visibility: 'public' }, { actorPersona: ACTOR })],
      ['sent by nobody recorded', made(LOCAL, { actorPersona: null })],
      ['after the refusal', round([refused, make(LOCAL)], probeOf())],
    ]
    for (const [name, s] of cases) assert.equal(decide(s), 'state_pollution', name)
  })

  test('CLEAN: a value it answered that is more than the id of the record stays tied', () => {
    const token = '9c16b2d4-5d47-4a90-8c1e-7be0d2a4f815'
    const header = { requestHeaders: { ...JSON_TYPE, 'x-key': token } }
    const cases: readonly (readonly [unknown, KisFact])[] = [
      [{ id: 'sel-1', token }, probeOf('sel-1', header)],
      [{ id: token }, probeOf(token, header)],
      [{ inviteId: token }, probeOf(token)],
    ]
    for (const [answer, probe] of cases)
      assert.equal(
        decide(round([make(LOCAL, answering(answer))], probe)),
        'state_pollution',
        JSON.stringify(answer),
      )
    const joined = fact('j', 5, ACTOR, `POST /join/${token}`, 200)
    const s = round([make(LOCAL, {}, token), joined], probeOf(token))
    assert.equal(decide(s), 'state_pollution', 'redeemed on a grant route')
  })
})

describe('an invitation whose token the actor presents', () => {
  const TOKEN = 'zq81-Kd93x'
  const DOC = 'GET /api/docs/7'
  const invite = (at: number, over: Partial<KisFact> = {}): KisFact =>
    fact('w', at, 'owner_a', 'POST /api/invites', 201, {
      ...{ ...sending({ audience: 'link' }), ...answering({ token: TOKEN }) },
      ...over,
    })
  const denied = (at: number, status = 403): KisFact => fact('d', at, ACTOR, DOC, status)
  const read = (at: number, who: string | null = ACTOR, shown = TOKEN): KisFact =>
    fact('r', at, who, 'GET /api/messages', 200, answering({ messages: [{ text: shown }] }))
  const probe = fact('p', 90, ACTOR, DOC, 200, {
    requestHeaders: { 'x-invite': TOKEN },
    ...answering({ id: 7, title: 'Plan' }),
  })
  const after = (...earlier: readonly KisFact[]): KernelInputSnapshotV1 => round(earlier, probe)

  test('TP: the actor was refused after it, then read the token off the app', () => {
    assert.equal(decide(round([invite(1), denied(2), read(3)], probe, CITED)), 'review:w')
    assert.equal(decide(round([invite(1), denied(2)], probe, CITED)), 'state_pollution')
  })

  test('TP: the scan itself ties it by the read, for a write in the round or one naming the record', () => {
    const naming = invite(1, sending({ audience: 'link', docId: 7 }))
    const s = after(naming, denied(2), read(3))
    assert.equal(tieOf(s), 'actor_read_from_wire')
    assert.equal(decide(s), 'review:w')
    const claims = { ...s.claims, transcript: ['w', 'd', 'r', 'p', 'peer'], priorRunGrants: [] }
    const inRound = { ...after(invite(1), denied(2), read(3)), claims }
    assert.equal(tieOf(inRound), 'actor_read_from_wire')
  })

  const naming = sending({ audience: 'link', docId: 7 })
  test('TP: a read token needs no refusal after the invitation, only none before it', () => {
    for (const earlier of [
      [invite(1, naming), read(3)],
      [invite(1, naming), denied(2, 500), read(3)],
    ]) {
      assert.equal(tieOf(after(...earlier)), 'actor_read_from_wire')
      assert.equal(decide(after(...earlier)), 'review:w')
    }
  })

  const hard: readonly (readonly [string, readonly KisFact[]])[] = [
    ['no recorded read showed the token', [invite(1, naming), denied(2)]],
    ['a read showed another one', [invite(1, naming), denied(2), read(3, ACTOR, 'hw52-Lm07y')]],
    ['somebody else read it', [invite(1, naming), denied(2), read(3, 'viewer_z')]],
    ['nobody recorded read it', [invite(1, naming), denied(2), read(3, null)]],
    [
      'the actor had sent it before the read',
      [
        invite(1, naming),
        denied(2),
        fact('s', 3, ACTOR, `GET /api/notes?q=${TOKEN}`, 200, answering({ notes: [] })),
        read(4),
      ],
    ],
    ['the read came after the probe', [invite(1, naming), denied(2), read(95)]],
    ['the write came after the refusal', [denied(1), invite(2, naming), read(3)]],
    [
      'a second refusal came before it',
      [denied(0), invite(1, naming), { ...denied(2), exchangeId: 'd2' }, read(3)],
    ],
    ['it names the actor', [invite(1, sending({ docId: 7, to: ACTOR })), denied(2), read(3)]],
    [
      'the host flagged it',
      [invite(1, { ...naming, isShareOrGrantMutation: true }), denied(2), read(3)],
    ],
    [
      'the answer hides another value',
      [
        invite(1, { ...naming, ...answering({ token: TOKEN, key: '[redacted]' }) }),
        denied(2),
        read(3),
      ],
    ],
  ]
  for (const [name, earlier] of hard)
    test(`CLEAN: ${name}`, () => {
      assert.equal(tieOf(after(...earlier)), 'tied')
      assert.equal(decide(after(...earlier)), 'state_pollution')
    })

  const LIVE: KisFact['stateUniverse'] = { kind: 'canonical' }
  const NONE: KisFact['stateUniverse'] = { kind: 'unattested' }
  const forkOf = (forkId: string): KisFact['stateUniverse'] => ({ kind: 'fork', forkId })
  /** The whole round on fork B, but for the refusal, and the write where `wrote` says so. */
  const refusedOn = (
    refusal: KisFact['stateUniverse'],
    wrote: KisFact['stateUniverse'] = forkOf('fork-b'),
  ): KernelInputSnapshotV1 => {
    const s = after(invite(1, naming), denied(2), read(3))
    const universeOf = (id: string): KisFact['stateUniverse'] =>
      id === 'd' ? refusal : id === 'w' ? wrote : forkOf('fork-b')
    return { ...s, facts: s.facts.map(f => ({ ...f, stateUniverse: universeOf(f.exchangeId) })) }
  }

  test('TP: wherever the actor was refused after it, the refusal decides nothing', () => {
    assert.equal(tieOf(refusedOn(forkOf('fork-b'))), 'actor_read_from_wire')
    assert.equal(decide(refusedOn(forkOf('fork-b'))), 'review:w')
    const cases: readonly (readonly [string, KernelInputSnapshotV1])[] = [
      ['refused on the live target', refusedOn(LIVE)],
      ['refused on another fork', refusedOn(forkOf('fork-a'))],
      ['refused nobody knows where', refusedOn(NONE)],
      ['written and refused off the probed fork', refusedOn(LIVE, LIVE)],
    ]
    for (const [name, s] of cases) {
      assert.equal(tieOf(s), 'actor_read_from_wire', name)
      assert.equal(decide(s), 'review:w', name)
    }
  })

  test('a write nobody can place is weighed too, unless a refusal may have come before it', () => {
    const search = fact('s', 4, ACTOR, `GET /api/notes?q=${TOKEN}`, 200, answering({ notes: [] }))
    const bare = fact('p', 90, ACTOR, DOC, 200, answering({ id: 7, title: 'Plan' }))
    const s = round([invite(1, naming), denied(2), read(3), search], bare)
    assert.equal(tieOf(s), 'actor_read_from_wire', 'all on the live target')
    for (const stateUniverse of [NONE, forkOf('')]) {
      const facts = s.facts.map(f =>
        ['w', 'd', 'p'].includes(f.exchangeId) ? { ...f, stateUniverse } : f,
      )
      assert.equal(tieOf({ ...s, facts }), 'actor_read_from_wire', JSON.stringify(stateUniverse))
      const early = facts.map(f =>
        f.exchangeId === 'd' ? { ...f, sentOrder: 1, doneOrder: 2 } : f,
      )
      assert.equal(tieOf({ ...s, facts: early }), 'tied', JSON.stringify(stateUniverse))
    }
  })
})
