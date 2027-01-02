/**
 * Tier 2 keeps a real lead that only looked polluted, and reads the DB bracket its own capsule sealed (rung 1, `<5s`, `$0`,
 * SYNTHETIC generic app). Every unlock ships the clean twin that is still kept out:
 *   1. the capsule's DB bracket upgrades a silent write to another's row, and an unchanged one says nothing of it;
 *   2. a bare closed-round code pollutes nothing, a real grant in the round does;
 *   3. the actor's own navigation is shown to the reviewer, never a silent drop, unless it unlocked the probed request;
 *   4. an earlier try of the probe's own request is no grant, unless somebody else's grant came before it; one on other
 *      arguments is shown to the reviewer, unless it handed the probe a value or a session, or unlocked its request;
 *   5. a change recorded after an answer never taints it, one at no known time does, the probe's own write flips
 *      nothing, and equal numbers under two unrelated names tie nothing;
 *   6. a multipart file is searched for a token, and an id the read's own fork had issued is no hidden value.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  withRowUniverse,
  type StateUniverse,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import {
  NO_RUN_AUTHORITY,
  type RunAuthority,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { isLivePrgProbe } from '../src/server/verify/leads/lead-prg-probe.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { probeReachOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import {
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { captureCausalProofSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { grantFactOf, grantReadingOf, withProvenFlip } from './helpers/earlier-grants.ts'
import {
  ACTOR,
  bracketScenario,
  FRONTIER,
  OWNER,
  owned,
  recordCells,
  row,
  type BracketScenario,
  type Cells,
} from './helpers/dj-dbop-bracket.ts'
import { ACQUITS, closeScan, type RecordedHit } from './helpers/close-scan.ts'
import { ORIGIN as SCAN_ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, SENSOR_SAW_MUTATION, WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'
import type { ApprovedRunPersona } from './v4-tier-helpers.ts'

const ORIGIN = 'http://app-a.test'
const DOC = '/api/docs/7'
const [ACTOR_B, OWNER_A, PEER_C] = ['principal_b', 'owner_a', 'principal_c']
const JSON_TYPE = { 'content-type': 'application/json' }
const LIVE: StateUniverse = { kind: 'canonical' }
const [A, B] = ['fork-a', 'fork-b'].map((forkId): StateUniverse => ({ kind: 'fork', forkId })) as [
  StateUniverse,
  StateUniverse,
]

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
  ...{ requestHeaders: {}, responseHeaders: JSON_TYPE },
  ...over,
})
const answering = (body: unknown): Partial<KisFact> => ({ responseBody: JSON.stringify(body) })
const sending = (body: unknown): Partial<KisFact> => ({
  requestHeaders: JSON_TYPE,
  requestBody: JSON.stringify(body),
})

/** The actor reads a record a higher-ranked peer is refused, beside `beside`. */
function round(
  beside: readonly KisFact[] = [],
  {
    probeId = 'p',
    probed = {},
    at = LIVE,
    over = {},
  }: {
    readonly probeId?: string
    readonly probed?: Partial<KisFact>
    readonly at?: StateUniverse
    readonly over?: Partial<KernelInputSnapshotV1>
  } = {},
): KernelInputSnapshotV1 {
  const probe = fact(probeId, ACTOR_B, 'GET', DOC, 200, {
    ...{ stateUniverse: at, ...answering({ id: 7, title: 'Plan' }) },
    ...probed,
  })
  const peer = fact(`peer-${probeId}`, PEER_C, probe.method, probe.path, 403, {
    ...{ stateUniverse: at, seq: probe.seq === null ? null : probe.seq + 1 },
    ...(probe.requestBody === undefined ? {} : { requestBody: probe.requestBody }),
    ...(probe.requestHeaders === undefined ? {} : { requestHeaders: probe.requestHeaders }),
  })
  const ranks = rankedAbove(peer, probe).map(f => ({ ...f, stateUniverse: at }))
  return {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    facts: [...beside, probe, peer, ...ranks],
    personas: [],
    claims: {
      ...{ probe: probeId, anonControls: [], controls: [] },
      transcript: [...beside.map(f => f.exchangeId), probeId, peer.exchangeId],
      priorRunGrants: [],
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
    ...over,
  } as KernelInputSnapshotV1
}

/** The run recorded the named exchanges in this order. */
const recordedAs = (...ids: readonly string[]): RunAuthority => ({
  ...NO_RUN_AUTHORITY,
  recordedBefore: (a, b) => {
    const [x, y] = [ids.indexOf(a.exchangeId), ids.indexOf(b.exchangeId)]
    return x >= 0 && y >= 0 && x < y
  },
})

const rowOf = (id: string, who: string, method: string, path: string, status: number) => ({
  ...{ id, origin: ORIGIN, method, pathAndQuery: path, personaHandle: who, status },
  forkId: CANONICAL_UNIVERSE,
})
/** The run recorded these rows, and nothing else: its order and its authority flips are both read off them. */
const runOf = (rows: readonly ReturnType<typeof rowOf>[]): RunAuthority => ({
  ...recordedAs(...rows.map(r => r.id)),
  flips: authorityFlipReader(wireSummariesOf(rows)),
})
const OTHER_DOC = '/api/docs/8'
const getRow = (id: string, path: string, status: number, who = ACTOR_B) =>
  rowOf(id, who, 'GET', path, status)
const writeRow = (id: string) => rowOf(id, OWNER_A, 'PATCH', '/api/users/3', 200)
/** The clean attempt on one record, and a later one on another whose answer flipped, each beside its peer's refusal. */
const CLEAN_ROWS = [getRow('p', DOC, 200), getRow('peer-p', DOC, 403, PEER_C)]
const FLIPPED_ROWS = [getRow('p2', OTHER_DOC, 200), getRow('peer-p2', OTHER_DOC, 403, PEER_C)]
const onOther = (): KernelInputSnapshotV1 =>
  round([], { probeId: 'p2', probed: { path: OTHER_DOC } })

const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/{id}' },
  ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac' },
  ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
  ...{ kisSnapshotId: 'kis-0', operatorDisposition: 'open' },
} as StoredVerificationLead

/** `review:<probe>[+shown grants]`, or why the lead goes to no reviewer. */
function decide(
  attempts: readonly KernelInputSnapshotV1[],
  authority: RunAuthority = NO_RUN_AUTHORITY,
  effects = WIRE_ONLY,
): string {
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: lead =>
        leadWitnessesOf(attempts.map((s, i) => leadWitness(lead, s, `kis-${i}`))),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], secrets: [] },
      ...{ authority, effects, source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry)
  switch (entry.kind) {
    case 'review':
      return [`review:${entry.case.effect.probeExchangeId}`, ...entry.suspectedGrantIds].join('+')
    case 'refused':
      return entry.refusal.reason
    case 'excluded':
      return entry.reason
    case 'snapshot_unresolved':
      return entry.kind
  }
}
const EXCLUDED = 'state_pollution'

describe("1. the capsule's own DB bracket", () => {
  const still = recordCells()
  const flipped: Cells = { ...still, exported: ['boolean', 'true'] }
  /** The production capsule of a silent write (`{"ok":true}`) whose bracket reads the judged row as `target`. */
  function capsuleOf(o: BracketScenario): KernelInputSnapshotV1 {
    const { req } = bracketScenario({ mode: 'write', frontier: FRONTIER, ...o })
    const read = readKernelInputSnapshot(
      JSON.stringify(
        inlineKernelInputSnapshot(
          captureCausalProofSnapshot(req, createKernel().evaluateCausalProof(req)),
        ),
      ),
      KIS_INLINE_ONLY,
    )
    assert.ok(read.ok, JSON.stringify(read))
    const facts = read.snapshot.facts.map(f => withRowUniverse(f, () => CANONICAL_UNIVERSE))
    return { ...read.snapshot, facts }
  }
  function settledOver(
    o: BracketScenario,
    patch: (s: KernelInputSnapshotV1) => KernelInputSnapshotV1 = s => s,
  ): string {
    const settled = thinWireEffectOf(patch(capsuleOf(o)), WIRE_ONLY)
    switch (settled.kind) {
      case 'live_effect':
        return settled.effect.kind === 'state_delta'
          ? `${settled.effect.plane}:${settled.effect.changed.join(',')}`
          : settled.effect.kind
      case 'source_only':
        return settled.witness.kind
      case 'refused':
        return settled.reason
    }
  }
  const across = (s1: Cells | 'absent', s2: Cells | 'absent'): BracketScenario => ({
    target: { s0: s1, s1, s2, s3: s2 },
  })

  test("TP: a changed or deleted row of the owner's is a live effect on the `db_row` plane", () => {
    assert.equal(settledOver(across(still, flipped)), 'db_row:exported')
    assert.match(settledOver(across(still, 'absent')), /^db_row:.*title/)
  })

  test('TP: a redirect elsewhere answers a write the bracket shows; CLEAN: not one it saw move nothing', () => {
    const isLive = (o: BracketScenario): boolean => {
      const s = capsuleOf(o)
      const location = 'https://portal.app-b.test/records'
      const facts = s.facts.map(f =>
        f.exchangeId === s.claims.probe ? { ...f, status: 302, responseHeaders: { location } } : f,
      )
      const probe = facts.find(f => f.exchangeId === s.claims.probe)
      assert.ok(probe !== undefined)
      return isLivePrgProbe({ ...s, facts }, probe, [])
    }
    assert.equal(isLive(across(still, flipped)), true)
    assert.equal(isLive(across(still, still)), false)
  })

  test('CLEAN: a bracket that saw nothing move proves no effect', () => {
    assert.equal(settledOver(across(still, still)), 'accepted_write')
  })

  test("TP: nor does it refute one: the owner's own readback of a row it never read stands", () => {
    /** The write landed on a note nested under the judged record, which only the owner's reads around it show. */
    const readBack = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => {
      const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
      assert.ok(typeof probe?.sentOrder === 'number' && typeof probe.doneOrder === 'number')
      const { sentOrder, doneOrder } = probe
      const reads = (
        [
          ['before', false, sentOrder - 2, sentOrder - 1],
          ['after', true, doneOrder + 1, doneOrder + 2],
        ] as const
      ).map(([exchangeId, exported, sent, done]): KisFact => ({
        ...probe,
        ...{ exchangeId, method: 'GET', requestBody: null, requestHeaders: {} },
        ...{ actorPersona: OWNER.persona, actorTenant: OWNER.tenant },
        ...{ sentOrder: sent, doneOrder: done, seq: null },
        ...{ responseBody: undefined, responseJson: { note: { exported } } },
      }))
      const claims = { ...s.claims, before: 'before', after: 'after' }
      return { ...s, facts: [...s.facts, ...reads], claims }
    }
    assert.equal(settledOver(across(still, still), readBack), 'http_readback:note.exported')
  })

  test('TP: and it never takes the other witnesses of its lead down with it', () => {
    assert.equal(decide([capsuleOf(across(still, still)), round()]), 'review:p')
  })

  test('TP: nor does a later run flip beside it: the clean attempt before both is argued', () => {
    const run = runOf([...CLEAN_ROWS, getRow('r', OTHER_DOC, 403), writeRow('w'), ...FLIPPED_ROWS])
    assert.equal(decide([capsuleOf(across(still, still)), round(), onOther()], run), 'review:p')
  })

  test('CLEAN: neither, when the bracket cannot say who changed what', () => {
    const clock: Cells = { ...still, updated_at: ['temporal', '2026-02-02T00:00:00Z'] }
    const audit = row('audit_log', 'log-1', owned(OWNER), { note: ['text', 'x'] })
    for (const [name, o] of [
      ['only a clock moved', across(still, clock)],
      ["the actor's own row", { ...across(still, flipped), owner: owned(ACTOR) }],
      ['no attested owner', { ...across(still, flipped), owner: { kind: 'no_owner_fk' } }],
      ['only another row', { ...across(still, still), extra: { s2: [audit], s3: [audit] } }],
      ['it moved before the probe', { target: { s0: still, s1: flipped, s2: still, s3: still } }],
      ['it moved after the probe', { target: { s0: still, s1: still, s2: still, s3: flipped } }],
      ['the frontier was never read', { ...across(still, still), links: { s1: null, s2: null } }],
    ] as const satisfies readonly (readonly [string, BracketScenario])[])
      assert.equal(settledOver(o), 'accepted_write', name)
  })

  test('CLEAN: neither, when the broker attests no quiet origin or the probe has no place', () => {
    const unquiet = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => {
      const { causal } = s
      assert.ok(causal !== undefined && 'dbRowDiff' in causal && causal.dbRowDiff !== undefined)
      const dbRowDiff = { ...causal.dbRowDiff, originQuiesce: { kind: 'unquiesced' } }
      return { ...s, causal: { ...causal, dbRowDiff } } as KernelInputSnapshotV1
    }
    const unplaced = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
      ...s,
      facts: s.facts.map(f => ({ ...f, sentOrder: null, doneOrder: null })),
    })
    for (const patch of [unquiet, unplaced])
      for (const target of [flipped, still])
        assert.equal(settledOver(across(still, target), patch), 'accepted_write')
  })
})

/** The owner shares the probed record with the actor. */
const share = (over: Partial<KisFact> = {}): KisFact =>
  fact('g', OWNER_A, 'POST', `${DOC}/shares`, 201, {
    ...sending({ to: ACTOR_B }),
    ...answering({ ok: true }),
    ...over,
  })

describe('2. a bare closed-round code', () => {
  for (const code of [
    'in_fork_intervening_mutation',
    'canonical_unlisted_hop',
    'wire_rbac_intervening_hop',
  ])
    test(code, () => {
      const over = {
        reasonCode: code,
        verdict: { confirmed: false, reasonCode: code, rejectedBy: code, reason: code },
      } as Partial<KernelInputSnapshotV1>
      const unrelated = fact('n', OWNER_A, 'POST', '/api/notes', 201, sending({ title: 't' }))
      assert.equal(decide([round([], { over })]), 'review:p', 'TP')
      assert.equal(decide([round([unrelated], { over })]), 'review:p', 'TP: an unrelated write')
      assert.equal(decide([round([share()], { over })]), 'review:p+g', 'a real share is shown')
    })
})

const answered = (headers: Record<string, string>): Partial<KisFact> => ({
  responseHeaders: { ...JSON_TYPE, ...headers },
})

describe("3. the actor's own navigation", () => {
  const opened = (path: string, over: Partial<KisFact> = {}): KisFact =>
    fact('g', ACTOR_B, 'GET', path, 200, { ...answering({ name: 'Harbour' }), ...over })
  const refused = fact('r', ACTOR_B, 'GET', DOC, 403)

  test('TP: a form page or a view under a grant word is argued, and is no grant', () => {
    assert.equal(decide([round([opened('/access/create')])]), 'review:p')
    assert.equal(decide([round([opened(`${DOC}/members/add`)])]), 'review:p', 'on the record')
    assert.equal(decide([round([opened('/admin/roles/list')])]), 'review:p', 'no grant at all')
    assert.equal(decide([round([opened('/access/create?share=true')])]), 'review:p', 'a tab')
  })

  test('a flagged share, a presented grant, or one that may have unlocked the probed request is shown', () => {
    const page = '/access/create'
    for (const [name, beside] of [
      ['flagged', [opened(page, { isShareOrGrantMutation: true })]],
      ['a share the host read', [opened(page, { shareGrant: { target: null } })]],
      ['it unlocked the request', [refused, opened(page)]],
      ['it presents an invite', [opened(`${page}?invite=k7Qm2Xv9Rp4L`)]],
      ['it is a write', [opened(page, { method: 'POST' })]],
      ['it sent a body', [opened(page, { requestBody: '{"role":"admin"}' })]],
      ['it overrode its method', [opened(page, { requestHeaders: { 'x-http-method': 'PUT' } })]],
      ['it set a cookie', [opened('/admin/roles/list', answered({ 'set-cookie': 'sid=1' }))]],
      ['it moved the client', [opened('/admin/roles/list', answered({ location: '/home' }))]],
    ] as const)
      assert.equal(decide([round(beside)]), 'review:p+g', name)
    const code = opened(page, answering({ code: 'k7Qm2Xv9Rp4L' }))
    const presents = { probed: { requestHeaders: { 'x-invite': 'k7Qm2Xv9Rp4L' } } }
    assert.equal(decide([round([code], presents)]), 'review:p+g', 'it handed the probe a code')
  })
})

describe('4. an earlier try of the same request', () => {
  const path = `${DOC}/shares`
  const body = sending({ to: 'viewer_z', role: 'editor' })
  const probed = { method: 'POST', path, status: 201, seq: 9, ...body }
  const tried = (id: string, seq: number, over: Partial<KisFact> = {}): KisFact =>
    fact(id, ACTOR_B, 'POST', path, 201, { seq, ...body, ...answering({ id: 3 }), ...over })
  /** A sensor saw every write land, so only pollution can keep the lead out. */
  const settle = (beside: readonly KisFact[]): string =>
    decide([round(beside, { probed })], NO_RUN_AUTHORITY, SENSOR_SAW_MUTATION)

  test('TP: it is the claimed act itself, never a grant that explains it', () => {
    assert.equal(settle([tried('t1', 1)]), 'review:p')
    assert.equal(
      settle([tried('t1', 1), tried('t2', 2, { isShareOrGrantMutation: true })]),
      'review:p',
    )
  })

  const otherRole = sending({ to: 'viewer_z', role: 'owner' })
  test('TP: under other arguments it may have changed a role, so the reviewer is shown it', () => {
    assert.equal(settle([tried('t1', 1, otherRole)]), 'review:p+t1')
    const auth = { requestHeaders: { ...JSON_TYPE, authorization: 'Bearer Sess9f8e7d6c5b4a' } }
    const rolling = { ...otherRole, ...auth, ...answered({ 'set-cookie': 'seen=1' }) }
    const s = round([tried('t1', 1, rolling)], { probed: { ...probed, ...auth } })
    assert.equal(decide([s], NO_RUN_AUTHORITY, SENSOR_SAW_MUTATION), 'review:p+t1', 'same session')
  })

  test('under other arguments it is shown whatever ties it to the probe; CLEAN: unless it lifted a refusal', () => {
    const other = (over: Partial<KisFact> = {}) => tried('t1', 2, { ...otherRole, ...over })
    const refused = tried('r', 1, { status: 403, ...answering({}) })
    assert.equal(settle([refused, other()]), EXCLUDED, 'it unlocked the probed request')
    assert.equal(settle([share({ seq: 1 }), other()]), 'review:p+g+t1', 'after a grant')
    assert.equal(
      settle([other(answered({ 'set-cookie': 'sid=1' }))]),
      'review:p+t1',
      'a new session',
    )
    assert.equal(settle([other({ seq: null })]), 'review:p+t1', 'at no provable time')
    assert.equal(settle([other({ method: 'PUT' })]), 'review:p+t1', 'another method')
    const token = 'k7Qm2Xv9Rp4L'
    const presents = { ...probed, requestHeaders: { ...JSON_TYPE, 'x-invite': token } }
    const s = round([other(answering({ token }))], { probed: presents })
    assert.equal(
      decide([s], NO_RUN_AUTHORITY, SENSOR_SAW_MUTATION),
      'review:p+t1',
      'a handed token',
    )
  })

  test("somebody else's grant before it, or the same request by another actor, is shown", () => {
    assert.equal(settle([share({ seq: 1 }), tried('t1', 2)]), 'review:p+g', 'a grant before it')
    assert.equal(settle([tried('t1', 1, { actorPersona: OWNER_A })]), 'review:p+t1', 'by the owner')
    assert.equal(
      settle([tried('t1', 1, { seq: null })]),
      'review:p',
      'the same act, whenever it ran',
    )
  })
})

describe('5. a change speaks only for what came after it, and for what it names', () => {
  const later = withProvenFlip(round([share()], { probeId: 'p2' }), 'g')
  const clean = round()

  test('TP: an attempt polluted after the clean one never taints it', () => {
    for (const attempts of [
      [clean, later],
      [later, clean],
    ])
      assert.equal(decide(attempts, recordedAs('p', 'g', 'p2')), 'review:p')
  })

  test('CLEAN: a grant recorded before the clean attempt, or at no known time, still does', () => {
    assert.equal(decide([clean, later], recordedAs('g', 'p', 'p2')), EXCLUDED)
    assert.equal(decide([clean, later], recordedAs('p2', 'p')), EXCLUDED, 'polluted first')
    assert.equal(decide([clean, later], recordedAs('p', 'p2')), EXCLUDED, 'an unplaced grant')
    assert.equal(decide([clean, later]), EXCLUDED, 'no record at all')
  })

  test('a pollution that names no exchange may have come first', () => {
    const code = 'causal_prior_grant_unproven'
    const verdict = { confirmed: false, reasonCode: code, rejectedBy: code, reason: code }
    const over = { reasonCode: code, verdict } as Partial<KernelInputSnapshotV1>
    const unnamed = round([], { probeId: 'p2', over })
    assert.equal(grantReadingOf(unnamed).refused?.events.length, 0)
    const inOrder = recordedAs('p', 'g', 'p2')
    assert.equal(decide([clean, unnamed], inOrder), EXCLUDED, 'CLEAN')
    const named = round([share()], { probeId: 'p2', over })
    assert.equal(decide([clean, named], inOrder), 'review:p', 'TP: its grant is placed after')
  })

  test('TP: a run flip whose writes all came after the clean attempt never taints it', () => {
    const run = runOf([...CLEAN_ROWS, getRow('r', OTHER_DOC, 403), writeRow('w'), ...FLIPPED_ROWS])
    const pollution = grantReadingOf(onOther(), run).refused
    assert.deepEqual(pollution?.causes, { kind: 'exchanges', ids: ['w'] })
    assert.equal(grantFactOf(clean, run), null)
    assert.equal(decide([clean, onOther()], run), 'review:p')
    assert.equal(decide([onOther(), clean], run), 'review:p')
    assert.equal(decide([onOther()], run), EXCLUDED, 'CLEAN: the flipped attempt alone')
  })

  test('CLEAN: a run flip with a write before the clean attempt still does', () => {
    const missing = getRow('m', OTHER_DOC, 404)
    const early = runOf([missing, writeRow('w'), ...CLEAN_ROWS, ...FLIPPED_ROWS])
    assert.equal(grantFactOf(clean, early), null, 'the flip speaks for the other record alone')
    assert.equal(decide([clean, onOther()], early), EXCLUDED)
    const both = [missing, writeRow('w'), ...CLEAN_ROWS, writeRow('w2'), ...FLIPPED_ROWS]
    assert.equal(decide([clean, onOther()], runOf(both)), EXCLUDED, 'one write on each side')
    const third = (id: string, status: number) => getRow(id, '/api/docs/9', status)
    const two = runOf([
      ...[missing, writeRow('w'), ...CLEAN_ROWS],
      ...[third('a', 403), writeRow('w2'), third('b', 200), ...FLIPPED_ROWS],
    ])
    const reach = two.flips([fact('p2', ACTOR_B, 'GET', OTHER_DOC, 200)])
    assert.ok(reach.kind === 'flipped')
    assert.deepEqual(reach.flip.writesBetween, ['w2'], 'the first flip alone came later')
    assert.equal(decide([clean, onOther()], two), EXCLUDED, 'a second flip has the earlier write')
  })

  test("TP: the clean attempt's own write, the only one behind a later flip, taints it not", () => {
    const path = `${DOC}/notes`
    const made = round([], { probed: { method: 'POST', path, status: 201, ...sending({ t: 1 }) } })
    const own = [rowOf('p', ACTOR_B, 'POST', path, 201), rowOf('peer-p', PEER_C, 'POST', path, 403)]
    const rows = (before: readonly ReturnType<typeof rowOf>[]) =>
      runOf([getRow('r', OTHER_DOC, 403), ...before, ...own, ...FLIPPED_ROWS])
    const attempts = [made, onOther()]
    assert.equal(decide(attempts, rows([]), SENSOR_SAW_MUTATION), 'review:p')
    assert.equal(decide(attempts, rows([writeRow('w')]), SENSOR_SAW_MUTATION), EXCLUDED, 'CLEAN')
  })

  const refusedRow = rowOf('r', ACTOR_B, 'GET', DOC, 403)
  const servedRow = rowOf('s', ACTOR_B, 'GET', DOC, 200)
  const write = (id: string, who = OWNER_A) => rowOf(id, who, 'PATCH', '/api/users/3', 200)
  const flipOver = (rows: readonly ReturnType<typeof rowOf>[], probe: KisFact) =>
    authorityFlipReader(wireSummariesOf(rows))([probe])
  const read = fact('p', ACTOR_B, 'GET', DOC, 200)
  const readRow = rowOf('p', ACTOR_B, 'GET', DOC, 200)

  test('a flip names the writes behind it, and one that all came after the probe is no flip of it', () => {
    const before = flipOver([refusedRow, write('w1'), write('w2'), readRow], read)
    assert.ok(before.kind === 'flipped', 'CLEAN')
    assert.deepEqual(before.flip.writesBetween, ['w1', 'w2'])
    const denied = rowOf('d', ACTOR_B, 'GET', DOC, 403)
    assert.equal(flipOver([readRow, write('w1'), denied], read).kind, 'none', 'TP')
  })

  test("TP: the probe's own write, tried once or twice, moved the line; CLEAN: another's beside it", () => {
    const [method, path] = ['PATCH', `${DOC}/members`]
    const probe = fact('p', ACTOR_B, method, path, 200)
    const probeRow = rowOf('p', ACTOR_B, method, path, 200)
    const tried = { ...probeRow, id: 't' }
    assert.equal(flipOver([refusedRow, probeRow, servedRow], probe).kind, 'none')
    assert.equal(flipOver([refusedRow, tried, servedRow, probeRow], probe).kind, 'none')
    assert.equal(flipOver([refusedRow, write('w'), probeRow, servedRow], probe).kind, 'flipped')
  })

  test('an object is named by a value under its own name', () => {
    const probe = fact('p', ACTOR_B, 'GET', '/api/docs/1', 200)
    const names = (f: KisFact, known: readonly KisFact[] = []): boolean =>
      probeReachOf({ ...round(), facts: [probe, ...known, f] }, probe).object(f)
    const post = (path: string, body: unknown): KisFact =>
      fact('g', OWNER_A, 'POST', path, 201, sending(body))
    for (const [name, f] of [
      ['another field', post('/api/teams/3/shares', { to: 'viewer_z', priority: 1 })],
      ['another collection', post('/api/teams/1/shares', { to: 'viewer_z' })],
      [
        "the grant's own id",
        { ...post('/api/shares', { to: 'viewer_z' }), ...answering({ id: 1 }) },
      ],
      ['an id of a known kind', post('/api/teams/3/shares', { team_id: 1 })],
    ] as const)
      assert.equal(names(f), false, `TP: ${name}`)
    for (const [name, f] of [
      ['its own path', post('/api/docs/1/shares', { to: 'viewer_z' })],
      ['a bare name', post('/api/shares', { doc: 1 })],
      ['an id key', post('/api/shares', { docId: 1 })],
      ['a nested record', post('/api/shares', { doc: { id: '1' } })],
      ['an id of no known kind', post('/api/shares', { resource_id: 1 })],
      [
        'a host-read target',
        fact('g', OWNER_A, 'POST', '/s', 201, { shareGrant: { target: '1' } }),
      ],
    ] as const)
      assert.equal(names(f), true, `CLEAN: ${name}`)
    const uuid = '550e8400-e29b-41d4-a716-446655440000'
    const byUuid = { ...probe, path: `/api/docs/${uuid}` }
    const target = post('/api/shares', { target: uuid })
    assert.ok(
      probeReachOf({ ...round(), facts: [byUuid, target] }, byUuid).object(target),
      'a UUID',
    )
  })
})

describe('4b and 5b. the production close over a real store', () => {
  const persona = (handle: string, privilege: 'member' | 'admin'): ApprovedRunPersona => ({
    ...{ handle, roleLabel: privilege, privilege, tenantRef: 'org-a' },
    ...{ authKind: 'bearer', secret: `synthetic-credential-of-${handle}` },
  })
  const [FIRST, OTHER] = ['/api/billing/7', '/api/billing/8']
  const BILLING = '{"plan":"Enterprise","seats":48,"contact":"Harbour desk"}'
  const on = (
    hit: Pick<RecordedHit, 'who' | 'status' | 'response'>,
    path: string,
  ): RecordedHit => ({
    ...{ method: 'GET', path, forkId: 'fork-b' },
    ...hit,
  })
  /** The member is served a record that the higher-ranked admin is refused. */
  const attemptOn = (path: string): readonly RecordedHit[] => [
    on({ who: null, status: 401, response: '{}' }, path),
    on({ who: 'admin', status: 403, response: '{}' }, path),
    on({ who: 'member', status: 200, response: BILLING }, path),
  ]
  const shareOn = (path: string): RecordedHit => ({
    ...{ who: 'admin', method: 'POST', path: `${path}/shares`, status: 201, forkId: 'fork-b' },
    ...{ request: '{"to":"member"}', response: '{"ok":true}' },
  })

  /** Records the steps, seals each attempt that starts at an index (beside its grants) and closes the run. */
  async function reviewedOver(
    t: TestContext,
    steps: readonly RecordedHit[],
    attempts: readonly (readonly [start: number, grants: readonly number[]])[],
  ) {
    const s = await closeScan(t, {
      personas: [persona('admin', 'admin'), persona('member', 'member')],
    })
    // Ranks the two before anything is shared.
    s.record([
      on({ who: 'admin', status: 200, response: '{"keys":3}' }, '/api/admin/keys'),
      on({ who: 'member', status: 403, response: '{}' }, '/api/admin/keys'),
    ])
    const ids = s.record(steps)
    const factAt = (i: number): KisFact => {
      const { who, method, path, status, response, request } = steps[i]!
      const { stateUniverse: _, ...f } = fact(ids[i]!, who ?? '', method, path, status, {
        ...{ origin: SCAN_ORIGIN, actorTenant: 'org-a', responseBody: response },
        ...(request === undefined ? {} : { requestHeaders: JSON_TYPE, requestBody: request }),
        ...(who === null ? { actorPersona: null, actorTenant: null, isAnonymous: true } : {}),
      })
      return f
    }
    for (const [start, grants] of attempts) {
      const [anon, control, probe] = [start, start + 1, start + 2].map(i => ids[i]!)
      s.seal({
        ...round(),
        oracle: 'access_control',
        facts: [start, start + 1, start + 2, ...grants].map(factAt),
        claims: {
          ...{ probe: probe!, anonControls: [anon!], controls: [control!] },
          ...{ transcript: [anon!, control!, probe!], priorRunGrants: grants.map(i => ids[i]!) },
        },
      } as KernelInputSnapshotV1)
    }
    const { argued } = await s.close(s.open(), 'complete', async () => ACQUITS)
    const [settled] = s.storage.eventsOfKinds(s.runId, [TIER2_JUDGED_EVENT.settled])
    const { outcomes } = settled!.detail as { outcomes: Record<string, number> }
    return { argued: argued.length, outcomes: Object.keys(outcomes) }
  }

  test('TP: a share recorded after the first attempt taints only the second', async t => {
    const steps = [...attemptOn(FIRST), shareOn(OTHER), ...attemptOn(OTHER)]
    const { argued, outcomes } = await reviewedOver(t, steps, [
      [0, []],
      [4, [3]],
    ])
    assert.equal(argued, 1, outcomes.join())
  })

  test('TP: a member refused then served the other record across a later write keeps the first', async t => {
    const refused = on({ who: 'member', status: 403, response: '{}' }, OTHER)
    const write = { ...shareOn(OTHER), method: 'PATCH', path: '/api/users/3', status: 200 }
    const steps = [...attemptOn(FIRST), refused, write, ...attemptOn(OTHER)]
    const { argued, outcomes } = await reviewedOver(t, steps, [
      [0, []],
      [5, []],
    ])
    assert.equal(argued, 1, outcomes.join())
    const alone = await reviewedOver(t, steps, [[5, []]])
    assert.deepEqual([alone.argued, alone.outcomes], [0, ['source_excluded.state_pollution']])
  })

  test('one recorded before both is shown to the reviewer, and ends neither', async t => {
    const steps = [shareOn(OTHER), ...attemptOn(FIRST), ...attemptOn(OTHER)]
    const { argued, outcomes } = await reviewedOver(t, steps, [
      [1, []],
      [4, [0]],
    ])
    assert.equal(argued, 1, outcomes.join())
  })

  test('TP: of two equal tries the earliest served one is argued, whatever was shared since', async t => {
    const steps = [...attemptOn(FIRST), shareOn(FIRST), ...attemptOn(FIRST)]
    const { argued, outcomes } = await reviewedOver(t, steps, [
      [0, []],
      [4, [3]],
    ])
    assert.equal(argued, 1, outcomes.join())
  })
})

describe('6. what a foreign fork may have handed on', () => {
  const TOKEN = 'k7Qm2Xv9Rp4L'
  const BOUNDARY = 'form-7d42b'
  const upload = (file: string): Partial<KisFact> => ({
    ...{ method: 'POST', path: `${DOC}/files`, status: 201 },
    requestHeaders: { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` },
    requestBody:
      `--${BOUNDARY}\r\nContent-Disposition: form-data; name="title"\r\n\r\nPlan\r\n` +
      `--${BOUNDARY}\r\nContent-Disposition: form-data; name="file"; filename="a.png"\r\n` +
      `Content-Type: image/png\r\n\r\n${file}\r\n--${BOUNDARY}--\r\n`,
  })
  const minted = (body: unknown): KisFact =>
    share({ ...{ path: '/api/folders/31/invites', stateUniverse: A }, ...answering(body) })
  const settle = (s: KernelInputSnapshotV1): string =>
    decide([s], NO_RUN_AUTHORITY, SENSOR_SAW_MUTATION)

  test('an upload whose bytes hold no issued token stands alone; one that holds it is read beside the mint', () => {
    const over = (file: string, body: unknown = { code: TOKEN }) =>
      settle(round([minted(body)], { at: B, probed: upload(file) }))
    assert.equal(over('PNG�\0data'), 'review:p')
    assert.equal(over(`PNG�\0${TOKEN}�`), 'review:p+g')
    assert.equal(
      over(`see ${TOKEN}`, { message: `Your code is ${TOKEN}.` }),
      'review:p+g',
      'in prose',
    )
    assert.equal(
      over('PNG', { note: '[redacted]' }),
      'review:p+g',
      'a hidden value may be in the file',
    )
  })

  const ID = 'zq81kd93xw7m'
  const hidden = minted({ note: '[redacted]' })
  const probed = { path: `/api/docs/${ID}`, seq: 5 }
  const created = (over: Partial<KisFact> = {}): KisFact =>
    fact('c', OWNER_A, 'POST', '/api/docs', 201, {
      ...{ seq: 1, stateUniverse: B, ...sending({ title: 'Plan' }), ...answering({ id: ID }) },
      ...over,
    })

  test('a hidden value of a foreign fork is shown, wherever the probed id came from', () => {
    for (const [name, beside] of [
      ["issued by the read's own fork", [created()]],
      ['unknown', []],
      ['sent, not issued', [created(sending({ title: ID }))]],
      ['shown after the read', [created({ seq: 9 })]],
      ['shown on the foreign fork', [created({ stateUniverse: A })]],
    ] as const)
      assert.equal(decide([round([hidden, ...beside], { at: B, probed })]), 'review:p+g', name)
  })
})
