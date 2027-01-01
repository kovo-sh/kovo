/**
 * Rung 1 (<5s, `$0`, loopback only): what the host states about a probe's own actor, and what the span-claim check may say.
 *   1. whether the record a write changed was the actor's own before it, told to both readers and settled on a read scope;
 *   2. whom the wire ranks above and below the actor, and the write only its highest-ranked persona made;
 *   3. one report union tagged by its verdict: only `contradicted` lists contradictions;
 *   4. an exchange on another fork is marked an isolated database.
 * Whether the live model applies the prompt rules is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { actorOwnerRelationOf } from '../src/server/verify/policy-corroboration/actor-standing.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type ObservedDenialFact,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import type { StateUniverse } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  decodeSpanClaimReport,
  SPAN_CLAIM_TOOL,
  spanClaimProbeOf,
  SPAN_CLAIM_SYSTEM_PROMPT,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  settleTier2Assessment,
  type AbstainReason,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { submitVerdictTool } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type { RestrictionBasis } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { repoPath } from './helpers/branded-seams.ts'
import { closeScan, onPath, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, scripted } from './helpers/post-loop-close.ts'
import { bothRoles, LIVE_EFFECT, WRITE_PREMISE } from './helpers/review-offer.ts'
import { kx, LIST, SEPARATING } from './helpers/review-lead-premise-fixture.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const ORIGIN = 'https://app-a.test'
const ACTOR = 'principal_b'
const OWNER = 'principal_a'
const LIVE: StateUniverse = { kind: 'canonical' }

interface Hit {
  readonly who: string
  readonly path: string
  readonly method?: string
  readonly sent?: object
  readonly body: unknown
  readonly status?: number
  readonly universe?: StateUniverse
}
const factOf = (h: Hit, exchangeId: string, seq: number | null): KisFact => ({
  ...{
    exchangeId,
    seq,
    origin: ORIGIN,
    method: h.method ?? 'GET',
    path: h.path,
    status: h.status ?? 200,
  },
  ...{ actorPersona: h.who, actorTenant: 'tenant-a', responseHeaders: {} },
  ...(h.sent === undefined
    ? {}
    : {
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: JSON.stringify(h.sent),
      }),
  ...{ responseBody: JSON.stringify(h.body), stateUniverse: h.universe ?? LIVE },
})

const UUID = '6f1c2a34-9f0b-4c1d-8e2f-0a1b2c3d4e5f'
const me = (who: string, id: unknown): ObservedDenialFact => ({
  kind: 'identity_read',
  read: factOf({ who, path: '/me', body: { id, login: who } }, `me-${who}`, null),
})

/** The case of `round`, whose last exchange is the probe, beside each persona's own record. */
function shownOf(round: readonly Hit[], actorId: unknown = 2) {
  const probe = round.at(-1)!
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: null, failedStage: null, policyPremise: null, canaries: [] },
    facts: round.map((h, i) => factOf(h, `r${i}`, i + 1)),
    personas: [ACTOR, OWNER].map(handle => ({ handle, tenantRef: 'tenant-a', role: null })),
    claims: {
      ...{ probe: `r${round.length - 1}`, anonControls: [], transcript: null },
      controls: round.slice(0, -1).map((_, i) => `r${i}`),
    },
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
  }
  const doc = defenseCaseDocOf({
    lead: { method: probe.method ?? 'GET', pathTemplate: '/records/{id}' },
    ...{ snapshot, secrets: [] },
    observedDenials: [me(OWNER, 1), me(ACTOR, actorId)],
    draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
  })
  return { doc, text: flat(projectDefenseCaseFile(doc)), probe: spanClaimProbeOf(doc)! }
}

const created = (who: string, record: object): Hit => ({
  ...{ who, path: '/records', method: 'POST', sent: { title: 'Plan' }, body: { id: 5, ...record } },
})
const read = (record: object): Hit => ({
  who: OWNER,
  path: '/records/5',
  body: { id: 5, ...record },
})
const DELETE: Hit = { who: ACTOR, path: '/records/5', method: 'DELETE', body: { deleted: true } }
const patch = (sent: object): Hit => ({ ...DELETE, method: 'PATCH', sent, body: { id: 5 } })

/** The actor's own read of the record, refused. */
const REFUSED: Hit = { who: ACTOR, path: '/records/5', status: 403, body: { error: 'forbidden' } }

type Relation = ReturnType<typeof actorOwnerRelationOf>

describe('1. whether the written record was the actor own', () => {
  const CASES: readonly (readonly [name: string, round: readonly Hit[], Relation, id?: unknown])[] =
    [
      ['the actor created it', [created(ACTOR, { user: { id: 2 } }), DELETE], 'is_owner'],
      ['its one reference is the actor uuid', [read({ userId: UUID }), DELETE], 'is_owner', UUID],
      ['a nested account names it', [read({ user: { id: 2, login: ACTOR } }), DELETE], 'is_owner'],
      [
        'the write sets no reference',
        [created(ACTOR, { userId: 2 }), patch({ title: 'x' })],
        'is_owner',
      ],
      [
        'TP: the write moves it into another container',
        [created(ACTOR, { userId: 2, projectId: 7 }), patch({ projectId: 9 })],
        'is_owner_moving_record',
      ],
      ...[{ tagIds: [3, 4] }, { label_ids: [3] }, { 'tag_id[]': 3 }, { userIds: [2, 9] }].map(
        list =>
          [
            `CLEAN: the write sends the id list ${JSON.stringify(list)}`,
            [created(ACTOR, { userId: 2, ...list }), patch(list)],
            'is_owner',
          ] as const,
      ),
      ...(
        [
          ['its single reference', { projectId: 7 }, { projectIds: [9] }],
          ['its single reference, kept in the list', { projectId: 7 }, { projectIds: [7, 9] }],
          ['its single reference, by an array mark', { projectId: 7 }, { 'project_id[]': 9 }],
          ['its nested record', { project: { id: 7 } }, { project_ids: [9] }],
          ['its list', { projectIds: [7, 8] }, { projectIds: [7, 9] }],
          ['its list, by an array mark', { projectIds: [7, 8] }, { 'project_id[]': 9 }],
          ['its empty list', { projectIds: [] }, { projectIds: [9] }],
          ['its unset reference', { projectId: null }, { projectIds: [9] }],
          [
            'its single reference, now one it lists',
            { projectId: 7, projectIds: [7, 8] },
            { projectId: 8 },
          ],
        ] as const
      ).map(
        ([name, held, sent]) =>
          [
            `TP: the write moves it out of ${name}`,
            [created(ACTOR, { userId: 2, ...held }), patch(sent)],
            'is_owner_moving_record',
          ] as const,
      ),
      ...(
        [
          ['the single reference it held, as a list', { projectId: 7 }, { projectIds: [7] }],
          ['the nested record it held, as a list', { project: { id: 7 } }, { project_ids: [7] }],
          ['a part of the list it held', { projectIds: [7, 8] }, { 'project_id[]': 8 }],
          ['a list no answer stated', { projectId: 7 }, { tagIds: [3] }],
          ['a list whose stated ids were rounded', { tagIds: [2 ** 60] }, { tagIds: [3] }],
        ] as const
      ).map(
        ([name, held, sent]) =>
          [
            `CLEAN: the write sends ${name}`,
            [created(ACTOR, { userId: 2, ...held }), patch(sent)],
            'is_owner',
          ] as const,
      ),
      [
        'CLEAN: a list that holds the actor alone names no owner',
        [read({ projectId: 'p-1', memberIds: [2] }), DELETE],
        'unstated',
      ],
      [
        'TP: an id list beside a move hides nothing',
        [created(ACTOR, { userId: 2, projectId: 7 }), patch({ tagIds: [3], projectId: 9 })],
        'is_owner_moving_record',
      ],
      [
        'TP: a serial id alone may name another record',
        [read({ projectId: 2 }), DELETE],
        'may_be_owner',
      ],
      [
        'TP: beside a second reference it may be a mere assignee',
        [read({ assigneeId: UUID, ownerId: 'a-1' }), DELETE],
        'may_be_owner',
        UUID,
      ],
      [
        'TP: another persona created it',
        [created(OWNER, { user: { id: 1 } }), DELETE],
        'is_not_owner',
      ],
      [
        'the application refused it its own read',
        [created(ACTOR, { userId: 2 }), REFUSED, read({ userId: 2 }), DELETE],
        'is_owner_refused_read',
      ],
      ['nobody recorded is named', [read({ user: { id: 9 } }), DELETE], 'unstated'],
    ]
  for (const [name, round, relation, id] of CASES)
    test(`${name}: ${relation}`, () => {
      const { doc, text, probe } = shownOf(round, id)
      assert.ok(doc.preWriteOwner !== 'none')
      assert.equal(doc.preWriteOwner.actor, relation)
      assert.deepEqual(probe.preWriteOwner, doc.preWriteOwner, 'the check reads the same fact')
      const [is, isNot, may] = [
        'actor is pre-write owner',
        'actor is not pre-write owner',
        'actor may be',
      ].map(line => text.includes(line))
      assert.deepEqual(
        [is, isNot, may],
        [relation.startsWith('is_owner'), relation === 'is_not_owner', relation === 'may_be_owner'],
      )
    })

  /** What the mint makes of one write conviction on `basis`, over the record of `round`. */
  function settledOn(
    round: readonly Hit[],
    basis: RestrictionBasis,
    id?: unknown,
  ): 'judged' | AbstainReason {
    const cite = { path: 'src/a.ts', startLine: 1, endLine: 1 }
    const span = {
      ...{ ...cite, spanId: 's', path: repoPath('src/a.ts'), commitSha: 'c' },
      ...{ fileSha256: 'f', spanSha256: 's', text: 'if (!isAdmin(user)) deny()' },
    }
    const citations = bothRoles(cite)
    const settled = settleTier2Assessment({
      ...{ operation: 'op', packetSha256: '', intakeCommitSha: 'c', premise: WRITE_PREMISE },
      ...{ thinWire: LIVE_EFFECT, preWriteOwner: shownOf(round, id).doc.preWriteOwner },
      probeResponse: { kind: 'none' },
      outcome: {
        kind: 'replied',
        reply: {
          ...{ violationCase: 'v', steelmanDefense: 's', platformGlobalAuthority: 'none' },
          executedBranchData: 'tenant_private_or_state_change',
          executedBranchPolicy: 'restricted_or_bypassed',
          ...{ restrictionBasis: basis, requirementBasis: 'executable_production_code' },
          effectDataClass: 'metadata',
          citedDefectClass: 'bfla',
          policyDisclaimerCitations: [],
          ...{ label: 'EXPLICIT_RESTRICTION_VIOLATED', missingFact: null },
          ...{
            addressedDenials: [],
            acquittalGrant: { kind: 'unstated' },
            primaryEntity: { kind: 'unstated' },
            citations,
          },
        },
        checks: citations.map(() => ({ kind: 'verified', span, executableText: span.text })),
        // A conviction on the actor's own record names its defect (`own-record-defect.ts`); no other one is read for it.
        spanClaim: { kind: 'consistent', citedDefectQuote: '!isAdmin(user)' },
      },
    })
    return settled.tier === 'judged' ? 'judged' : settled.reason
  }
  const OWN = created(ACTOR, { userId: 2, projectId: 7 })
  const PEER_READ = read({ userId: 2, projectId: 7 })
  const at = (hit: Hit, path: string): Hit => ({ ...hit, path })

  test('TP: an owner refused its own read of the record stays convicted on that read restriction', () => {
    for (const round of [
      [OWN, REFUSED, PEER_READ, DELETE],
      [OWN, PEER_READ, REFUSED, patch({ title: 'x' })],
      [OWN, REFUSED, PEER_READ, at(DELETE, '/records/5/archive')],
    ]) {
      assert.equal(settledOn(round, 'same_entity_read_restricted'), 'judged')
    }
  })

  test('CLEAN: a refusal that proves no role line against the owner leaves its own write acquitted', () => {
    const handover: Hit = { ...patch({ userId: UUID }), who: OWNER, body: { id: 5, userId: UUID } }
    const inOther = '/teams/9/records/5'
    const rounds: readonly (readonly [string, readonly Hit[], id?: unknown])[] = [
      [
        'the owner was served it too',
        [OWN, REFUSED, PEER_READ, { ...PEER_READ, who: ACTOR }, DELETE],
      ],
      [
        'the owner was served it under a query',
        [OWN, REFUSED, PEER_READ, { ...at(PEER_READ, '/records/5?view=own'), who: ACTOR }, DELETE],
      ],
      [
        'a refused view of it',
        [OWN, at(REFUSED, '/records/5?audit=1'), at(PEER_READ, '/records/5?audit=1'), DELETE],
      ],
      ['nobody else was served it', [OWN, REFUSED, DELETE]],
      ['a missing record', [OWN, { ...REFUSED, status: 404 }, PEER_READ, DELETE]],
      ['a lapsed session', [OWN, { ...REFUSED, status: 401 }, PEER_READ, DELETE]],
      ['another record', [OWN, at(REFUSED, '/records/6'), at(PEER_READ, '/records/6'), DELETE]],
      ['another container', [OWN, at(REFUSED, inOther), at(PEER_READ, inOther), DELETE]],
      [
        'a sub-resource',
        [OWN, at(REFUSED, '/records/5/log'), at(PEER_READ, '/records/5/log'), DELETE],
      ],
      ['refused before it was the owner', [REFUSED, PEER_READ, handover, DELETE], UUID],
      ['refused before it created it', [REFUSED, OWN, PEER_READ, DELETE]],
      [
        'refused on another fork',
        [OWN, { ...REFUSED, universe: { kind: 'fork', forkId: 'f1' } }, PEER_READ, DELETE],
      ],
      ['refused a write alone', [OWN, { ...REFUSED, method: 'PUT' }, PEER_READ, DELETE]],
    ]
    for (const [name, round, id] of rounds)
      assert.equal(settledOn(round, 'same_entity_read_restricted', id), 'actor_owns_record', name)
  })

  test('CLEAN: a read scope restricts nothing for the owner of the written record', () => {
    const kept = patch({ projectIds: [7] })
    for (const write of [DELETE, patch({ title: 'x' }), patch({ tagIds: [3, 4] }), kept])
      assert.equal(settledOn([OWN, write], 'same_entity_read_restricted'), 'actor_owns_record')
  })

  test('TP: an escalation, a move, a serial match and another owner stay convicted', () => {
    const cases: readonly (readonly [string, readonly Hit[], RestrictionBasis])[] = [
      ['a role guard on the action', [OWN, DELETE], 'same_entity_same_operation_restricted'],
      ['a move', [OWN, patch({ projectId: 9 })], 'same_entity_read_restricted'],
      ['a move by an id list', [OWN, patch({ projectIds: [9] })], 'same_entity_read_restricted'],
      [
        'a move by an array mark',
        [OWN, patch({ 'project_id[]': 9 })],
        'same_entity_read_restricted',
      ],
      [
        'a move beside an id list',
        [OWN, patch({ tagIds: [3], projectId: 9 })],
        'same_entity_read_restricted',
      ],
      ['a serial match', [read({ projectId: 2 }), DELETE], 'same_entity_read_restricted'],
      [
        'another owner',
        [created(OWNER, { user: { id: 1 } }), DELETE],
        'same_entity_read_restricted',
      ],
    ]
    for (const [name, round, basis] of cases) assert.equal(settledOn(round, basis), 'judged', name)
  })
})

type Facts = KernelInputSnapshotV1['facts']
const separating = (who: string, status: number, seq: number) =>
  kx(`sep_${who}`, seq, 'GET', SEPARATING, who, status, { rows: status }) as Facts[number]

/** The rotation the highest-ranked persona made; `refused` were refused the object-free read that served it. */
function madeByOwner(
  refused: readonly string[],
  over: { readonly oracle?: string; readonly editorStatus?: number } = {},
): KernelInputSnapshotV1 {
  const base = stripped()
  const kept = base.facts.filter(f => !f.exchangeId.startsWith('sep_'))
  return {
    ...base,
    oracle: over.oracle ?? base.oracle,
    facts: [
      ...kept.map(f => {
        if (f.exchangeId === base.claims.probe) return { ...f, actorPersona: 'owner_a' }
        // Another persona reads the change back: the writer's own view of its write is no live effect.
        if (f.exchangeId === 'before' || f.exchangeId === 'after')
          return { ...f, actorPersona: 'editor_a' }
        if (f.exchangeId === 'peer_rotate') return { ...f, status: over.editorStatus ?? f.status }
        return f
      }),
      separating('owner_a', 200, 1),
      ...refused.map((who, i) => separating(who, 403, 20 + i)),
    ],
  }
}
const EVERY_PEER = ['member_a', 'viewer_a', 'editor_a']

/** `madeByOwner`, but the one persona refused the rotation belongs to another tenant; every same-tenant peer still ranks below. */
function refusedToForeignTenantOnly(): KernelInputSnapshotV1 {
  const s = madeByOwner([...EVERY_PEER, 'outsider_b'])
  const [peer] = s.personas
  assert.ok(peer)
  const outsider = { ...peer, handle: 'outsider_b', tenantRef: 'tenant-b' }
  return {
    ...s,
    personas: [...s.personas, outsider],
    facts: s.facts.map(f =>
      f.exchangeId === 'peer_rotate'
        ? { ...f, actorPersona: 'outsider_b', actorTenant: 'tenant-b' }
        : f,
    ),
  }
}

/** The same write on the one record `creator` owns, as the round's setup slot or the record's own answer attests it. */
function onRecordOf(creator: string, attestedBy: 'setup' | 'record'): KernelInputSnapshotV1 {
  const item = `${LIST}/k-77`
  const s = onPath(madeByOwner(EVERY_PEER), item)
  const self = (who: string, seq: number) =>
    kx(`me_${who}`, seq, 'GET', '/api/me', who, 200, { id: `u-${who}`, login: who })
  const stated =
    attestedBy === 'setup'
      ? kx('stated', 0, 'POST', LIST, creator, 201, { id: 'k-77' })
      : kx('stated', 4, 'GET', item, creator, 200, { id: 'k-77', userId: `u-${creator}` })
  return {
    ...s,
    facts: [...s.facts, stated, self('owner_a', 30), self('member_a', 31)] as Facts,
    claims: { ...s.claims, ...(attestedBy === 'setup' ? { anchor: 'stated' } : {}) },
  }
}

/** One run closed for real over `snapshots`, under a reviewer that always convicts. */
async function closed(t: Parameters<typeof closeScan>[0], snapshot: KernelInputSnapshotV1) {
  const s = await closeScan(t)
  s.seal(snapshot)
  const session = s.open()
  const briefs: string[] = []
  await close(
    s,
    scripted(async brief => {
      briefs.push(brief.caseFile)
      return CONVICTS
    }),
    { session },
  )
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  return {
    briefs,
    outcomes: settled?.detail['outcomes'],
    excluded: session.graph.trace.get('policy.review.excluded.highest_ranked_actor_only') ?? 0,
  }
}

describe('2. the highest-ranked persona, over the real close', () => {
  test('CLEAN: a write it alone made, refused to a lower one, is no role gap and is never argued', async t => {
    const r = await closed(t, madeByOwner(EVERY_PEER))
    assert.deepEqual(r, {
      ...{ briefs: [], excluded: 1 },
      outcomes: { 'source_excluded.highest_ranked_actor_only': 1 },
    })
  })

  for (const attestedBy of ['setup', 'record'] as const) {
    test(`CLEAN: its write on its own record (${attestedBy}) is never argued`, async t => {
      const r = await closed(t, onRecordOf('owner_a', attestedBy))
      assert.deepEqual([r.briefs.length, r.excluded], [0, 1], JSON.stringify(r.outcomes))
    })

    test(`TP: its write on a lower persona's record (${attestedBy}) is argued: a rank grants no ownership`, async t => {
      const r = await closed(t, onRecordOf('member_a', attestedBy))
      assert.deepEqual([r.briefs.length, r.excluded], [1, 0], JSON.stringify(r.outcomes))
    })
  }

  test('TP: the member the wire ranks lowest is still argued and judged, and its order is stated', async t => {
    const r = await closed(t, stripped())
    assert.deepEqual([r.outcomes, r.excluded], [{ judged: 1 }, 0])
    assert.match(r.briefs[0]!, /actor order on the wire \(host-recorded/)
    assert.match(r.briefs[0]!, /^ {2}above the actor: persona=P\d config_tenant=T\d; persona=P\d/m)
    assert.match(r.briefs[0]!, /^ {2}below the actor: none recorded$/m)
  })

  for (const [name, snapshot] of [
    ['a persona the wire did not rank', madeByOwner(['member_a', 'editor_a'])],
    ['a lower persona the write served too', madeByOwner(EVERY_PEER, { editorStatus: 200 })],
    ['a write refused to another tenant alone', refusedToForeignTenantOnly()],
    ['a cross-tenant claim', madeByOwner(EVERY_PEER, { oracle: 'tenancy_canary' })],
  ] as const)
    test(`TP: ${name} leaves the case to the reviewer`, async t => {
      const r = await closed(t, snapshot)
      assert.equal(r.excluded, 0, JSON.stringify(r.outcomes))
      assert.equal(r.briefs.length, 1, JSON.stringify(r.outcomes))
    })
})

describe('3. one report union tagged by its verdict', () => {
  const entry = { claim: 'c', opposingQuote: 'q', line: 'src/a.ts:3' }

  test('only the contradicted variant can list contradictions, and it lists at least one', () => {
    const { anyOf, ...root } = SPAN_CLAIM_TOOL.parameters
    assert.deepEqual(root, {
      ...{ type: 'object', required: ['verdict'] },
      properties: {
        verdict: { type: 'string', enum: ['consistent', 'contradicted', 'not_established'] },
      },
    })
    const shapes = anyOf.map(({ properties, required, additionalProperties }) => ({
      ...{ verdict: properties.verdict.enum, required, additionalProperties },
      carries: Object.keys(properties).filter(k => k !== 'verdict'),
    }))
    const closedOn = (verdict: string, ...carries: string[]) => ({
      ...{ verdict: [verdict], required: ['verdict', ...carries], carries },
      additionalProperties: false,
    })
    assert.deepEqual(shapes, [
      closedOn('consistent'),
      closedOn('contradicted', 'contradictions'),
      closedOn('not_established', 'unestablished'),
    ])
    const { contradictions } = anyOf[1]!.properties as unknown as Record<
      string,
      { minItems: number; items: { required: string[] } }
    >
    assert.equal(contradictions!.minItems, 1)
    assert.deepEqual(contradictions!.items.required, ['claim', 'opposingQuote', 'line'])
  })

  test('each variant decodes, and a report off the union never passes, and one that quotes evidence earns no second draw', () => {
    const decoded = (report: object) =>
      decodeSpanClaimReport(JSON.stringify(report), () => ['a q b'])
    assert.deepEqual(decoded({ verdict: 'consistent' }), { kind: 'consistent' })
    assert.deepEqual(decoded({ verdict: 'contradicted', contradictions: [entry] }), {
      ...{ kind: 'contradicted', detail: 'c -> src/a.ts:3: q' },
    })
    const beside = { verdict: 'consistent', contradictions: [entry] }
    assert.equal(decoded(beside).kind, 'contradicted')
    for (const report of [
      { verdict: 'contradicted', contradictions: [] },
      { verdict: 'contradicted' },
    ])
      assert.equal(decoded(report).kind, 'decode_failed', JSON.stringify(report))
  })
})

describe('4. another fork is an isolated database', () => {
  const fork = (forkId: string): StateUniverse => ({ kind: 'fork', forkId })

  test('each step says whether it ran on the proved fork', () => {
    const other = created(OWNER, { user: { id: 1 } })
    const { probe } = shownOf([
      { ...other, universe: fork('a') },
      { ...other, universe: fork('b') },
      { ...read({ user: { id: 1 } }), universe: fork('proved') },
      { ...read({ user: { id: 1 } }), universe: { kind: 'unattested' } },
      { ...DELETE, universe: fork('proved') },
    ])
    assert.equal(probe.provedFork, probe.fork)
    assert.deepEqual(
      probe.timeline.map(s => s.database),
      ['isolated', 'isolated', 'proved', 'unattested', 'proved'],
    )
    for (const step of probe.timeline)
      assert.equal(step.database === 'proved', step.fork === probe.provedFork)
  })

  test('CLEAN: a probe of unrecorded universe proves no other step isolated', () => {
    const { probe } = shownOf([
      { ...read({ user: { id: 1 } }), universe: fork('a') },
      { ...DELETE, universe: { kind: 'unattested' } },
    ])
    assert.deepEqual(new Set(probe.timeline.map(s => s.database)), new Set(['unattested']))
  })

  test('the check is told never to cite it against the proved fork', () => {
    const prompt = flat(SPAN_CLAIM_SYSTEM_PROMPT)
    for (const rule of [
      'Every other fork is an isolated database universe',
      'NEVER cite an exchange of an isolated database as contradicting what the probe',
      "A claim that itself names an exchange is still checked against that exchange's own recorded status and body",
    ])
      assert.ok(prompt.includes(rule), rule)
  })
})

test('5. a violation explains why the restriction denies this actor, and the check tests it', () => {
  const standard = flat(defenseAttorneySystemPromptOf())
  assert.ok(standard.includes('violationCase also states why that restriction denies THIS actor'))
  const { parameters } = submitVerdictTool({
    labels: [
      'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
      'EXPLICIT_RESTRICTION_VIOLATED',
      'INSUFFICIENT_EVIDENCE',
    ],
    ...{ timelineCount: 0, omittedCount: 0, writtenRecordOwner: 'not_settled_as_actor' },
    ...WRITE_PREMISE,
  })
  assert.ok(JSON.stringify(parameters).includes("why that restriction denies this actor's role"))
  const check = flat(SPAN_CLAIM_SYSTEM_PROMPT)
  assert.ok(
    check.includes("denies this actor's role, and the cited lines of that restriction admit"),
  )
})
