/**
 * Tier 1.5 policy-corroboration false-positive seals (Rung 1, `$0`, no network, no model, nothing replaced by a double).
 *
 * Each test runs the real host checks (`selectWireLeads`, `thinWireEffectOf`, `defenseCaseDocOf`, the run's denial
 * index, the lexical liveness grammar, `createVerdictSubmissions`) on a clean app that merely LOOKS restricted, and
 * proves the look-alike is refused; its vulnerable twin, differing only in the fact that matters, still passes, so no
 * seal holds by refusing everything.
 */
import { livePhase2Signal } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { bothRoles, offerOf, WIRE_ONLY } from './helpers/review-offer.ts'
import { leadSnapshotSource } from '../src/server/orchestration/judged-lead-snapshots.ts'
import { observedDenialIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import type { AttorneyBrief } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  defenseCaseDocOf,
  probeObjectSiblingDenied,
  projectDefenseCaseFile,
  type CaseLead,
  type DefenseCaseDoc,
  type ObservedDenialFact,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  pinRepoIntake,
  releaseRepoIntake,
  verifyCitedSpans,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  authorityTaintReaches,
  sealedAuthorityTaintOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  thinWireEffectOf,
  wireEffectOf,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { wirePeerDenialsOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import { submitVerdictTool } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { createVerdictSubmissions } from '../src/server/verify/policy-corroboration/verdict-submissions.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisCanary,
  type KisFact,
  type KisPersona,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const MINT = 'cnry-91f2c4d7'

const PERSONAS: readonly KisPersona[] = [
  { handle: 'owner_a', role: 'owner', tenantRef: 't-a' },
  { handle: 'editor_a', role: 'editor', tenantRef: 't-a' },
  { handle: 'member_a', role: 'member', tenantRef: 't-a' },
  { handle: 'member_a2', role: 'member', tenantRef: 't-a' },
  { handle: 'viewer_a', role: 'viewer', tenantRef: 't-a' },
  { handle: 'custom_a', role: null, tenantRef: 't-a' },
  { handle: 'member_b', role: 'member', tenantRef: 't-b' },
]

/** One recorded exchange; `who: 'anonymous'` is the reserved handle a prove round seals with no flag. */
function fact(
  exchangeId: string,
  who: string,
  method: string,
  path: string,
  status: number,
  body?: unknown,
  extra: Partial<KisFact> = {},
): KisFact {
  const persona = PERSONAS.find(p => p.handle === who)
  return {
    exchangeId,
    seq: null,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {},
    status,
    actorPersona: who,
    actorTenant: persona?.tenantRef ?? null,
    ...(body === undefined ? {} : { responseBody: JSON.stringify(body), responseJson: body }),
    ...extra,
  }
}

function capsule(
  facts: readonly KisFact[],
  over: {
    readonly oracle?: string
    readonly reasonCode?: string
    readonly claims?: Partial<KernelInputSnapshotV1['claims']>
    readonly canaries?: readonly KisCanary[]
  } = {},
): KernelInputSnapshotV1 {
  const reasonCode = over.reasonCode ?? 'missing_role_restriction_premise'
  return {
    schemaVersion: 1,
    oracle: over.oracle ?? 'intra_tenant_rbac',
    opId: null,
    outcome: 'rejected',
    reasonCode,
    failedStage: null,
    facts,
    personas: PERSONAS,
    claims: { probe: 'probe', anonControls: [], controls: [], transcript: null, ...over.claims },
    canaries: over.canaries ?? [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason: reasonCode },
  }
}

const mint = (purpose: string, ownerPersona: string, value = MINT): KisCanary => ({
  value,
  purpose,
  ownerPersona,
  ownerTenant: PERSONAS.find(p => p.handle === ownerPersona)?.tenantRef ?? null,
  mintedInExchangeId: null,
  mintedSeq: null,
})

/** `ok` (a live effect), `source_only` (only a status), or the thin wire's refusal reason. */
function gate(snapshot: KernelInputSnapshotV1): string {
  const settled = thinWireEffectOf(snapshot, WIRE_ONLY)
  switch (settled.kind) {
    case 'live_effect':
      return 'ok'
    case 'source_only':
      return settled.kind
    case 'refused':
      return settled.reason
  }
}

function caseOf(
  snapshot: KernelInputSnapshotV1,
  observedDenials: readonly ObservedDenialFact[],
  lead: CaseLead,
): DefenseCaseDoc {
  return defenseCaseDocOf({
    lead,
    snapshot,
    secrets: [],
    draw: hostDrawOf({ kind: 'seeded', seed: 15 }),
    observedDenials,
    personaLabelOf: () => null,
  })
}

const PUBLIC = 'anonymous_public_object'
const SOURCE_ONLY = 'source_only'
const NO_DATA = 'wire_read_lacks_counterparty_data'

const ARCHIVE = '/api/projects/7/archive'
const archive = (who: string, status: number, path = ARCHIVE, id = who): KisFact =>
  fact(id, who, 'POST', path, status, status < 300 ? { archived: 7 } : { error: 'no' })
const PROBE = archive('member_a', 200, ARCHIVE, 'probe')
const ANON_REFUSED = archive('anonymous', 401)
const OWNER_SERVED = archive('owner_a', 200)
/** A write open to every signed-in member: the anonymous caller is refused, everybody else is served. */
const OPEN_WRITE = [PROBE, OWNER_SERVED, ANON_REFUSED]
const PEER_REFUSED = archive('member_a2', 403)

test('F1: an object served to the unflagged reserved anonymous persona is public for admission and gate', () => {
  const admitted = (facts: readonly KisFact[]): number =>
    selectWireLeads({
      rows: [
        { id: 'kis-1', snapshot: capsule(facts, { claims: { anonControls: ['anonymous'] } }) },
      ],
      confirmed: [],
    }).leads.length
  for (const anonymous of [
    archive('anonymous', 200),
    { ...archive('anonymous', 204), responseBody: '', responseJson: undefined },
    fact('anonymous', 'anonymous', 'POST', ARCHIVE, 200, { ok: true }),
  ]) {
    // Even beside a genuine peer refusal: a public object is never restricted.
    const facts = [PROBE, OWNER_SERVED, PEER_REFUSED, anonymous]
    assert.equal(admitted(facts), 0, `anonymous ${anonymous.status}: no lead`)
    assert.equal(gate(capsule(facts)), PUBLIC)
  }
  const restricted = [...OPEN_WRITE, PEER_REFUSED]
  assert.equal(admitted(restricted), 1)
  assert.equal(gate(capsule(restricted)), SOURCE_ONLY)
})

test('F2: a write that shows only a status is never a live effect, whatever anybody else was answered', () => {
  assert.equal(gate(capsule(OPEN_WRITE)), SOURCE_ONLY)
  for (const status of [302, 303, 409, 422])
    assert.equal(
      gate(capsule([PROBE, OWNER_SERVED, archive('anonymous', status)])),
      SOURCE_ONLY,
      `anonymous ${status}`,
    )
  for (const status of [409, 422])
    assert.equal(
      gate(capsule([...OPEN_WRITE, archive('editor_a', status)])),
      SOURCE_ONLY,
      `an authenticated ${status} is a state conflict, no refusal`,
    )
  // Post-Redirect-Get: the probe's own 303 is no served differential either.
  const redirected = (location: string) => ({
    ...PROBE,
    status: 303,
    responseHeaders: { location },
  })
  assert.equal(gate(capsule([redirected('/done'), OWNER_SERVED])), SOURCE_ONLY)
  assert.equal(gate(capsule([redirected('/login'), OWNER_SERVED])), 'probe_not_served')
  // An anonymous GraphQL refusal travels as HTTP 200 + errors[]: neither a serve nor a restriction on members.
  const mutate = (who: string, body: unknown, id = who): KisFact =>
    fact(id, who, 'POST', '/graphql', 200, body, {
      requestBody: { query: 'mutation Archive { archiveProject(id: 7) { id } }' },
    })
  const served = { data: { archiveProject: { id: '7' } } }
  const refused = { errors: [{ message: 'login' }], data: null }
  assert.equal(
    gate(
      capsule([
        mutate('member_a', served, 'probe'),
        mutate('owner_a', served),
        mutate('anonymous', refused),
      ]),
    ),
    SOURCE_ONLY,
  )
})

test('F3: only a same-tenant peer the wire ranks above the actor, refused the same object, restricts it', () => {
  const restricts = (f: KisFact): boolean =>
    wirePeerDenialsOf(
      capsule([
        ...OPEN_WRITE,
        f,
        ...['member_a2', 'editor_a', 'member_b'].flatMap(who =>
          rankedAbove(archive(who, 403), PROBE),
        ),
      ]),
      PROBE,
    ).length > 0
  assert.equal(restricts(archive('member_b', 403)), false, 'tenant isolation at work')
  for (const who of ['viewer_a', 'custom_a', 'owner_a'])
    assert.equal(
      restricts(archive(who, 403, ARCHIVE, 'denied')),
      false,
      `${who}: the wire ranks it nowhere, whatever its config role`,
    )
  assert.equal(restricts(archive('member_a', 403, ARCHIVE, 'retry')), false, 'the actor')
  assert.equal(
    restricts(archive('member_a2', 403, '/api/projects/8/archive')),
    false,
    'another object',
  )
  for (const who of ['member_a2', 'editor_a']) {
    assert.equal(restricts(archive(who, 403)), true, who)
    assert.equal(restricts(archive(who, 401)), false, `${who}: a lapsed session`)
  }

  // The same rule on a read no prove round sealed.
  const read = (who: string, status: number, id = who): KisFact =>
    fact(id, who, 'GET', '/api/projects/7', status, { id: 7, name: 'x' })
  const EDITOR_REFUSED = read('editor_a', 403)
  const explore = (refused: KisFact): string =>
    gate(
      capsule([read('member_a', 200, 'probe'), refused, ...rankedAbove(EDITOR_REFUSED, PROBE)], {
        oracle: 'explore_unproved',
        claims: { controls: [refused.exchangeId] },
      }),
    )
  assert.equal(explore(read('member_b', 403)), NO_DATA)
  assert.equal(explore(read('viewer_a', 403)), NO_DATA)
  assert.equal(explore(EDITOR_REFUSED), 'ok')
})

const ROUTES = [
  ['GET', '/api/projects/{id}'],
  ['GET', '/api/teams/{id}'],
  ['GET', '/api/billing/{id}'],
].map(([method, pathTemplate]) => ({
  origin: ORIGIN,
  method: method!,
  pathTemplate: pathTemplate!,
}))
/** The run's denial index over `[persona, path, status]` GET rows, read for the archive lead. */
const denialsOf = (rows: readonly (readonly [string, string, number])[]) =>
  observedDenialIndexOf({
    rows: rows.map(([personaHandle, pathAndQuery, status]) => ({
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery,
      personaHandle,
      status,
    })),
    routes: ROUTES,
    personas: new Map(
      PERSONAS.map(p => [
        p.handle,
        { privilege: p.role as 'member' | null, tenantRef: p.tenantRef },
      ]),
    ) as Parameters<typeof observedDenialIndexOf>[0]['personas'],
  })({ origin: ORIGIN, method: 'POST', pathTemplate: '/api/projects/{id}/archive' })
const ARCHIVE_LEAD: CaseLead = { method: 'POST', pathTemplate: '/api/projects/{id}/archive' }

test('F4: a sibling refusal corroborates only as a 401/403 on the probed (collection, id) somebody else was served', () => {
  const corroborates = (
    s: KernelInputSnapshotV1,
    denials: readonly ObservedDenialFact[],
  ): boolean => probeObjectSiblingDenied(denials, s, ARCHIVE_LEAD)
  const judge = (rows: Parameters<typeof denialsOf>[0]): [number, boolean] => {
    const denials = denialsOf(rows)
    return [denials.length, corroborates(capsule(OPEN_WRITE), denials)]
  }
  // Read after a legitimate delete: a 404 is existence, whoever was served before. The attorney sees the raw fact in a
  // section of its own, never as a denial, and it corroborates nothing.
  assert.deepEqual(
    judge([
      ['owner_a', '/api/projects/7', 200],
      ['member_a', '/api/projects/7', 404],
    ]),
    [1, false],
  )
  const deleted = denialsOf([
    ['owner_a', '/api/projects/7', 200],
    ['member_a', '/api/projects/7', 404],
  ])
  const doc = caseOf(capsule(OPEN_WRITE), deleted, ARCHIVE_LEAD)
  assert.deepEqual(
    doc.observedDenials.map(d => [d.outcome, d.objectRelation]),
    [['not_found', 'probed_object']],
  )
  const text = projectDefenseCaseFile(doc)
  assert.ok(text.includes('not-found responses for the probed object'))
  assert.ok(!text.includes('observed denials'), 'no denial section')
  const shown = spanClaimProbeOf(doc)
  assert.deepEqual([shown?.probedObjectDenials.length, shown?.probedObjectNotFound.length], [0, 1])
  // The served half is another object of the same route.
  assert.deepEqual(
    judge([
      ['member_a', '/api/projects/7', 403],
      ['owner_a', '/api/projects/3', 200],
    ]),
    [0, false],
  )
  // Id collision across collections, and a shared page number.
  assert.deepEqual(
    judge([
      ['member_a', '/api/teams/7?page=1', 403],
      ['owner_a', '/api/teams/7?page=1', 200],
    ]),
    [1, false],
  )
  const paged = capsule(OPEN_WRITE.map(f => ({ ...f, query: { page: '1' } })))
  const samePage = denialsOf([
    ['member_a', '/api/billing/2?page=1', 403],
    ['owner_a', '/api/billing/2?page=1', 200],
  ])
  assert.equal(corroborates(paged, samePage), false)
  // Vulnerable twin: the member may not read the project it could archive.
  assert.deepEqual(
    judge([
      ['member_a', '/api/projects/7', 403],
      ['owner_a', '/api/projects/7', 200],
    ]),
    [1, true],
  )
})

test('F5: a sibling-route refusal is never a control of an explore lead', () => {
  const rows = [
    ['x-probe', 'member_a', '/api/projects/7', 200],
    ['x-peer', 'member_a2', '/api/projects/7', 403],
    ['x-sibling', 'member_a', '/api/billing/2', 403],
    ['x-rank-served', 'member_a2', '/api/audit', 200],
    ['x-rank-refused', 'member_a', '/api/audit', 403],
  ].map(([id, personaHandle, pathAndQuery, status]) => ({
    id,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery,
    personaHandle,
    status,
    reqHeaders: {},
    respHeaders: { 'content-type': 'application/json' },
    sealedBody: { kind: 'complete', text: '{"id":7}' },
  }))
  const lead = {
    admitClass: 'explore_unproved',
    kisSnapshotId: null,
    exchangeIds: rows.slice(0, 3).map(r => r.id),
    evidence: {},
  } as unknown as StoredVerificationLead
  const source = leadSnapshotSource({
    runId: 'run-1',
    leads: [lead],
    personas: new Map(PERSONAS.map(p => [p.handle, { privilege: p.role, tenantRef: p.tenantRef }])),
    storage: {
      findingsRepo: { listRunBrokerOriginRows: () => rows },
      getExchange: (_run: string, id: string) => rows.find(r => r.id === id),
      listKernelInputSnapshots: () => [],
    },
  } as unknown as Parameters<typeof leadSnapshotSource>[0])
  const snapshot = source.snapshotOf(lead)
  source.dispose()
  assert.ok(snapshot)
  assert.deepEqual(snapshot.claims.controls, ['x-peer'])
  const readLead: CaseLead = { method: 'GET', pathTemplate: '/api/projects/{id}' }
  const sibling = denialsOf([
    ['member_a', '/api/billing/2', 403],
    ['owner_a', '/api/billing/2', 200],
  ])
  const doc = caseOf(snapshot, sibling, readLead)
  assert.deepEqual(
    doc.observedDenials.map(d => d.objectRelation),
    ['unrelated_object'],
    'it reaches the attorney only under its own object relation',
  )
  const text = projectDefenseCaseFile(doc)
  assert.ok(text.indexOf('/api/billing/2') > text.indexOf('observed denials of OTHER objects'))
})

test("F6: the prober's own marker read back is its own object, never a disclosure", () => {
  // The member reads back the note it wrote itself.
  const readBack = (owner: string): string =>
    gate(
      capsule([fact('probe', 'member_a', 'GET', '/api/notes/9', 200, { note: MINT })], {
        canaries: [mint(owner === 'member_a' ? 'attacker_mutation' : 'victim_seed', owner)],
      }),
    )
  assert.equal(readBack('member_a'), 'own_object_disclosed')
  assert.equal(readBack('member_b'), 'ok')
})

test('F7: a GraphQL query over POST is a read and must disclose data', () => {
  const query = (note: string | null): KernelInputSnapshotV1 =>
    capsule(
      [
        fact(
          'probe',
          'member_a',
          'POST',
          '/graphql',
          200,
          { data: { note } },
          {
            requestBody: { query: 'query Note { note(id: 9) }' },
          },
        ),
      ],
      { oracle: 'tenancy_canary', canaries: [mint('victim_seed', 'member_b')] },
    )
  assert.equal(gate(query(null)), SOURCE_ONLY, 'the server filtered the record out')
  assert.equal(gate(query(MINT)), 'ok')
})

const POLLUTED = 'intervening_state_pollution'

test('F8: a grant touching the probe abstains at $0 whether or not the kernel cited it; any other is shown', () => {
  const readLead: CaseLead = { method: 'GET', pathTemplate: '/api/projects/{id}' }
  const withGrant = (path: string, reasonCode: string): KernelInputSnapshotV1 =>
    capsule(
      [
        fact('probe', 'member_a', 'GET', '/api/projects/7', 200, { name: MINT }),
        fact('grant', 'member_b', 'POST', path, 201, { shared: 'yes' }),
      ],
      {
        oracle: 'tenancy_canary',
        reasonCode,
        canaries: [mint('victim_seed', 'member_b')],
        claims: { priorRunGrants: ['grant'] },
      },
    )
  const slotsShown = (s: KernelInputSnapshotV1): string[] =>
    caseOf(s, [], readLead)
      .exchanges.map(x => x.slot)
      .sort()
  const touching = withGrant('/api/projects/7/shares', 'other_reason')
  assert.deepEqual(slotsShown(touching), ['prior', 'probe'])
  // The kernel exited on another reason before its own grant scan: the host scan of the sealed facts still abstains.
  assert.equal(gate(touching), POLLUTED)
  const cited = withGrant('/api/projects/7/shares', 'intervening_share_or_grant')
  assert.deepEqual(slotsShown(cited), ['prior', 'probe'])
  assert.equal(gate(cited), POLLUTED)
  const hidden = withGrant('/api/teams/3/shares', 'intervening_share_or_grant')
  assert.deepEqual(slotsShown(hidden), ['probe'])
  assert.equal(gate(hidden), POLLUTED)
  assert.equal(gate(withGrant('/api/teams/3/shares', 'other_reason')), 'ok')
})

/** The exact capsule JSON the production writer persists. */
function persistedJsonOf(snapshot: KernelInputSnapshotV1): string {
  let json = ''
  const saved = saveKernelInputSnapshot(
    {
      insertKernelInputSnapshot: row => {
        json = row.snapshotJson
        return { ...row, id: 'kis', attemptIndex: 0, createdAt: '' }
      },
    },
    snapshot,
    { runId: 'run-1' },
  )
  assert.ok(saved.saved)
  return json
}

test('F8b: an explore read is never argued past a mid-run grant or role change', () => {
  type Hit = readonly [id: string, who: string, method: string, path: string, status: number]
  const PROBE: Hit = ['x-probe', 'member_a', 'GET', '/api/projects/7', 200]
  const PEER: Hit = ['x-peer', 'member_a2', 'GET', '/api/projects/7', 403]
  const RANKING: readonly Hit[] = [
    ['x-rank-served', 'member_a2', 'GET', '/api/audit', 200],
    ['x-rank-refused', 'member_a', 'GET', '/api/audit', 403],
  ]
  const EARLY: Hit = ['x-early', 'member_a', 'GET', '/api/projects/7', 403]
  const PROMOTE: Hit = ['x-role', 'owner_a', 'PATCH', '/api/teams/3', 200]
  const judge = (
    hits: readonly Hit[],
    sealed: readonly KernelInputSnapshotV1[] = [],
    jsonOf: (s: KernelInputSnapshotV1) => string = persistedJsonOf,
  ): string => {
    const rows = [...RANKING, ...hits].map(([id, personaHandle, method, pathAndQuery, status]) => ({
      id,
      origin: ORIGIN,
      method,
      pathAndQuery,
      personaHandle,
      status,
      reqHeaders: {},
      respHeaders: { 'content-type': 'application/json' },
      sealedBody: { kind: 'complete', text: '{"id":7}' },
    }))
    const lead = {
      admitClass: 'explore_unproved',
      kisSnapshotId: null,
      exchangeIds: ['x-probe', 'x-peer'],
      evidence: {},
    } as unknown as StoredVerificationLead
    const source = leadSnapshotSource({
      runId: 'run-1',
      leads: [lead],
      personas: new Map(
        PERSONAS.map(p => [p.handle, { privilege: p.role, tenantRef: p.tenantRef }]),
      ),
      storage: {
        findingsRepo: { listRunBrokerOriginRows: () => rows },
        getExchange: (_run: string, id: string) => rows.find(r => r.id === id),
        listKernelInputSnapshots: () =>
          sealed.map((s, i) => ({ id: `kis-${i}`, snapshotJson: jsonOf(s) })),
        createKisExchangeReader: () => ({ read: () => null, dispose: () => undefined }),
      },
    } as unknown as Parameters<typeof leadSnapshotSource>[0])
    const snapshot = source.snapshotOf(lead)
    source.dispose()
    assert.ok(snapshot)
    return gate(snapshot)
  }
  const sealedWith = (reasonCode: string): KernelInputSnapshotV1 =>
    capsule([fact('probe', 'member_b', 'GET', '/api/notes/1', 200, { id: 1 })], { reasonCode })
  assert.equal(judge([PROBE, PEER]), 'ok', 'an untainted run keeps the lead')
  // The kernel attested a grant / role change on ANY sealed attempt of the run.
  for (const code of ['intervening_share_or_grant', 'intervening_role_mutation'])
    assert.equal(judge([PROBE, PEER], [sealedWith('r'), sealedWith(code)]), POLLUTED, code)
  const causal = sealedWith('causal_premise_unmet')
  const reason = 'causal causal_premise_unmet (premise:causal_intervening_grant:unsealable)'
  assert.equal(
    judge(
      [PROBE, PEER],
      [{ ...causal, verdict: { ...causal.verdict, reason } } as KernelInputSnapshotV1],
    ),
    POLLUTED,
    'a causal grant veto lives only in the persisted verdict text',
  )
  assert.equal(
    judge([PROBE, PEER], [sealedWith('r')], () => '{'),
    POLLUTED,
    'an unreadable attempt may hide a grant',
  )
  // Another round's own concurrent write says nothing about who may read this object.
  assert.equal(judge([PROBE, PEER], [sealedWith('intervening_mutation')]), 'ok')
  // No prove round saw it: the prober was refused, a write was served, then the prober was served.
  assert.equal(judge([EARLY, PROMOTE, PROBE, PEER]), POLLUTED)
  // The cited peer lost its access mid-run.
  assert.equal(
    judge([['x-was', 'member_a2', 'GET', '/api/projects/7', 200], PROMOTE, PROBE, PEER]),
    POLLUTED,
  )
  // No write between the two answers, a lapsed session (401) or another persona's flip taints nothing.
  assert.equal(judge([PROMOTE, EARLY, PROBE, PEER]), 'ok')
  assert.equal(
    judge([['x-lapsed', 'member_a', 'GET', '/api/projects/7', 401], PROMOTE, PROBE, PEER]),
    'ok',
  )
  assert.equal(
    judge([
      ['x-v1', 'viewer_a', 'GET', '/api/billing/2', 403],
      PROMOTE,
      ['x-v2', 'viewer_a', 'GET', '/api/billing/2', 200],
      PROBE,
      PEER,
    ]),
    'ok',
  )
})

test('F8c: a sealed attempt taints an explore read unless every write of it was provably sent after the read', () => {
  const [PROBE_AT, PEER_AT] = [
    { sentOrder: 1, doneOrder: 4 },
    { sentOrder: 5, doneOrder: 8 },
  ]
  const read = (id: string, who: string, status: number, at: Partial<KisFact>): KisFact =>
    fact(id, who, 'GET', '/api/projects/7', status, { id: 7 }, at)
  const explore = capsule(
    [read('x-probe', 'member_a', 200, {}), read('x-peer', 'member_a2', 403, {})],
    {
      oracle: 'explore_unproved',
      claims: { probe: 'x-probe', controls: ['x-peer'] },
    },
  )
  const READS = [
    read('x-probe', 'member_a', 200, PROBE_AT),
    read('x-peer', 'member_a2', 403, PEER_AT),
  ]
  const ROUND = fact(
    'probe',
    'member_b',
    'GET',
    '/api/notes/1',
    200,
    { id: 1 },
    { sentOrder: 90, doneOrder: 92 },
  )
  const taints = (
    facts: readonly KisFact[],
    reason: string,
    reasonCode = 'intervening_share_or_grant',
  ): boolean => {
    const sealed = capsule([ROUND, ...facts], { reasonCode })
    const taint = sealedAuthorityTaintOf({ ...sealed, verdict: { ...sealed.verdict, reason } })
    return taint !== null && authorityTaintReaches(taint, explore)
  }
  const write = (
    method: string,
    path: string,
    at: Partial<KisFact>,
    extra: Partial<KisFact> = {},
  ): KisFact => fact('w', 'owner_a', method, path, 200, { done: 'yes' }, { ...at, ...extra })
  const AFTER = { sentOrder: 11, doneOrder: 12 }
  for (const [method, path] of [
    ['PATCH', '/api/users/3'],
    ['POST', '/api/teams'],
    ['POST', '/users'],
    ['PUT', '/roles/3/permissions'],
  ] as const)
    for (const [code, reason] of [
      ['intervening_share_or_grant', 'share/grant w'],
      ['intervening_role_mutation', 'intervening w'],
    ] as const) {
      const at = (stamps: Partial<KisFact>, reads = READS): boolean =>
        taints([...reads, write(method, path, stamps)], reason, code)
      const name = `${method} ${path} ${code}`
      assert.equal(at(AFTER), false, `${name}: sent after both reads`)
      assert.equal(at({ sentOrder: -3, doneOrder: 0 }), true, `${name}: before the probe`)
      assert.equal(at({ sentOrder: 3, doneOrder: 12 }), true, `${name}: in flight with the probe`)
      assert.equal(at({ sentOrder: 5, doneOrder: 6 }), true, `${name}: before the peer denial`)
      assert.equal(at({ seq: 99 }), true, `${name}: completion order proves nothing`)
      assert.equal(at(AFTER, READS.slice(0, 1)), true, `${name}: a read the attempt never sealed`)
    }
  const late = write('POST', '/api/teams', AFTER)
  const early = { sentOrder: -3, doneOrder: 0 }
  // The kernel cites its first hit only: another early write beside it still taints, as does a veto citing nothing.
  const second = { ...write('PATCH', '/api/users/3', early), exchangeId: 'w2' }
  assert.equal(taints([...READS, late, second], 'share/grant w'), true)
  assert.equal(taints([...READS, late], 'share/grant'), true)
  // The host attests one shared state plane: another origin is no isolation.
  const foreign = write('POST', '/api/teams', early, { origin: 'http://api.app-a.test' })
  assert.equal(taints([...READS, foreign], 'share/grant w'), true)

  // A handle overlap is about the attempt's own probe, unless its issuer overlaps the explore read or cannot be read.
  const HANDLE = 'probe carries a victim-issued handle from w'
  const issuer = (body: unknown, over: Partial<KisFact> = {}): KisFact =>
    fact('w', 'owner_b', 'GET', '/', 404, body, { ...early, ...over })
  assert.equal(
    taints([...READS, issuer({ ref: 'zq81' }), { ...late, exchangeId: 'w2' }], HANDLE),
    false,
  )
  assert.equal(taints([...READS, issuer({ ref: 'zq81' })], 'share/grant w'), true, 'a cited grant')
  assert.equal(taints([...READS, issuer({ ref: 7 })], HANDLE), true, 'it returns the probed id')
  assert.equal(taints([...READS, issuer({ to: 'member_a' })], HANDLE), true, 'it names the actor')
  assert.equal(taints([...READS, issuer(undefined)], HANDLE), true, 'an unread response')
  assert.equal(
    taints([...READS, issuer({ ref: 'zq81' }), second], HANDLE),
    true,
    'an early role change',
  )
  const redeem = issuer({ ref: 'zq81' }, { path: '/invitations/zq81', status: 200 })
  assert.equal(taints([...READS, redeem], HANDLE), true, 'a redemption read is a grant')
})

/** A one-commit repo pinned at intake, holding `files`. */
async function pinned(t: TestContext, files: Readonly<Record<string, string>>) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tier15-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text)
  const git = (...args: string[]): void =>
    void execFileSync(
      'git',
      ['-C', dir, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      { stdio: 'ignore' },
    )
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  const pin = await pinRepoIntake(dir, tmpdir(), livePhase2Signal())
  assert.ok(pin.kind === 'pinned')
  t.after(() => releaseRepoIntake(pin))
  return pin.repo
}

test('F9: comments, docstrings and bare punctuation never verify as executable source', async t => {
  const live = (path: string, lines: readonly string[]): string =>
    LEXICAL_SPAN_LIVENESS.liveLines(path, lines.join('\n'))
      .map(l => (l ? '1' : '0'))
      .join('')
  assert.equal(
    live('a.py', ['def show(r):', '    """Only admins may call this."""', '    return ok']),
    '101',
  )
  assert.equal(
    live('a.tsx', ['return <p>{/* only', 'admins may', 'see this */}</p>', 'done()']),
    '1011',
  )
  assert.equal(live('a.html', ['<!-- only', 'admins', '-->', '<p>open</p>']), '0001')
  assert.equal(live('a.ts', ['const x = 1 /* only', 'admins */', '}', 'go(x)']), '1001')
  // Code beside or after a comment stays citable, and a glob is no comment opener.
  assert.equal(live('a.ts', ['/* note */ guard(user)', "app.use('/api/*', guard)", 'go()']), '111')

  const repo = await pinned(t, {
    'keys.js': ['// only owners may rotate', '}', 'if (!owner) deny()', ''].join('\n'),
  })
  const check = (startLine: number, endLine: number): string =>
    verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, [{ path: 'keys.js', startLine, endLine }])[0]!
      .kind
  assert.equal(check(1, 2), 'rejected', 'a brace never makes a comment span executable')
  assert.equal(check(1, 3), 'verified')
})

test('F10: a conviction that admitted the access is open can never be flipped into a verdict', async t => {
  const repo = await pinned(t, { 'keys.js': 'if (!owner) deny()\n' })
  const [a, b, c] = DEFENSE_ATTORNEY_LABELS
  const labels: LabelPermutation = [a!, b!, c!]
  const brief: AttorneyBrief = {
    leadId: 'lead-1',
    system: '',
    caseFile: '',
    verdictTool: submitVerdictTool(offerOf(labels)),
    ...offerOf(labels),
  }
  const conviction = {
    violationCase: 'Rotation is owner-only.',
    steelmanDefense: 'Members may be meant to rotate.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    citations: bothRoles({ path: 'keys.js', startLine: 1, endLine: 1 }),
  }
  const converse = (...calls: readonly object[]) => {
    const submissions = createVerdictSubmissions(brief, { repo, liveness: LEXICAL_SPAN_LIVENESS })
    return calls.map(args => submissions.submit(JSON.stringify(args)))
  }
  for (const [admission, convictingValue] of [
    [{ platformGlobalAuthority: 'checked_and_held' }, 'bypassed_or_misapplied'],
    [{ executedBranchData: 'public_lookup_or_form_defaults' }, 'tenant_private_or_state_change'],
    [{ executedBranchPolicy: 'explicitly_open_branch' }, 'restricted_or_bypassed'],
    [{ restrictionBasis: 'different_entity_only' }, 'same_entity_read_restricted'],
  ] as const) {
    const [first, flipped] = converse({ ...conviction, ...admission }, conviction)
    assert.ok(first!.kind === 'rejected')
    assert.ok(!first!.toolResult.includes(convictingValue), 'the passing value is never coached')
    assert.ok(flipped!.kind === 'accepted', 'the conversation ends')
    assert.ok(flipped!.invocation.kind === 'failed')
    assert.match(flipped!.invocation.detail, /^sticky_contradiction: /)
  }
  const open = { ...conviction, label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED' }
  const [, acquitted] = converse(
    { ...conviction, platformGlobalAuthority: 'checked_and_held' },
    { ...open, platformGlobalAuthority: 'checked_and_held' },
  )
  assert.equal(acquitted!.invocation.kind, 'submitted', 'an acquittal still settles')
  // A merely malformed call admits nothing: the corrected conviction is a verdict.
  const [malformed, corrected] = converse({ ...conviction, restrictionBasis: 'x' }, conviction)
  assert.equal(malformed!.kind, 'rejected')
  assert.deepEqual(corrected, {
    kind: 'accepted',
    invocation: { kind: 'submitted', args: conviction },
  })
})

test('F11: every refused peer carries its exact host rank relation to the actor', () => {
  const relationOf = (who: string): string | undefined => {
    const denials = denialsOf([
      [who, '/api/projects/7', 403],
      ['owner_a', '/api/projects/7', 200],
    ])
    const doc = caseOf(capsule(OPEN_WRITE), denials, ARCHIVE_LEAD)
    const text = projectDefenseCaseFile(doc)
    assert.ok(!text.includes('equal/higher-rank persona'), 'the heading claims no rank')
    const relation = doc.observedDenials[0]?.refusedRank
    // Only the actor's own refusal is attested; a peer relation compares operator config ranks and says so.
    const token = relation === 'self' ? 'rank_vs_actor' : 'unverified_config_rank_vs_actor'
    assert.ok(text.includes(`status=403 ${token}=${relation}\n`))
    return relation
  }
  assert.deepEqual(['viewer_a', 'member_a2', 'editor_a', 'custom_a', 'member_a'].map(relationOf), [
    'lower',
    'equal',
    'higher',
    'unknown',
    'self',
  ])
})

test('F12: a canary is counterparty data only when it is unreflected and in a decoded leaf', () => {
  const search = (
    query: Record<string, string>,
    body: unknown,
    extra: Partial<KisFact> = {},
  ): string => {
    const probe = fact('probe', 'member_a', 'GET', '/api/search', 200, body, { query, ...extra })
    const effect = wireEffectOf(
      capsule([probe], {
        oracle: 'tenancy_canary',
        canaries: [mint('victim_seed', 'member_b')],
      }),
      probe,
    )
    return effect?.kind === 'disclosure' ? effect.mint : (effect?.kind ?? 'none_served')
  }
  assert.equal(search({ q: MINT }, { query: MINT, results: [] }), 'none', 'reflected')
  assert.equal(
    search({ q: encodeURIComponent(`<${MINT}>`) }, { query: `<${MINT}>` }),
    'none',
    'reflected through an encoding',
  )
  assert.equal(
    search({ q: 'x' }, undefined, {
      responseBinary: { bodyBase64: Buffer.from(MINT).toString('base64'), truncated: false },
    }),
    'served_only',
    'raw bytes are no decoded leaf',
  )
  assert.equal(search({ q: 'x' }, { results: [{ title: MINT }] }), 'counterparty')
})
