/**
 * Rung-1 (<5s, no network, no LLM, no container): Tier 2 Judged case-file trim, per-lead settlement and wall isolation.
 *   1. the case file keeps every claim-referenced fact verbatim and drops `priorRunGrants`-only run-wide siblings;
 *   2. a lead still arguing at the wall (or one whose settlement throws) never erases a sibling's persisted verdict;
 *   3. the wrap-up `[host notice]` fires only inside the pass wall's wrap-up window (a raw fact, never a turn cap);
 *   4. Phase 2 opens a fresh run provider circuit (Phase 1 cooldowns are not inherited) and settles at its wall;
 *   5. a whole redacted JSON body reaches the attorney;
 *   6. host-recorded observed denials: one per sibling route for the probe actor only, neutral tokens shared with the
 *      claim, redacted paths, and a byte-identical case file under a host handle / tenant renaming (P2 blinding);
 *   7. the two-pillar standard names its clean-twin acquittals in the prompt and the verdict tool;
 *   8. the pass wall is monotonic in the lead count within the registered ceiling.
 */
import { NOTHING_OMITTED } from '../src/server/verify/policy-corroboration/omitted-exchange-tools.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { bothRoles, WIRE_ONLY, NO_SOURCE_FACTS } from './helpers/review-offer.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { BrokerExchangeOriginLike } from '../src/server/core/dedup/origin-policy.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import { observedDenialIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { pairedDenials, servedSideOf } from './helpers/paired-denials.ts'
import { bindLiveAttorney } from '../src/server/orchestration/run-session-judged.ts'
import { reviewWrapUpNoticeOf } from '../src/server/orchestration/pinned-repo-reviewer.ts'
import { reviewWallAfter, runJudgedPass, type JudgedPassSession } from './helpers/judged-pass.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import {
  resolveTier2JudgedWallMs,
  TIER2_JUDGED_WALL_HARD_CEILINGS,
} from '../src/server/run-safety-budgets.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  runTier2JudgedPass,
  type AttorneyPort,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type ObservedDenialFact,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { submitVerdictTool } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { DEFENSE_ATTORNEY_LABELS } from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  pinRepoIntake,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'

const KEYS_JS = [
  'export function rotateKeys(req, res) {',
  "  if (req.user.role !== 'owner') return res.status(403).end()",
  '  return res.json(rotate(req.params.org))',
  '}',
  '',
].join('\n')

async function pinnedRepo(t: TestContext): Promise<{ dir: string; repo: PinnedRepo }> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tier2-wall-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'src'), { recursive: true })
  writeFileSync(join(root, 'src/keys.js'), KEYS_JS)
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', root, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      {
        stdio: 'ignore',
      },
    )
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  const pin = await pinRepoIntake(root, join(dir, 'pins'), livePhase2Signal())
  assert.equal(pin.kind, 'pinned')
  return { dir: root, repo: (pin as Extract<typeof pin, { kind: 'pinned' }>).repo }
}

const snapshot = (): KernelInputSnapshotV1 =>
  JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1

const lead = (id: string): StoredVerificationLead =>
  ({
    id,
    origin: ORIGIN,
    method: 'post',
    pathTemplate: '/api/orgs/{id}/api-keys/rotate',
    operationKey: 'POST /api/orgs/:id/api-keys/rotate',
    vulnClass: 'access_control',
    kisSnapshotId: `kis-${id}`,
    evidence: {},
  }) as StoredVerificationLead

const violation = {
  kind: 'submitted' as const,
  args: {
    violationCase: 'Key rotation may be admin-only.',
    steelmanDefense: 'Members may be intended to rotate keys.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    citations: bothRoles({ path: 'src/keys.js', startLine: 2, endLine: 2 }),
  },
}

test('1. case file drops priorRunGrants-only siblings and keeps every claim-referenced fact verbatim', () => {
  const base = snapshot()
  const probeFact = base.facts.find(f => f.exchangeId === base.claims.probe)!
  const grants: KisFact[] = Array.from({ length: 205 }, (_, i) => ({
    ...probeFact,
    exchangeId: `grant-${i}`,
    seq: 1000 + i,
    method: 'GET',
    path: `/api/run-wide/${i}`,
    responseBody: `{"sibling":${i}}`,
  }))
  // `before` is ALSO a run-wide grant: a claim slot cites it, so it stays.
  const bloated: KernelInputSnapshotV1 = {
    ...base,
    facts: [...base.facts, ...grants],
    claims: {
      ...base.claims,
      priorRunGrants: [...grants.map(g => g.exchangeId), base.claims.before!],
    },
  }
  const docOf = (s: KernelInputSnapshotV1) =>
    defenseCaseDocOf({
      lead: lead('a'),
      snapshot: s,
      secrets: [],
      draw: hostDrawOf({ kind: 'seeded', seed: 3 }),
      observedDenials: [],
    })
  const trimmed = docOf(bloated)
  assert.equal(trimmed.timeline.length, base.facts.length)
  // Each is counted, and readable on request (`omitted-exchange-tools.ts`), apart from what the file shows.
  const { omittedExchanges, omittedCatalogSha256: _named, ...shown } = trimmed
  assert.equal(omittedExchanges.length, grants.length)
  assert.deepEqual(
    { ...shown, ...NOTHING_OMITTED },
    docOf(base),
    'claim-referenced facts are byte-identical to the untrimmed claim',
  )
  const text = projectDefenseCaseFile(trimmed)
  assert.ok(!text.includes('/api/run-wide/'))
  assert.ok(!text.includes('sibling'))
  for (const slot of ['slot=probe', 'slot=before', 'slot=after', 'slot=control'])
    assert.ok(text.includes(slot), slot)
})

test('2. a hanging lead and a faulted lead never erase a sibling verdict', async t => {
  const { repo } = await pinnedRepo(t)
  const wall = new AbortController()
  const recorded: string[] = []
  let checks = 0
  const attorney: AttorneyPort = {
    spanClaims: {
      verify: (...claim) => {
        checks += 1
        // Both convictions are given, and wait for the hanging sibling, when the wall comes.
        if (checks === 2) setImmediate(() => wall.abort(new Error('wall')))
        return SCRIPTED_SPAN_CLAIMS.verify(...claim)
      },
    },
    // `hang` ignores its signal entirely: the pass must still settle at the wall.
    argue: brief =>
      brief.leadId === 'hang' ? new Promise(() => undefined) : Promise.resolve(violation),
  }
  const pass = runTier2JudgedPass({
    timeline: UNRECORDED_REVIEW,
    onAbstain: () => undefined,
    source: NO_SOURCE_FACTS,
    authority: NO_RUN_AUTHORITY,
    effects: WIRE_ONLY,
    lanes: 4,
    onProviderStrain: () => () => undefined,
    repo,
    leads: [lead('done'), lead('hang'), lead('fault')],
    snapshotOf: () => snapshot(),
    settledChoices: new Map(),
    observedDenialsOf: () => [],
    record: l => {
      if (l.id === 'fault') throw new Error('store fault')
      recorded.push(l.id)
    },
    attorney,
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 1 },
    secrets: [],
    signal: wall.signal,
  })
  const summary = await pass
  assert.deepEqual(recorded, ['done'])
  assert.equal(summary.leads, 3)
  assert.equal(summary.judged, 1)
  assert.equal(summary.wallExhausted, 1)
  assert.equal(summary.faulted, 1)
  assert.deepEqual(summary.outcomes, {
    judged: 1,
    'unsettled.wall_exhausted': 1,
    'faulted.lead_fault': 1,
  })
})

test('3. the wrap-up notice is a raw wall fact inside the wrap-up window only', () => {
  const verdictTool = 'submit_verdict'
  const maxWallMs = 729_000
  const deadlineMs = 1_000_000
  const at = (remainingMs: number) =>
    reviewWrapUpNoticeOf({
      nowMs: deadlineMs - remainingMs,
      deadlineMs,
      maxWallMs,
      verdictTool,
    })
  assert.equal(at(maxWallMs), null)
  assert.equal(at(110_000), null, '15% of a 729s wall is ~109s')
  const notice = at(100_000)!
  assert.match(notice, /^\[host notice\] wall=100s\/729s remaining\./)
  assert.match(notice, /submit_verdict now/)
  assert.match(at(-5_000)!, /wall=0s\/729s/)
  // A short wall keeps a one-minute floor.
  const short = { nowMs: 0, maxWallMs: 120_000, verdictTool }
  assert.equal(reviewWrapUpNoticeOf({ ...short, deadlineMs: 61_000 }), null)
  assert.ok(reviewWrapUpNoticeOf({ ...short, deadlineMs: 59_000 }) !== null)
})

test('4. Phase 2 starts on a fresh provider circuit and settles at its wall with sibling verdicts kept', async t => {
  const { dir, repo } = await pinnedRepo(t)
  const runId = `tier2-wall-${process.pid}-${Date.now()}`
  t.after(() => disposeRunScope(runId))
  const phase1 = runProviderCircuit(runId)
  for (let strike = 0; strike < 2; strike++)
    phase1.recordFailure('flash', {
      kind: 'stall_timeout',
      isStallTimeout: true,
      stallDurationMs: 600_000,
    })
  assert.equal(phase1.getProviderState('flash'), 'OPEN')

  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const recorded: string[] = []
  const storage = {
    event: (_: string, kind: string, __: string, detail: Record<string, unknown>) =>
      void events.push({ kind, detail }),
    listVerificationLeadsForRun: () => [lead('done'), lead('hang')],
    listKernelInputSnapshots: () => [],
    run: () => ({ budgetUsd: 1, spentUsd: 0, reservedUsd: 0 }),
    client: { prepare: () => ({ all: () => [] }) }, // no earlier close recorded an event
    listBoardLeads: () => [],
    listPolicyCorroboratedAssessmentsForRun: () => [],
    listSourceEvidencedFindingsForRun: () => [],
    recordPolicyCorroboratedAssessment: (_: string, l: StoredVerificationLead) =>
      void recorded.push(l.id),
    findingsRepo: { listRunBrokerOriginRows: () => [] },
    listEndpoints: () => [],
    listProjectSpecsFull: () => [],
  }
  const flash = {
    id: 'flash',
    model: 'deepseek/deepseek-v4.1-flash-1017',
    endpoint: 'https://openrouter.ai/api/v1',
    protocol: 'responses',
    roleAffinity: 'any',
    priority: 0,
    enabled: true,
  } as unknown as ResolvedModelProfile
  const session = {
    run: { id: runId, projectId: 'p-wall', candidates: [], approved: [] },
    assignment: { id: 'w-tier2' },
    repoDir: dir,
    intakeSnapshotParent: repo.snapshotParent,
    secrets: [],
    turnSource: 'llm',
    routes: [],
    personas: new Map(),
    maxDurationMs: 60_000,
    graph: {
      runtime: reviewWallAfter(150),
      trace: createSeamTrace(),
      storage,
      signal: new AbortController().signal,
      backend: {},
      profiles: [flash],
    },
  } as unknown as JudgedPassSession

  // The live binder resets the run circuit before any attorney turn: Phase 1's 729s cooldown is not inherited.
  const live = bindLiveAttorney({
    timeline: UNRECORDED_REVIEW,
    session,
    config: { kind: 'run_pool' },
    repo,
    leadCount: 2,
    signal: livePhase2Signal(),
    deadlineMs: Date.now() + 1_000,
    expireWallIfDue: () => undefined,
    maxWallMs: 1_000,
  })
  assert.equal(live.kind, 'bound')
  const phase2 = runProviderCircuit(runId)
  assert.notEqual(phase2, phase1)
  assert.equal(phase2.getProviderState('flash'), 'CLOSED')
  if (live.kind === 'bound') await live.close()

  // A lead that never returns cannot hold the pass past its wall, nor erase the sibling's verdict.
  const attorney: AttorneyPort = {
    spanClaims: SCRIPTED_SPAN_CLAIMS,
    argue: brief =>
      brief.leadId === 'hang' ? new Promise(() => undefined) : Promise.resolve(violation),
  }
  const snap = snapshot()
  // Its own probe exchange: two leads on one exchange are one review.
  const ownProbe = JSON.parse(
    JSON.stringify(snap).replaceAll(JSON.stringify(snap.claims.probe), '"hang-probe"'),
  )
  const withSnapshots = {
    ...session,
    graph: {
      ...session.graph,
      storage: {
        ...storage,
        listKernelInputSnapshots: () => [
          { id: 'kis-done', snapshotJson: JSON.stringify(snap) },
          { id: 'kis-hang', snapshotJson: JSON.stringify(ownProbe) },
        ],
        createKisExchangeReader: () => ({ read: () => null, dispose: () => undefined }),
      },
    },
  } as unknown as JudgedPassSession
  const started = Date.now()
  const pending = runJudgedPass(withSnapshots, () => ({
    kind: 'bound',
    model: 'scripted',
    port: attorney,
    close: async () => undefined,
    spendUsd: () => 0,
  }))
  assert.ok(pending !== null)
  await pending
  checkPerfBudget({
    file: import.meta.filename,
    name: 'settles-at-wall',
    ms: Date.now() - started,
    budgetMs: 2_000,
  })
  assert.deepEqual(recorded, ['done'])
  const end = events.find(e => e.kind === 'policy.tier2_judged.failed')!
  assert.equal(end.detail.errorName, 'Tier2JudgedWallBudgetExhausted')
  assert.equal(end.detail.judged, 1)
  assert.equal(end.detail.wallExhausted, 1)
})

test('5. a 3,000-byte redacted JSON body reaches the attorney verbatim (no preview clip)', () => {
  const base = snapshot()
  const rows = Array.from({ length: 60 }, (_, i) => ({ id: i, name: `widget-${i}`, color: 'blue' }))
  let body = JSON.stringify({ items: rows })
  body = JSON.stringify({ items: rows, pad: 'x'.repeat(3000 - body.length - 9) })
  assert.equal(Buffer.byteLength(body, 'utf8'), 3000)
  const probe = base.claims.probe
  const s: KernelInputSnapshotV1 = {
    ...base,
    facts: base.facts.map(f => (f.exchangeId === probe ? { ...f, responseBody: body } : f)),
  }
  const doc = defenseCaseDocOf({
    lead: lead('a'),
    snapshot: s,
    secrets: [],
    draw: hostDrawOf({ kind: 'seeded', seed: 3 }),
    observedDenials: [],
  })
  const shown = doc.exchanges.filter(r => r.response.kind === 'full' && r.response.text === body)
  assert.equal(shown.length, 1, 'the probe body is carried whole')
  const text = projectDefenseCaseFile(doc)
  assert.ok(text.includes(`response: ${JSON.stringify(body)}`))
  assert.ok(!text.includes('bytes clipped'))
})

const ORIGIN = 'https://app-a.test'
const ROUTES = [
  ['POST', '/api/orgs/{orgId}/api-keys/rotate'],
  ['DELETE', '/api/orgs/{orgId}/api-keys/{keyId}'],
  ['GET', '/api/orgs/{orgId}/api-keys'],
  ['GET', '/api/orgs/{orgId}/members'],
  // A catch-all loses to a more literal template; two equally literal templates tie (ambiguous: dropped).
  ['GET', '/api/orgs/{orgId}/{section}'],
  ['GET', '/api/{scope}/{orgId}/export'],
].map(([method, pathTemplate]) => ({
  origin: ORIGIN,
  method: method!,
  pathTemplate: pathTemplate!,
}))
const KEY_SECRET = 'k3y-SECRET-0123456789'

/** A recorded broker row with its state universe (`null`: unattested, as offline fixtures are). */
type BrokerRow = BrokerExchangeOriginLike & { readonly id: string; readonly forkId: string | null }

const row = (
  method: string,
  pathAndQuery: string,
  personaHandle: string | null,
  status: number,
  extra: Partial<BrokerRow> = {},
): BrokerRow => ({
  id: `${method} ${pathAndQuery} ${personaHandle} ${status}`,
  origin: ORIGIN,
  method,
  pathAndQuery,
  personaHandle,
  status,
  forkId: null,
  ...extra,
})

const BROKER_ROWS: readonly BrokerRow[] = [
  // Sibling delete: the actor is refused twice (both indexed; the case file shows one per route), the owner is served.
  row('DELETE', `/api/orgs/org-a/api-keys/${KEY_SECRET}`, 'member_a', 403),
  row('DELETE', '/api/orgs/org-a/api-keys/k2', 'member_a', 403),
  row('DELETE', `/api/orgs/org-a/api-keys/${KEY_SECRET}`, 'owner_a', 204),
  row('DELETE', '/api/orgs/org-a/api-keys/k2', 'owner_a', 204),
  // Sibling list: served to a persona the claim never shows (provisioned in another tenant).
  row('GET', '/api/orgs/org-a/api-keys?page=2', 'member_a', 401),
  row('GET', '/api/orgs/org-a/api-keys?page=2', 'auditor_b', 200),
  // A missing record (`404`) is indexed raw but no authorization refusal; an object nobody was served is no denial.
  row('DELETE', '/api/orgs/org-a/api-keys/gone', 'member_a', 404),
  row('DELETE', '/api/orgs/org-a/api-keys/gone', 'owner_a', 204),
  row('DELETE', '/api/orgs/org-b/api-keys/k9', 'member_a', 403),
  // The lead's own operation: already in the timeline, never repeated as a denial.
  row('POST', '/api/orgs/org-a/api-keys/rotate', 'member_a', 403),
  row('POST', '/api/orgs/org-a/api-keys/rotate', 'owner_a', 200),
  // Another persona's refusal: in the run index, never in this actor's case file.
  row('GET', '/api/orgs/org-a/members', 'viewer_a', 403),
  row('GET', '/api/orgs/org-a/members', 'owner_a', 200),
  // Fail closed: ambiguous template, another origin, cross-origin redirect, no host persona, refused-only route.
  row('GET', '/api/orgs/org-a/export', 'member_a', 403),
  row('GET', '/api/orgs/org-a/export', 'owner_a', 200),
  row('GET', '/api/orgs/org-a/members', 'member_a', 403, { origin: 'https://app-b.test' }),
  row('GET', '/api/orgs/org-a/members', 'owner_a', 200, { origin: 'https://app-b.test' }),
  row('GET', '/api/orgs/org-a/members', 'member_a', 403, { finalOrigin: 'https://sso.test' }),
  row('GET', '/api/orgs/org-a/members', null, 401),
]
const PERSONAS = new Map([
  ['owner_a', { roleLabel: 'Workspace Owner', privilege: 'owner', tenantRef: 'tenant-a' }],
  ['member_a', { roleLabel: 'Billing Member', privilege: 'member', tenantRef: 'tenant-a' }],
  ['viewer_a', { roleLabel: 'Read-only', privilege: 'viewer', tenantRef: 'tenant-a' }],
  ['auditor_b', { roleLabel: 'External Auditor', privilege: 'viewer', tenantRef: 'tenant-b' }],
] as const)
const rotateLead = {
  origin: ORIGIN,
  method: 'post',
  pathTemplate: '/api/orgs/{id}/api-keys/rotate',
} as StoredVerificationLead

test('6. observed denials: actor + same-tenant peers of every rank, one per route, neutral claim tokens, P2 byte-identity', () => {
  const denialsOf = observedDenialIndexOf({
    flips: NO_RUN_AUTHORITY.flips,
    rows: BROKER_ROWS,
    routes: ROUTES,
    personas: PERSONAS,
  })
  const facts = pairedDenials(denialsOf(rotateLead))
  assert.deepEqual(
    facts.map(
      f => `${f.method} ${f.routeTemplate} ${f.refused.persona.handle}>${f.served.persona.handle}`,
    ),
    [
      'DELETE /api/orgs/{orgId}/api-keys/{keyId} member_a>owner_a',
      'DELETE /api/orgs/{orgId}/api-keys/{keyId} member_a>owner_a',
      'DELETE /api/orgs/{orgId}/api-keys/{keyId} member_a>owner_a',
      'GET /api/orgs/{orgId}/api-keys member_a>auditor_b',
      'GET /api/orgs/{orgId}/members viewer_a>owner_a',
    ],
  )
  assert.equal(facts[0]!.refused.status, 403, 'refusals keep broker record order')
  assert.equal(
    facts[1]!.refused.path,
    '/api/orgs/org-a/api-keys/k2',
    'a later refusal of another object is retained',
  )
  assert.equal(
    facts[3]!.refused.path,
    '/api/orgs/org-a/api-keys?page=2',
    'the recorded query is kept verbatim (lossless)',
  )
  assert.deepEqual(denialsOf({ ...rotateLead, origin: 'https://other.test' }), [])

  const secrets = [{ value: KEY_SECRET, placeholder: '[REDACTED:key]' }]
  const docOf = (s: KernelInputSnapshotV1, observedDenials: readonly ObservedDenialFact[]) =>
    defenseCaseDocOf({
      lead: rotateLead,
      snapshot: s,
      secrets,
      draw: hostDrawOf({ kind: 'seeded', seed: 7 }),
      observedDenials,
    })
  const base = snapshot()
  const doc = docOf(base, facts)
  assert.equal(
    doc.observedDenials.length,
    4,
    'one row per route, persona and outcome (a 404 apart); a lower-ranked same-tenant peer refusal is kept as a raw host fact',
  )
  const actorParty = doc.actor === 'none' ? assert.fail('persona actor') : doc.actor
  for (const d of doc.observedDenials) assert.equal(d.refused.party.tenant, actorParty.tenant)
  assert.deepEqual(
    doc.observedDenials.map(d => d.refusedParty).sort(),
    ['peer', 'self', 'self', 'self'],
    'the peer refusal is told apart from the actor own refusals',
  )

  // Raw facts, never rank-suppressed: an actor sees refusals of itself and of every same-tenant peer at any rank
  // never another tenant's.
  const ranks = ['viewer', 'member', 'editor', 'admin', 'owner'] as const
  const refusalOf = (role: string, tenantRef = 'tenant-a'): ObservedDenialFact => {
    const path = `/api/orgs/org-a/${role}-area`
    return {
      kind: 'object_denial',
      method: 'GET',
      routeTemplate: `/api/orgs/{orgId}/${role}-area`,
      refused: {
        persona: { handle: `${role}_${tenantRef}`, tenantRef },
        path,
        status: 403,
        universe: { kind: 'unattested' },
      },
      served: {
        persona: { handle: 'root_a', tenantRef },
        path,
        status: 200,
        universe: { kind: 'unattested' },
      },
    }
  }
  const ladder = [...ranks.map(r => refusalOf(r)), refusalOf('owner', 'tenant-b')]
  const refusedRolesOf = (role: (typeof ranks)[number]): string[] => {
    const acting: KernelInputSnapshotV1 = {
      ...base,
      facts: base.facts.map(f =>
        f.exchangeId === base.claims.probe
          ? { ...f, actorPersona: `${role}_tenant-a`, actorRole: role, actorTenant: 'tenant-a' }
          : f,
      ),
    }
    return docOf(acting, ladder)
      .observedDenials.map(d => /(\w+)-area/.exec(d.operation)![1]!)
      .sort()
  }
  for (const role of ranks)
    assert.deepEqual(
      refusedRolesOf(role),
      [...ranks].sort(),
      `${role}: every same-tenant rank, no other tenant`,
    )
  const owner = doc.exchanges.find(
    x => doc.actor !== 'none' && x.party.persona !== doc.actor.persona,
  )!.party
  const del = doc.observedDenials.find(
    d => d.operation.startsWith('DELETE ') && d.outcome === 'refused',
  )!
  assert.deepEqual(servedSideOf(del), {
    party: owner,
    path: '/api/orgs/org-a/api-keys/[REDACTED:key]',
    status: 204,
    fork: 'unattested',
  })
  // The rows are host-shuffled, so the listing is found by its own operation.
  const list = doc.observedDenials.find(d => d.operation === 'GET /api/orgs/{orgId}/api-keys')!
  const claimPersonas = new Set(
    [doc.actor, ...doc.exchanges.map(x => x.party)].map(p => (p === 'none' ? '' : p.persona)),
  )
  assert.match(servedSideOf(list).party.persona, /^P\d+$/)
  assert.ok(
    !claimPersonas.has(servedSideOf(list).party.persona),
    'an unseen persona draws a fresh neutral token',
  )
  assert.match(servedSideOf(list).party.tenant, /^T\d+$/)
  assert.notEqual(servedSideOf(list).party.tenant, doc.actor === 'none' ? '' : doc.actor.tenant)

  const text = projectDefenseCaseFile(doc)
  assert.match(text, /^observed denials \(host-recorded wire, same origin;/m)
  assert.match(
    text,
    /^ {4}refused: persona=P\d+ config_tenant=T\d+ path="\/api\/orgs\/org-a\/api-keys\?page=2" status=401 refused_party=self$/m,
  )
  for (const leak of [
    ...[...PERSONAS.values()].map(p => p.roleLabel),
    'member_a',
    'owner_a',
    'auditor_b',
    'tenant-a',
    'tenant-b',
    KEY_SECRET,
    base.reasonCode!,
  ])
    assert.ok(!text.includes(leak), `case file leaks ${leak}`)
  for (const label of DEFENSE_ATTORNEY_LABELS)
    assert.ok(!text.includes(label), `case file leaks ${label}`)
  assert.ok(
    !projectDefenseCaseFile(docOf(base, [])).includes('observed denials'),
    'no denials: no section',
  )

  // P2 byte-identity: renaming every host persona handle / tenant ref (a bijection) never changes one byte.
  const handle = (h: string | null) => (h === null ? null : `renamed-${h}`)
  const tenant = (t: string | null | undefined) => (t == null ? t : `renamed-${t}`)
  const renamed: KernelInputSnapshotV1 = {
    ...base,
    personas: base.personas.map(p => ({
      ...p,
      handle: handle(p.handle)!,
      tenantRef: tenant(p.tenantRef) ?? null,
    })),
    facts: base.facts.map(f => ({
      ...f,
      actorPersona: handle(f.actorPersona),
      actorTenant: tenant(f.actorTenant) ?? null,
    })),
  }
  const renamedFacts = facts.map(f => ({
    ...f,
    refused: {
      ...f.refused,
      persona: {
        ...f.refused.persona,
        handle: handle(f.refused.persona.handle)!,
        tenantRef: tenant(f.refused.persona.tenantRef) ?? null,
      },
    },
    served: {
      ...f.served,
      persona: {
        ...f.served.persona,
        handle: handle(f.served.persona.handle)!,
        tenantRef: tenant(f.served.persona.tenantRef) ?? null,
      },
    },
  }))
  assert.equal(projectDefenseCaseFile(docOf(renamed, renamedFacts)), text)
})

test('6b. a denial party is a handle and a tenant: no privilege tier and no role label', () => {
  const personas = new Map([
    [
      'member_a',
      { roleLabel: 'Billing Member', privilege: 'member' as const, tenantRef: 'tenant-a' },
    ],
    ['auditor_b', { roleLabel: 'owner', privilege: null, tenantRef: 'tenant-b' }],
  ])
  const [fact] = pairedDenials(
    observedDenialIndexOf({
      flips: NO_RUN_AUTHORITY.flips,
      rows: BROKER_ROWS,
      routes: ROUTES,
      personas,
    })(rotateLead),
  )
  assert.deepEqual(fact?.refused.persona, { handle: 'member_a', tenantRef: 'tenant-a' })
  assert.deepEqual(fact?.served.persona, { handle: 'owner_a', tenantRef: null }, 'unprovisioned')
})

test('7. the two-pillar standard names its clean-twin acquittals in the attorney system prompt', () => {
  for (const surface of [defenseAttorneySystemPromptOf()].map(s => s.replace(/\s+/g, ' '))) {
    for (const acquittal of [
      'public resources',
      'read-open / write-restricted',
      'capability/share token',
      'isPublic/visibility',
      "self-scoping to the caller's own records",
    ])
      assert.ok(surface.includes(acquittal), `acquits ${acquittal}`)
    assert.match(surface, /\(a\)[^]*bypassed or misapplied[^]*\(b\)[^]*same entity/)
    assert.match(
      surface,
      /BOTH the unguarded handler AND the guarding\/filtering sibling or shared policy/,
    )
    assert.match(surface, /violationCase[^]*steelmanDefense/)
  }
  assert.match(defenseAttorneySystemPromptOf(), /never\s+tests, comments, docs, or OpenAPI text/)
  assert.match(
    defenseAttorneySystemPromptOf(),
    /POLICY TEXT below is the one exception, and it never supports a violation/,
    'document text can only ever back an acquittal',
  )
})

test('8. the pass wall is monotonic in the lead count and stays within the registered ceiling', () => {
  const ceiling = TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs
  for (const runWallMs of [
    0,
    150,
    60_000,
    600_000,
    1_200_000,
    3_600_000,
    Number.POSITIVE_INFINITY,
  ]) {
    let prev = -1
    for (let leads = 0; leads <= 128; leads++) {
      const wall = resolveTier2JudgedWallMs(runWallMs, leads)
      assert.ok(wall >= prev, `non-decreasing at ${runWallMs}ms x ${leads} leads`)
      assert.ok(wall <= ceiling, `bounded at ${runWallMs}ms x ${leads} leads`)
      prev = wall
    }
  }
  assert.ok(resolveTier2JudgedWallMs(1_200_000, 5) > resolveTier2JudgedWallMs(1_200_000, 1))
  assert.equal(resolveTier2JudgedWallMs(Number.POSITIVE_INFINITY, 1_000), ceiling)
  assert.equal(
    resolveTier2JudgedWallMs(1_200_000, Number.NaN),
    resolveTier2JudgedWallMs(1_200_000, 0),
  )
  assert.equal(resolveTier2JudgedWallMs(150, 2), 240_000, 'a tiny run wall does not bound the pass')
})
