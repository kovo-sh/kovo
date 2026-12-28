/**
 * Rung-1 (<5s, no network, no LLM): the post-loop review spends its conversations on host-sealed live effects alone.
 *   1. a sealed live effect is argued and settles the same (`judged`, acquitted or unsettled) whatever stands beside it;
 *   2. a served-only sibling and every board post on the operation are excluded at `$0`, whatever their class or order;
 *   3. a run that left board posts alone skips the pass: no wall, no reviewer.
 * The runner, intake, storage, git intake and span checks are the real ones; only the model behind `AttorneyPort` is
 * scripted.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { LEGACY_ALTERNATE_WITNESSES_KEY } from '../src/lead.ts'
import { brandPhase2AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { servedOnlyCapsule } from '../scripts/lib/g4-source-only.mts'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { startPostLoopReview } from '../src/server/orchestration/run-session-close.ts'
import { startTier2JudgedPass } from '../src/server/orchestration/run-session-judged.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import {
  runTier2JudgedPass,
  type AttorneyPort,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { BoardLeadPost } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  factScopeOf,
  reviewedContractOf,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { evidenceOf } from './helpers/lead-witness.ts'

const VIOLATED = 'EXPLICIT_RESTRICTION_VIOLATED'
const OPEN = 'INTENTIONALLY_OPEN_OR_UNSPECIFIED'
const UNSETTLED = 'INSUFFICIENT_EVIDENCE'

type Cite = { readonly path: string; readonly startLine: number; readonly endLine: number }

/** The submitted verdict: the restriction facts apply to an access-control review only. */
const verdictArgs = (label: string, scope: string, cites: readonly Cite[]) => {
  const ac = scope === 'access_control'
  return {
    violationCase: 'The handler runs with no check.',
    steelmanDefense: 'A router could check first.',
    platformGlobalAuthority: ac ? 'none' : 'not_applicable',
    executedBranchData: ac ? 'tenant_private_or_state_change' : 'not_applicable',
    executedBranchPolicy: ac ? 'restricted_or_bypassed' : 'not_applicable',
    restrictionBasis: ac ? 'same_entity_read_restricted' : 'not_applicable',
    requirementBasis: 'executable_production_code',
    label,
    citations: cites.flatMap(c =>
      ['unguarded_path', 'restriction'].map(role => ({
        path: c.path,
        startLine: c.startLine,
        endLine: c.endLine,
        role,
      })),
    ),
  }
}
const CONSISTENT: AttorneyPort['spanClaims'] = {
  verify: async () => ({ kind: 'consistent' }),
}

/** One sealed access-control effect answered `label`, beside a source-only kernel reject of `siblingClass`. */
async function siblingRun(
  t: TestContext,
  label: string,
  siblingClass: string,
  boardLeads: readonly BoardLeadPost[] = [],
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-contract-dedup-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const item = loadG4Cases().find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')!
  const live = g4SnapshotOf(item)
  const [wire] = selectWireLeads({ rows: [{ id: item.id, snapshot: live }], confirmed: [] }).leads
  const sealed = storedLeadOf('contract-dedup', wire!)
  const sibling = {
    ...sealed,
    id: 'sibling',
    vulnClass: siblingClass,
    kisSnapshotId: 'served-only',
  }
  const route = `${sealed.method} ${sealed.pathTemplate}`
  const argued: string[] = []
  const summary = await runTier2JudgedPass({
    timeline: UNRECORDED_REVIEW,
    onAbstain: () => undefined,
    repo: await stageAppRepo(item.app, dir),
    leads: [sibling, sealed],
    snapshotOf: (_, w) =>
      w.kind === 'sealed' && w.kisSnapshotId === 'served-only' ? servedOnlyCapsule(live) : live,
    settledChoices: new Map(),
    observedDenialsOf: () => [],
    source: { ...NO_SOURCE_FACTS, boardLeads: boardLeads.map(p => ({ ...p, route })) },
    attorney: {
      argue: async brief => {
        argued.push(brief.leadId === sealed.id ? 'sealed' : brief.leadId)
        await new Promise(resolve => setImmediate(resolve))
        const answer = brief.leadId === sealed.id ? label : VIOLATED
        return { kind: 'submitted', args: verdictArgs(answer, brief.scope, item.truthCitations) }
      },
      spanClaims: CONSISTENT,
    },
    authority: NO_RUN_AUTHORITY,
    effects: WIRE_ONLY,
    record: () => undefined,
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 1 },
    secrets: [],
    lanes: 4,
    onProviderStrain: () => () => undefined,
    signal: new AbortController().signal,
  })
  return { argued, outcomes: summary.outcomes }
}

const post = (id: string, oracle: string | null): BoardLeadPost => ({
  ...{ id, area: 'src', route: null, origin: null, routePath: null, oracle, text: `claim ${id}` },
})

/** How the sealed review of each label settles, and its conversations: a cited `UNSETTLED` alone earns a second. */
const SETTLED = [
  [VIOLATED, 'judged', ['sealed']],
  [OPEN, 'abstain.label_intentionally_open', ['sealed']],
  [UNSETTLED, 'abstain.label_insufficient_evidence', ['sealed', 'sealed']],
] as const

test('a served-only sibling is never argued, whatever its class and whatever the live effect settled', async t => {
  for (const siblingClass of ['bola', 'intra_tenant_rbac', 'query_differential', 'csrf'])
    for (const [label, key, argued] of SETTLED)
      assert.deepEqual(
        await siblingRun(t, label, siblingClass),
        {
          argued,
          outcomes: { [key]: 1, 'source_excluded.unwitnessed_source_only': 1 },
        },
        `${siblingClass} ${label}`,
      )
})

test('board posts beside a live effect are excluded one by one, whichever comes first', async t => {
  const posts = [
    post('tenant', 'auth_bypass'),
    post('role', 'intra_tenant_rbac'),
    post('render', 'xss_stored'),
    post('untagged', null),
  ]
  for (const board of [posts, posts.toReversed()])
    for (const [label, key, argued] of SETTLED)
      assert.deepEqual(await siblingRun(t, label, 'bola', board), {
        argued,
        outcomes: { [key]: 1, 'source_excluded.unwitnessed_source_only': 5 },
      })
})

test('a lead is argued on the live witness it has, own or alternate, and on none that was only served', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-alternate-witness-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const item = loadG4Cases().find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')!
  const live = g4SnapshotOf(item)
  const [wire] = selectWireLeads({ rows: [{ id: item.id, snapshot: live }], confirmed: [] }).leads
  const served = servedOnlyCapsule(live)
  const refused = { ...served, facts: served.facts.map(f => ({ ...f, status: 409 })) }
  const stored = storedLeadOf('alternate-witness', wire!)
  const run = async (snapshots: Readonly<Record<string, typeof served>>) => {
    const [own, ...alternates] = Object.keys(snapshots)
    const argued: string[] = []
    const judged: string[] = []
    const summary = await runTier2JudgedPass({
      timeline: UNRECORDED_REVIEW,
      onAbstain: () => undefined,
      repo: await stageAppRepo(item.app, mkdtempSync(join(dir, 'app-'))),
      leads: [
        {
          ...stored,
          admitClass: 'premise_gap',
          kisSnapshotId: own!,
          evidence: { [LEGACY_ALTERNATE_WITNESSES_KEY]: alternates },
        },
      ],
      snapshotOf: (_, w) => (w.kind === 'sealed' ? (snapshots[w.kisSnapshotId] ?? null) : null),
      settledChoices: new Map(),
      observedDenialsOf: () => [],
      source: NO_SOURCE_FACTS,
      attorney: {
        argue: async brief => {
          argued.push(brief.leadId)
          return {
            kind: 'submitted',
            args: verdictArgs(VIOLATED, brief.scope, item.truthCitations),
          }
        },
        spanClaims: CONSISTENT,
      },
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      record: lead => void judged.push(lead.id),
      liveness: LEXICAL_SPAN_LIVENESS,
      random: { kind: 'seeded', seed: 1 },
      secrets: [],
      lanes: 1,
      onProviderStrain: () => () => undefined,
      signal: new AbortController().signal,
    })
    return { argued, judged, outcomes: summary.outcomes }
  }
  const excluded = {
    ...{ argued: [], judged: [] },
    outcomes: { 'source_excluded.unwitnessed_source_only': 1 },
  }
  assert.deepEqual(await run({ 'kis-refused': refused, 'kis-served': served }), excluded)
  assert.deepEqual(await run({ 'kis-served': served, 'kis-refused': refused }), excluded)
  // TP twin: a live effect beside either one is argued, in any order.
  for (const other of [refused, served])
    for (const snapshots of [
      { 'kis-other': other, 'kis-live': live },
      { 'kis-live': live, 'kis-other': other },
    ])
      assert.deepEqual(await run(snapshots), {
        ...{ argued: [stored.id], judged: [stored.id], outcomes: { judged: 1 } },
      })
  // Clean twin: no witness was served, so the lead is refused.
  assert.deepEqual(await run({ 'kis-refused': refused, 'kis-refused-2': refused }), {
    ...{ argued: [], judged: [], outcomes: { 'abstain.probe_not_served': 1 } },
  })
})

test('the contract key folds access control only', () => {
  for (const c of [
    ...['bola', 'intra_tenant_rbac', 'bfla', 'unspecified', 'authz', 'explore_unproved'],
    ...['info_disclosure', 'auth_bypass'],
  ])
    assert.equal(reviewedContractOf(c), 'access_control', c)
  for (const c of ['query_differential', 'xss_stored', 'ssrf', 'mass_assignment', 'csrf']) {
    assert.equal(factScopeOf(c), 'not_access_control', c)
    assert.notEqual(reviewedContractOf(c), 'access_control', c)
  }
  assert.equal(reviewedContractOf('sqli_boolean'), reviewedContractOf('query_differential'))
})

test('a run that left a board lead alone skips the pass: no conversation, no reviewer, no wall', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-contract-routes-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const broker = new RequestBroker({ transport: async () => assert.fail('no network') })
  t.after(async () => {
    await broker.closeTransport()
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const repo = join(projectReposDir(storage.directory, storage.run(runId).projectId), 'acme', 'app')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src/docs.js'), 'export const read = (req, db) => db.get(req.id)\n')
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repo, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      { stdio: 'ignore' },
    )
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  storage.updateRun(runId, { status: 'running', phase: 'investigation' })
  const graph = composeRun(
    {
      storage,
      broker,
      backend: stubWorkerBackend(),
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
  bindSwarmLeadPersistence(
    storage,
    storage.run(runId),
    session.secrets,
  )({
    source: 'board_lead',
    boardSeq: 1,
    attachedFrom: null,
    workerId: 'w1',
    area: 'src',
    targetArea: null,
    mode: 'child',
    route: 'GET /api/docs/{id}',
    origin: null,
    routePath: null,
    oracle: 'bola',
    text: 'The read has no owner check.',
  })
  const review = startPostLoopReview(
    session,
    {
      timeline: UNRECORDED_REVIEW,
      leadSet: { kind: 'reconciled', leads: storage.listVerificationLeadsForRun(runId) },
      evidence: evidenceOf(session.graph, session.run.id),
    },
    (s, plan, intake, wall) =>
      startTier2JudgedPass(s, plan, intake, wall, () => assert.fail('no reviewer is bound')),
    brandPhase2AbortSignal(graph.signal),
    Promise.resolve(),
  )
  assert.equal(review, null)
  assert.equal(storage.listBoardLeads(runId).length, 1)
  const pass = storage.eventsAfter(runId, 0).filter(e => e.kind.startsWith('policy.tier2_judged.'))
  assert.deepEqual(
    pass.map(e => [e.kind, (e.detail as { reason: unknown }).reason]),
    [['policy.tier2_judged.skipped', 'no_open_leads']],
  )
  assert.equal(graph.trace.get('policy.review.candidates_argued'), 0)
})
