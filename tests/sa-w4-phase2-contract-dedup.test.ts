/**
 * Rung-1 (<5s, no network, no LLM): the post-loop review argues one operation once per CONTRACT.
 *   1. a sealed live effect that settled (`judged`, or acquitted `label_intentionally_open`) takes the source-only
 *      siblings of its own contract with it, and never one of another contract on the same operation;
 *   2. board posts on one operation are one case per contract and actors, carrying every claim: a cross-tenant claim, a
 *      same-tenant role claim and an untagged one are three cases, whichever comes first;
 *   3. a board lead takes its origin from the routes persisted DURING the run, not only the session-open ones.
 *   4. a board lead spelled without the origin's proved mount prefix names the operation the wire recorded under it, once the
 *      origin answered `404` for the bare spelling.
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
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { writeSurfaceCheckpoint } from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { deployedMountsOf } from '../src/server/verify/policy-corroboration/deployed-mount.ts'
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
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  coversOperation,
  selectUnifiedReviewCandidates,
  type BoardLeadPost,
  type SourceReviewFactsOfRun,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  factScopeOf,
  reviewedContractOf,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  g4OriginOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { evidenceOf, leadWitnessesOf } from './helpers/lead-witness.ts'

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
  const { argued, outcomes } = await deployedRun(t, label, siblingClass, boardLeads, {
    ...{ prefix: '', source: {}, postedAs: 'sealed_route' },
  })
  return { argued, outcomes }
}

/** {@link siblingRun} of an app served under `prefix`, beside the run facts `source` recorded of it. */
async function deployedRun(
  t: TestContext,
  label: string,
  siblingClass: string,
  boardLeads: readonly BoardLeadPost[],
  deployed: {
    readonly prefix: string
    readonly source: Partial<SourceReviewFactsOfRun>
    /** Whether the posts name the sealed lead's operation or the route each carries. */
    readonly postedAs: 'sealed_route' | 'own_route'
  },
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-contract-dedup-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const item = loadG4Cases().find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')!
  const recorded = g4SnapshotOf(item)
  const facts = recorded.facts.map(f => ({ ...f, path: `${deployed.prefix}${f.path}` }))
  const live = { ...recorded, facts }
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
    observedDenialsOf: () => [],
    source: {
      ...NO_SOURCE_FACTS,
      approvedOrigins: [g4OriginOf(item.app)],
      ...deployed.source,
      boardLeads:
        deployed.postedAs === 'own_route' ? boardLeads : boardLeads.map(p => ({ ...p, route })),
    },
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
  const acquitted = summary.abstentions.flatMap(a => a.acquittalKey ?? [])
  return { argued, outcomes: summary.outcomes, acquitted, operationKey: sealed.operationKey }
}

const post = (id: string, oracle: string | null, route = 'GET /api/docs/{id}'): BoardLeadPost => ({
  id,
  area: 'src',
  route,
  origin: null,
  routePath: null,
  oracle,
  text: `claim ${id}`,
})

test('F-10 A: a settled live effect takes its same-question siblings with it, convicted or acquitted', async t => {
  for (const siblingClass of ['bola', 'idor', 'cross_tenant_write']) {
    assert.deepEqual(await siblingRun(t, OPEN, siblingClass), {
      argued: ['sealed'],
      outcomes: {
        'abstain.label_intentionally_open': 1,
        'source_excluded.covered_by_live_effect': 1,
      },
    })
    assert.deepEqual(await siblingRun(t, VIOLATED, siblingClass), {
      argued: ['sealed'],
      outcomes: { judged: 1, 'source_excluded.already_corroborated': 1 },
    })
  }
  // The cross-tenant review settles nothing about a same-tenant role claim on the operation: it is still read.
  for (const siblingClass of ['intra_tenant_rbac', 'bfla']) {
    assert.deepEqual(await siblingRun(t, OPEN, siblingClass), {
      argued: ['sealed', 'sibling'],
      outcomes: { 'abstain.label_intentionally_open': 1, source_evidenced: 1 },
    })
    assert.deepEqual(await siblingRun(t, VIOLATED, siblingClass), {
      argued: ['sealed', 'sibling'],
      outcomes: { judged: 1, source_evidenced: 1 },
    })
  }
  // Control: a review that settled nothing is no acquittal, so the source is still read.
  assert.deepEqual(await siblingRun(t, UNSETTLED, 'bola'), {
    argued: ['sealed', 'sibling'],
    outcomes: { 'abstain.label_insufficient_evidence': 1, source_evidenced: 1 },
  })
})

test('a claim the sealed live effect does not answer is argued, whichever post comes first', async t => {
  const posts = [post('tenant', 'auth_bypass'), post('role', 'intra_tenant_rbac')]
  for (const board of [posts, posts.toReversed()]) {
    const { argued, outcomes } = await siblingRun(t, OPEN, 'bola', board)
    // The sealed cross-tenant acquittal settles its sibling and the post naming no actors, never the same-tenant role claim.
    assert.deepEqual(argued.toSorted(), ['role', 'sealed'])
    assert.deepEqual(outcomes, {
      'abstain.label_intentionally_open': 1,
      source_evidenced: 1,
      'source_excluded.covered_by_live_effect': 2,
    })
  }
  // Clean twin: every post answered by the sealed review opens nothing.
  const { argued } = await siblingRun(t, OPEN, 'bola', [
    post('a', 'auth_bypass'),
    post('b', 'bola'),
  ])
  assert.deepEqual(argued, ['sealed'])
})

test('the attorney pass reviews and stores the served alternate of a refused own witness', async t => {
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
    const recorded: (string | null)[] = []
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
      observedDenialsOf: () => [],
      source: {
        ...NO_SOURCE_FACTS,
        approvedOrigins: [g4OriginOf(item.app)],
        record: (_subject, verdict) =>
          void recorded.push(verdict.wireWitness?.kisSnapshotId ?? null),
      },
      attorney: {
        argue: async brief => ({
          kind: 'submitted',
          args: verdictArgs(VIOLATED, brief.scope, item.truthCitations),
        }),
        spanClaims: CONSISTENT,
      },
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      record: () => assert.fail('no live effect exists'),
      liveness: LEXICAL_SPAN_LIVENESS,
      random: { kind: 'seeded', seed: 1 },
      secrets: [],
      lanes: 1,
      onProviderStrain: () => () => undefined,
      signal: new AbortController().signal,
    })
    return { recorded, outcomes: summary.outcomes }
  }
  const reviewed = { recorded: ['kis-served'], outcomes: { source_evidenced: 1 } }
  assert.deepEqual(await run({ 'kis-refused': refused, 'kis-served': served }), reviewed)
  assert.deepEqual(await run({ 'kis-served': served, 'kis-refused': refused }), reviewed)
  // Clean twin: no witness was served, so nothing is argued.
  assert.deepEqual(await run({ 'kis-refused': refused, 'kis-refused-2': refused }), {
    recorded: [],
    outcomes: { 'abstain.probe_not_served': 1 },
  })
})

test('F-17: a sibling of another contract on the operation is argued whatever the live effect settled', async t => {
  const board = [post('render', 'xss_stored'), post('untagged', null)]
  for (const [label, key, untagged] of [
    [VIOLATED, 'judged', 'already_corroborated'],
    [OPEN, 'abstain.label_intentionally_open', 'covered_by_live_effect'],
  ] as const) {
    const { argued, outcomes } = await siblingRun(t, label, 'query_differential', board)
    assert.deepEqual(argued.toSorted(), ['render', 'sealed', 'sibling', 'untagged'])
    assert.deepEqual(outcomes, {
      [key]: 1,
      source_evidenced: 3,
      // The settled sealed review answered the untagged post as an access-control claim, never as a defect.
      [`source_excluded.${untagged}`]: 1,
    })
  }
})

test('an object-access verdict never hides a field-allowlist or request-origin claim on the operation', async t => {
  for (const [siblingClass, boardOracle] of [
    ['mass_assignment', 'csrf'],
    ['csrf', 'mass_assignment'],
    ['browser_csrf', 'mass-assignment'],
  ] as const)
    for (const [label, key, bola] of [
      [VIOLATED, 'judged', 'already_corroborated'],
      [OPEN, 'abstain.label_intentionally_open', 'covered_by_live_effect'],
    ] as const) {
      const board = [post('split', boardOracle), post('object', 'bola')]
      const { argued, outcomes } = await siblingRun(t, label, siblingClass, board)
      assert.deepEqual(argued.toSorted(), ['sealed', 'sibling', 'split'], siblingClass)
      // Clean twin: the object-access claim itself is still settled by the sealed review.
      assert.deepEqual(outcomes, {
        [key]: 1,
        source_evidenced: 2,
        [`source_excluded.${bola}`]: 1,
      })
    }
})

const boardIntake = (
  boardLeads: readonly BoardLeadPost[],
  source: Partial<SourceReviewFactsOfRun> = {},
) =>
  selectUnifiedReviewCandidates(
    {
      leads: [],
      witnessesOf: () => leadWitnessesOf([]),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: { ...NO_SOURCE_FACTS, approvedOrigins: [ORIGIN], boardLeads, ...source },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  ).map(e => {
    if (e.kind === 'excluded') return e.reason
    assert.ok(e.kind === 'source_review' && e.case.origin.kind === 'board_lead')
    return [e.case.vulnClass, ...e.case.origin.claims]
  })

test('F-10 B: board posts on one operation are one case per contract and actors, carrying every claim', () => {
  const posts = [
    post('a', null),
    post('b', 'bola', 'GET /api/docs/:docId'),
    post('c', 'query_differential'),
    post('d', 'intra_tenant_rbac'),
    post('e', 'xss_stored'),
    // An alias of the injection route's own oracle.
    post('f', 'sqli_boolean'),
    post('g', 'bola', 'DELETE /api/docs/{id}'),
    post('h', 'idor'),
    post('i', 'bfla'),
  ]
  assert.deepEqual(boardIntake(posts), [
    ['unspecified', 'claim a'],
    ['unspecified_input_handling', 'claim a'],
    ['bola', 'claim b', 'claim h'],
    ['query_differential', 'claim c', 'claim f'],
    ['intra_tenant_rbac', 'claim d', 'claim i'],
    ['xss_stored', 'claim e'],
    ['bola', 'claim g'],
  ])
  assert.deepEqual(boardIntake([post('a', null)]), [
    ['unspecified', 'claim a'],
    ['unspecified_input_handling', 'claim a'],
  ])
})

test('F-10 B: an earlier close settles its question, whichever of its classes labelled the row', () => {
  const reviewed = [
    { origin: ORIGIN, operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac' },
  ]
  const posts = [post('a', 'bfla'), post('b', 'xss_stored'), post('c', 'bola'), post('d', null)]
  assert.deepEqual(boardIntake(posts, { reviewed }), [
    'already_source_reviewed',
    ['xss_stored', 'claim b'],
    // A same-tenant role review says nothing about a caller of another tenant.
    ['bola', 'claim c'],
    // Nor did it argue the untagged claim: a stored row settles the identical question only.
    ['unspecified', 'claim d'],
    ['unspecified_input_handling', 'claim d'],
  ])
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

const SECOND_ORIGIN = 'http://127.0.0.1:4411'

/** The origin a board lead's Tier 3 row is persisted under; `discovered`: its route is stored after the session opened. */
async function boardRowOrigins(t: TestContext, discovered: boolean): Promise<string[]> {
  return (await boardLeadRun(t, discovered, new RunSurfaceLedger())).origins
}

/** One close reviewing one board lead, over the surface the run saved. */
async function boardLeadRun(t: TestContext, discovered: boolean, surface: RunSurfaceLedger) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-contract-routes-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN, SECOND_ORIGIN] })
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
  if (discovered)
    storage.upsertEndpoint({
      runId,
      origin: SECOND_ORIGIN,
      method: 'GET',
      pathTemplate: '/api/docs/{id}',
      source: 'surface_probe',
    })
  assert.ok(!session.routes.some(r => r.pathTemplate === '/api/docs/{id}'), 'not a session route')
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
  writeSurfaceCheckpoint({ db: storage.client, runId }, surface.snapshot())
  const cite = { path: 'src/docs.js', startLine: 1, endLine: 1 }
  const review = startPostLoopReview(
    session,
    {
      timeline: UNRECORDED_REVIEW,
      leadSet: { kind: 'reconciled', leads: storage.listVerificationLeadsForRun(runId) },
      evidence: evidenceOf(session.graph, session.run.id),
    },
    (s, plan, intake, wall) =>
      startTier2JudgedPass(s, plan, intake, wall, () => ({
        kind: 'bound',
        model: 'scripted',
        port: {
          argue: async brief => ({
            kind: 'submitted',
            args: verdictArgs(VIOLATED, brief.scope, [cite]),
          }),
          spanClaims: CONSISTENT,
        },
        close: async () => undefined,
        spendUsd: () => 0,
      })),
    brandPhase2AbortSignal(graph.signal),
    Promise.resolve(),
  )
  assert.ok(review !== null)
  await review
  return {
    origins: storage.listSourceEvidencedFindingsForRun(runId).map(r => r.origin),
    provedMounts: graph.trace.get('policy.review.deployed_mounts'),
  }
}

test('F-23: a board lead on a route discovered mid-run is reviewed on that route own origin', async t => {
  assert.deepEqual(await boardRowOrigins(t, true), [SECOND_ORIGIN])
  assert.deepEqual(await boardRowOrigins(t, false), [ORIGIN])
})

const APP = g4OriginOf('workspace-express')

/** The facts a run recorded of one origin: spec base paths, answered requests, routes read from source, browser frames. */
function surfaceOf(
  specMounts: readonly string[],
  over: {
    /** A `path` is a `GET` unless it names its method (`DELETE /docs/7`). */
    readonly answered?: readonly (readonly [path: string, status: number, location?: string])[]
    readonly sourceRoutes?: readonly string[]
    readonly browserFrames?: readonly string[]
  } = {},
  origin = APP,
): RunSurfaceLedger {
  const ledger = new RunSurfaceLedger()
  const at = (spelled: string) => {
    const [path = '', method = 'GET'] = spelled.split(' ').toReversed()
    return { origin, method, path }
  }
  for (const path of specMounts) ledger.recordMount({ kind: 'served_spec', origin, path })
  for (const path of over.sourceRoutes ?? [])
    ledger.recordDiscovery({ ...at(path), source: 'source_attested' })
  for (const path of over.browserFrames ?? [])
    ledger.recordDiscovery({ ...at(path), source: 'wire_index' })
  for (const [path, status, location] of over.answered ?? [])
    ledger.recordExchange({
      ...at(path),
      ...{ exchangeId: `x${path}`, universe: { kind: 'canonical' }, persona: 'a' },
      ...{ authenticated: true, status, locationTemplate: location ?? null },
      ...{ workerId: 'w', roundId: 'r', liveExemplar: null },
    })
  return ledger
}

const mountsIn = (ledger: RunSurfaceLedger) => deployedMountsOf(ledger.snapshot())

/** What a run that serves one app under `/app-ctx` records: the spec base path, and nothing served outside it. */
const MOUNTED = surfaceOf(['/app-ctx/'], {
  answered: [
    ['/', 302, '/app-ctx/'],
    ['/app-ctx/api/docs/7', 200],
    ['/api/docs/7', 404],
  ],
  sourceRoutes: ['/api/docs/{id}'],
})

test('TP twin: P54-5b: a board lead spelled without the mount prefix is settled by the mount-prefixed live effect', async t => {
  const board = [post('bare', 'bola', 'GET /api/docs/{id}')]
  const mounts = mountsIn(MOUNTED)
  assert.deepEqual(mounts, [
    { origin: APP, prefix: '/app-ctx', unserved: new Set(['GET /api/docs/:id']) },
  ])
  const run = (label: string, source: Partial<SourceReviewFactsOfRun>) =>
    deployedRun(t, label, 'bola', board, { prefix: '/app-ctx', source, postedAs: 'own_route' })
  const open = await run(OPEN, { mounts })
  assert.equal(open.operationKey, 'GET /app-ctx/api/docs/d1')
  assert.deepEqual(open.argued, ['sealed'])
  assert.deepEqual(open.outcomes, {
    'abstain.label_intentionally_open': 1,
    'source_excluded.covered_by_live_effect': 2,
  })
  const judged = await run(VIOLATED, { mounts })
  assert.deepEqual(judged.argued, ['sealed'])
  assert.deepEqual(judged.outcomes, { judged: 1, 'source_excluded.already_corroborated': 2 })
  // A sealed review that settled nothing leaves the bare lead to its own source review.
  assert.ok((await run(UNSETTLED, { mounts })).argued.includes('bare'))
  // Clean twin: with no proved mount the two spellings stay two operations.
  assert.deepEqual((await run(OPEN, { mounts: [] })).argued.toSorted(), ['bare', 'sealed'])
})

test('P54-5b: a resumed close drops the bare lead on the cached acquittal or the earlier conviction', async t => {
  const board = [post('bare', 'bola', 'GET /api/docs/{id}')]
  const mounts = mountsIn(MOUNTED)
  const run = (source: Partial<SourceReviewFactsOfRun>) =>
    deployedRun(t, OPEN, 'bola', board, { prefix: '/app-ctx', source, postedAs: 'own_route' })
  const acquitted = new Set((await run({ mounts })).acquitted)
  assert.equal(acquitted.size, 1)
  const resumed = await run({ mounts, acquitted })
  assert.deepEqual(resumed.argued, [])
  assert.deepEqual(resumed.outcomes, {
    'source_excluded.already_acquitted': 1,
    'source_excluded.covered_by_live_effect': 2,
  })
  assert.deepEqual((await run({ mounts: [], acquitted })).argued, ['bare'])

  // Every bare spelling below answered `404`, so only the method, the path or the origin keeps two operations apart.
  const answered = [
    ['/api/docs/7', 404],
    ['DELETE /api/docs/7', 404],
    ['/docs/7', 404],
  ] as const
  const mounted = mountsIn(surfaceOf(['/app-ctx'], { answered }, ORIGIN))
  const corroborated = [
    { origin: ORIGIN, operationKey: 'GET /app-ctx/api/docs/:id', vulnClass: 'bola' },
  ]
  const [bare, otherMethod, otherPath] = [
    post('bare', 'bola'),
    post('method', 'bola', 'DELETE /api/docs/{id}'),
    post('path', 'bola', 'GET /docs/{id}'),
  ]
  assert.deepEqual(boardIntake([bare, otherMethod, otherPath], { corroborated, mounts: mounted }), [
    'already_corroborated',
    ['bola', 'claim method'],
    ['bola', 'claim path'],
  ])
  // Nor does a recorded route whose first segment is a parameter: the prefix is never matched by a wildcard.
  const tenantScoped = [{ ...corroborated[0]!, operationKey: 'GET /:id/api/docs/:id' }]
  assert.deepEqual(boardIntake([bare], { corroborated: tenantScoped, mounts: mounted }), [
    ['bola', 'claim bare'],
  ])
  // A mount proved on another origin joins nothing here.
  const elsewhere = mountsIn(surfaceOf(['/app-ctx'], { answered }, 'http://127.0.0.1:4412'))
  assert.equal(elsewhere.length, 1)
  assert.deepEqual(boardIntake([bare], { corroborated, mounts: elsewhere }), [
    ['bola', 'claim bare'],
  ])
})

test('P54-5b clean twin: a namespace, a version or an ambiguous prefix never joins two operations', async t => {
  const ambiguous: readonly (readonly [name: string, prefix: string, RunSurfaceLedger])[] = [
    [
      'the source spells the namespace',
      '/admin',
      surfaceOf(['/admin'], { sourceRoutes: ['/admin/api/docs/{id}'] }),
    ],
    [
      'the root serves its own API',
      '/admin',
      surfaceOf(['/admin'], { answered: [['/api/docs/7', 200]] }),
    ],
    [
      'the root refuses, so it exists',
      '/admin',
      surfaceOf(['/admin'], { answered: [['/users/7', 403]] }),
    ],
    ['the root page is its own', '/admin', surfaceOf(['/admin'], { answered: [['/', 200]] })],
    [
      'the browser was sent outside it',
      '/admin',
      surfaceOf(['/admin'], { browserFrames: ['/home'] }),
    ],
    ['two versions', '/v1', surfaceOf(['/v1', '/v2'])],
    ['a spec at the root too', '/v1', surfaceOf(['/v1', '/'])],
    ['no spec names it', '/v1', surfaceOf([], { answered: [['/v1/api/docs/7', 200]] })],
    ['an id-shaped prefix', '/17', surfaceOf(['/17'])],
  ]
  for (const [name, prefix, surface] of ambiguous) {
    const mounts = mountsIn(surface)
    assert.deepEqual(mounts, [], name)
    const board = [post('bare', 'bola', 'GET /api/docs/{id}')]
    const deployed = { prefix, source: { mounts }, postedAs: 'own_route' } as const
    const { argued } = await deployedRun(t, OPEN, 'bola', board, deployed)
    assert.deepEqual(argued.toSorted(), ['bare', 'sealed'], name)
  }
  // Under a proved mount only the prefix may differ: a namespace or a version is still another operation.
  const answered = [
    ['/admin/api/docs/7', 404],
    ['/v2/api/docs/7', 404],
    ['/app-ctx/docs/7', 404],
  ] as const
  const source = { mounts: mountsIn(surfaceOf(['/app-ctx'], { answered })) }
  assert.equal(source.mounts.length, 1)
  for (const route of [
    'GET /admin/api/docs/{id}',
    'GET /v2/api/docs/{id}',
    'GET /app-ctx/docs/{id}',
  ]) {
    const deployed = { prefix: '/app-ctx', source, postedAs: 'own_route' } as const
    const board = [post('other', 'bola', route)]
    const { argued } = await deployedRun(t, OPEN, 'bola', board, deployed)
    assert.deepEqual(argued.toSorted(), ['other', 'sealed'], route)
  }
})

test('pmr-2bd5f48c2f0b: a root route never asked for is not the mounted operation of the same tail', async t => {
  const unproved: readonly (readonly [name: string, RunSurfaceLedger])[] = [
    [
      'registered from source, unsent',
      surfaceOf(['/app-ctx'], { sourceRoutes: ['/api/docs/{id}'] }),
    ],
    ['nothing recorded of it', surfaceOf(['/app-ctx'])],
    [
      'only another method is absent',
      surfaceOf(['/app-ctx'], { answered: [['POST /api/docs/7', 404]] }),
    ],
    ['only another path is absent', surfaceOf(['/app-ctx'], { answered: [['/api/notes/7', 404]] })],
  ]
  const board = [post('bare', 'bola', 'GET /api/docs/{id}')]
  const run = (label: string, source: Partial<SourceReviewFactsOfRun>) =>
    deployedRun(t, label, 'bola', board, { prefix: '/app-ctx', source, postedAs: 'own_route' })
  const { acquitted } = await run(OPEN, { mounts: mountsIn(MOUNTED) })
  for (const [name, surface] of unproved) {
    const mounts = mountsIn(surface)
    for (const label of [OPEN, VIOLATED])
      assert.deepEqual((await run(label, { mounts })).argued.toSorted(), ['bare', 'sealed'], name)
    // Nor does a resumed close drop it on the mounted operation's cached acquittal.
    const resumed = await run(OPEN, { mounts, acquitted: new Set(acquitted) })
    assert.deepEqual(resumed.argued, ['bare'], name)
  }
  // A `404` for one dispatched action says nothing of the script entry's others, which a lead key does not tell apart.
  const dispatched = mountsIn(
    surfaceOf(['/app-ctx'], { answered: [['POST /index.php?action=export', 404]] }),
  )
  assert.deepEqual(dispatched[0]?.unserved, new Set())
  // Another run's `404` proves nothing of this deployment.
  const { operations, mounts } = MOUNTED.snapshot()
  const earlier = operations.map(o => ({
    ...o,
    answers: o.answers.map(a => ({ ...a, phase: 'prior_run' as const })),
  }))
  const [inherited] = deployedMountsOf({ operations: earlier, mounts })
  assert.deepEqual(inherited?.unserved, new Set())
  // An unsent neighbour does not undo what the run proved of the bare route itself.
  const neighbour = surfaceOf(['/app-ctx'], {
    answered: [['/api/docs/7', 404]],
    sourceRoutes: ['/api/docs/{id}', '/api/docs/export'],
  })
  const mounted = mountsIn(neighbour)
  assert.deepEqual((await run(OPEN, { mounts: mounted })).argued, ['sealed'])
  // The absent `/api/docs/:id` does not cover that neighbour, a handler of its own.
  const deployed = { origin: APP, operationKey: 'GET /app-ctx/api/docs/:id' }
  const covered = (operationKey: string) =>
    coversOperation(deployed, { origin: APP, operationKey }, mounted)
  assert.equal(covered('GET /api/docs/:id'), true)
  assert.equal(covered('GET /api/docs/export'), false)
})

test('P54-5b: the run close reads its mounts from the saved surface checkpoint', async t => {
  const mounted = await boardLeadRun(t, false, surfaceOf(['/app-ctx'], {}, ORIGIN))
  // The mount alone settles nothing: the lead has no live effect, so it is still argued.
  assert.deepEqual(mounted, { origins: [ORIGIN], provedMounts: 1 })
  assert.equal((await boardLeadRun(t, false, new RunSurfaceLedger())).provedMounts, 0)
})
