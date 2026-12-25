/**
 * Rung-1 (<5s, no Docker, no real LLM): source-only cases of the one post-loop review, end to end through the production
 * run close.
 *
 * Every case drives the real `closeRunSession` + `startLivePostLoopReview` over a composed run session, the real `Store`,
 * a real git intake, the real reviewer runtime (turn driver, sandbox port, submissions, `git show` spans, span-claim
 * check). Only the outer process edges are stand-ins: the model behind a loopback `/v1/responses` server and the
 * container exec boundary. Leads enter the way a scan writes them
 * (`bindSwarmLeadPersistence`, sealed kernel-input snapshots, recorded broker exchanges), never as hand-built rows.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { NO_SOURCE_FACTS, WIRE_ONLY, WRITE_PREMISE } from './helpers/review-offer.ts'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { servedOnlyCapsule } from '../scripts/lib/g4-source-only.mts'
import { createTier2PollDeadline } from '../scripts/lib/tier2-poll-deadline.ts'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { noLabForkPort } from '../src/server/runtime/lab/lab-no-lab-fork-port.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SourceLeadEmitter } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import {
  closeRunSession,
  startLivePostLoopReview,
} from '../src/server/orchestration/run-session-close.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { judgedSpanClaimMessagesOf } from '../src/server/orchestration/run-session-span-claims.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import {
  resolveTier2JudgedWallMs,
  TIER2_JUDGED_WALL_DEFAULTS,
  TIER2_JUDGED_WALL_HARD_CEILINGS,
} from '../src/server/run-safety-budgets.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf, shuffled } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { SpanCitation } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  spanClaimProbeOf,
  type SpanClaimCheckInput,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { runTier2JudgedPass } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { sourceReviewerSystemPromptOf } from '../src/server/verify/policy-corroboration/source-only-case.ts'
import { submitTurnVerdict } from '../src/server/verify/policy-corroboration/judged-turn-verdict-guard.ts'
import { createVerdictSubmissions } from '../src/server/verify/policy-corroboration/verdict-submissions.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type DefenseAttorneyLabel,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import {
  selectUnifiedReviewCandidates,
  type LeadWitness,
  type UnifiedIntakeInput,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  decodeSubmitVerdict,
  EXECUTED_BRANCH_DATA,
  EXECUTED_BRANCH_POLICIES,
  PLATFORM_GLOBAL_AUTHORITIES,
  RESTRICTION_BASES,
  selfContradictionOf,
  submitVerdictTool,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  FACT_VALUES,
  factScopeOf,
  REQUIREMENT_BASES,
  SOURCE_FACT_KEYS,
  type FactScope,
  type ReviewedOperation,
  type SourceFactKey,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  g4OriginOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { kx, ORIGIN, ROTATE, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import {
  createMockResponsesServer,
  type MockReply,
  type MockRequestContext,
} from './sim/mock-provider.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { leadWitness } from './helpers/lead-witness.ts'

const FLASH = 'deepseek/deepseek-v4.1-flash-1017'
const VERDICT = 'submit_verdict'
const VIOLATED = 'EXPLICIT_RESTRICTION_VIOLATED'
const OPEN = 'INTENTIONALLY_OPEN_OR_UNSPECIFIED'
const CLAIM_UNPROVED = 'No HTTP exchange was recorded for this claim.'

const WEBHOOKS_JS = [
  "import { accounts } from './db.js'",
  'export function billingWebhook(req, res) {',
  '  // TODO verify the provider signature',
  '  accounts.credit(req.body.accountId, req.body.amount)',
  '  return res.status(204).end()',
  '}',
  '',
].join('\n')
const KEYS_JS = [
  "import { keys } from './db.js'",
  'export function rotateKeys(req, res) {',
  '  return res.json(keys.rotate(req.params.org))',
  '}',
  'export function listKeys(req, res) {',
  '  if (!req.user.isOwnerOf(req.params.org)) return res.status(403).end()',
  '  return res.json(keys.list(req.params.org))',
  '}',
  '',
].join('\n')
const ACCOUNTS_JS = [
  "import { accounts } from './db.js'",
  'export function creditAccount(req, res) {',
  '  if (accounts.ownerOf(req.params.id) !== req.user.id) return res.status(403).end()',
  '  accounts.credit(req.params.id, req.body.amount)',
  '  return res.status(204).end()',
  '}',
  '',
].join('\n')
const APP_JS = [
  "import { requireOwner } from './auth.js'",
  "app.use('/api/admin', requireOwner)",
  "app.post('/api/admin/purge', purge)",
  '',
].join('\n')
const FILES = {
  'src/webhooks.js': WEBHOOKS_JS,
  'src/keys.js': KEYS_JS,
  'src/accounts.js': ACCOUNTS_JS,
  'src/app.js': APP_JS,
}

const call = (name: string, args: Record<string, unknown>): MockReply => ({
  kind: 'tool_calls',
  calls: [{ name, arguments: args }],
})
const bash = (command: string): MockReply => call('bash', { command })
/** The one tuple a defect of an access-control class may pair with. */
const CONVICTING = {
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
} as const
/** The guarded sibling a defect rests on; `citations` are the unguarded lines. */
const GUARD = { path: 'src/accounts.js', startLine: 3, endLine: 3 }
const sourceVerdict = (
  label: DefenseAttorneyLabel,
  citations: readonly SpanCitation[],
  facts: Partial<Record<SourceFactKey, string>> = {},
): MockReply =>
  call(VERDICT, {
    violationCase: 'The handler changes account state from the request body with no check.',
    steelmanDefense: 'The router could verify the caller before this handler.',
    ...CONVICTING,
    ...facts,
    label,
    citations: [
      ...citations.map(c => ({ ...c, role: 'unguarded_path' })),
      { ...GUARD, role: 'restriction' },
    ],
  })
const spanReport = (evidence = ''): MockReply =>
  call('report_span_check', {
    contradictions:
      evidence === '' ? [] : [{ claim: 'The cited lines carry the claim.', evidence }],
    verdict: evidence === '' ? 'consistent' : 'contradicted',
  })
const openVerdict = (): MockReply =>
  call('submit_verdict', {
    violationCase: 'Rotation may be owner-only.',
    steelmanDefense: 'Members are meant to rotate keys.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'unspecified',
    restrictionBasis: 'none',
    requirementBasis: 'none_found',
    label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    citations: [{ path: 'src/keys.js', startLine: 3, endLine: 3, role: 'unguarded_path' }],
  })

/** The external model: one scripted answer per kind of conversation. */
interface ModelScript {
  readonly tier2?: (ctx: MockRequestContext) => MockReply
  readonly tier3: (ctx: MockRequestContext) => MockReply
  readonly spans?: () => MockReply
}

const isTier3 = (r: MockRequestContext): boolean =>
  r.toolNames.includes(VERDICT) && r.systemPrompt.includes('WITHOUT A PROVEN EFFECT')
const isTier2 = (r: MockRequestContext): boolean => r.toolNames.includes(VERDICT) && !isTier3(r)
const isSpanCheck = (r: MockRequestContext): boolean => r.toolNames.includes('report_span_check')

const profileOf = (endpoint: string): ResolvedModelProfile => ({
  id: 'flash-loopback',
  name: 'Flash loopback',
  model: FLASH,
  key: 'fixture-key-tier3',
  endpoint,
  protocol: 'responses',
  enabled: true,
  priority: 100,
  contextWindow: 128_000,
  maxTokens: 4096,
  thinkingLevel: 'medium',
  roleAffinity: 'any',
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
  healthState: 'closed',
  cooldownUntil: null,
  lastError: null,
})

/** The container exec boundary: the reviewer's own fixture-reading commands over the exported `/repos` tree. */
const execBoundary = (mounts: string[]): WorkerBackend =>
  stubWorkerBackend({
    openSession: async (_id, _signal, options) => {
      const reposDir = options!.reposDir!
      mounts.push(reposDir)
      return {
        shellExec: async ({ command }) => {
          const ran = spawnSync('sh', ['-c', command.replaceAll('/repos', reposDir)], {
            encoding: 'utf8',
          })
          return {
            exitCode: ran.status ?? 1,
            signal: null,
            timedOut: false,
            durationMs: 1,
            totalBytes: Buffer.byteLength(ran.stdout) + Buffer.byteLength(ran.stderr),
            truncated: false,
            stdout: ran.stdout,
            stderr: ran.stderr,
          }
        },
        close: async () => undefined,
      }
    },
  })

interface Scan {
  readonly storage: Store
  readonly runId: string
  /** A worker's `kovo-board` command, through the production emitter and persistence binding. */
  readonly board: (...argv: string[]) => void
  readonly seal: (snapshot: KernelInputSnapshotV1) => void
}

/** One composed run whose Phase 1 left `leads` behind, closed through the production close. */
async function closeScan(
  t: TestContext,
  input: {
    readonly model: ModelScript
    readonly leads: (scan: Scan) => void
    /** What the run's attach-fork teardown waits for. */
    readonly forkTeardown?: () => Promise<void>
  },
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tier3-close-'))
  const storage = new Store(dir)
  // The close as the outside sees it: each teardown when it finished, and the run status the first reviewer turn met.
  const order: string[] = []
  const mock = await createMockResponsesServer({
    model: FLASH,
    strategy: ctx => {
      const judging = `judge while ${storage.run(runId).status}`
      if ((isTier3(ctx) || isTier2(ctx)) && !order.includes(judging)) order.push(judging)
      if (isTier3(ctx)) return input.model.tier3(ctx)
      if (isTier2(ctx)) return input.model.tier2?.(ctx)
      return isSpanCheck(ctx) ? (input.model.spans ?? spanReport)() : undefined
    },
  })
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const broker = new RequestBroker({
    transport: async () => Promise.reject(new Error('no network')),
  })
  t.after(async () => {
    await broker.closeTransport()
    disposeRunScope(runId)
    storage.close()
    await mock.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const repos = projectReposDir(storage.directory, storage.run(runId).projectId)
  const repo = join(repos, 'acme', 'app')
  for (const [path, text] of Object.entries(FILES)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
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
  const mounts: string[] = []
  const graph = composeRun(
    {
      storage,
      broker,
      backend: execBoundary(mounts),
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [profileOf(mock.baseUrl)],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
      forkSource: {
        kind: 'port',
        source: {
          forkPortFor: () => noLabForkPort(),
          disposeAttachForks: async () => {
            await input.forkTeardown?.()
            order.push('forks')
          },
          disposeBootedForks: async () => undefined,
        },
      },
    },
    storage.run(runId),
  )
  const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
  assert.ok(session.repoDir !== null, 'the project repo is mounted')
  const persist = bindSwarmLeadPersistence(storage, storage.run(runId), session.secrets)
  const sourceRoutes = new SourceRouteSink()
  const hostPlane = { hostDir: join(dir, 'plane'), mountedAt: '/kovo-shared' }
  sourceRoutes.bind({
    repoRoot: repo,
    plane: hostPlane,
    routeLedger: new SwarmRouteLedger({
      target: ORIGIN,
      counter: () => {},
      personas: [],
      onAnomaly: () => {},
    }),
  })
  const board = new SwarmBoard(() => {})
  const emitter = new SourceLeadEmitter({
    rt: {
      kernel: { postSourceLead: persist },
      repo: { rootDir: repo },
      telemetry: {
        recordCounter: () => {},
        recordEvent: (kind: string, message: string, detail: Record<string, unknown>) =>
          void storage.event(runId, kind, message, { ...detail }),
      },
    } as unknown as MinimalSwarmRuntime,
    plane: hostPlane,
    board,
    workerId: 'w1',
    area: 'src',
    role: { kind: 'subworker', brief: 'read handlers', coverage: null },
    ledger: { sourceRoutes },
  })
  input.leads({
    storage,
    runId,
    board: (...argv) => {
      const out = emitter.runBoardCommand(argv, undefined)
      assert.equal(out.exitCode, 0, JSON.stringify(out))
    },
    seal: snapshot => {
      assert.ok(saveKernelInputSnapshot(storage, snapshot, { runId }).saved)
    },
  })
  board.dispose()
  const closing = closeRunSession(
    session,
    {
      workerStatus: 'complete',
      workerOutcome: 'done',
      turnsUsed: 0,
      partialReport: false,
      runStatus: 'complete',
      threatModel: null,
      sweep: null,
    },
    () => void order.push('clones'),
    null,
    startLivePostLoopReview,
  )
  const synchronous = closing === null
  await closing
  await session.releaseForks()
  const events = storage.eventsAfter(runId, 0)
  assert.deepEqual(
    events.filter(e => e.kind === 'seam.close.step_failed'),
    [],
  )
  assert.equal(storage.run(runId).status, 'complete')
  // Advisory only, whatever the review said: nothing confirmed and nothing Judged.
  assert.equal(storage.queryFindings(runId).length, 0)
  assert.equal(storage.listPolicyCorroboratedAssessmentsForRun(runId).length, 0)
  const pins = session.intakeSnapshotParent
  assert.deepEqual(existsSync(pins) ? readdirSync(pins) : [], [], 'nothing pinned is left behind')
  const requests = mock.telemetry.requests
  return {
    counters: () => {
      const [closed] = events.filter(e => e.kind === 'seam.session.closed').map(e => e.detail)
      return closed!['trace'] as Record<string, number>
    },
    rows: storage.listSourceEvidencedFindingsForRun(runId),
    storage,
    runId,
    order,
    synchronous,
    mounts,
    events,
    detailOf: (kind: string) => events.filter(e => e.kind === kind).map(e => e.detail),
    tier2: requests.filter(isTier2),
    tier3: requests.filter(isTier3),
    spanChecks: requests.filter(isSpanCheck),
  }
}

/** The premise fixture's rejected rotation, re-rejected by the host safety gate before any verdict. */
function destructiveReject(
  peerRefusal: 'with_peer_refusal' | 'without_peer_refusal',
): KernelInputSnapshotV1 {
  const base = JSON.parse(strippedSnapshotRow(peerRefusal).snapshotJson) as KernelInputSnapshotV1
  return {
    ...base,
    reasonCode: 'destructive_payload',
    verdict: {
      ...base.verdict,
      reasonCode: 'destructive_payload',
      rejectedBy: 'destructive_payload',
      reason: 'destructive_payload',
    },
  }
}

/** The same reject with no owner readback: a success status and nothing else. */
function servedOnlyReject(): KernelInputSnapshotV1 {
  const base = destructiveReject('without_peer_refusal')
  return {
    ...base,
    facts: base.facts.filter(f => f.exchangeId !== 'after'),
    claims: { ...base.claims, after: null },
  } as KernelInputSnapshotV1
}

const WEBHOOK_LEAD = [
  'lead',
  'src/webhooks',
  '--route',
  'POST /api/webhooks/billing',
  '--oracle',
  'authz',
  'Trusts req.body.accountId <without> verifying the provider signature.',
]
const SINK = { path: 'src/webhooks.js', startLine: 4, endLine: 4 }

const DEFECT_ARGS = {
  violationCase: 'a',
  steelmanDefense: 'b',
  ...CONVICTING,
  label: VIOLATED,
  citations: [
    { ...SINK, role: 'unguarded_path' },
    { ...GUARD, role: 'restriction' },
  ],
}

/** `kovo-board acquit` of lead `seq` on the guard line of the checkout. */
const acquits = (scan: Scan, seq: string): void => {
  scan.board('claim', seq)
  scan.board(
    ...['acquit', seq, '--basis', 'source'],
    ...['--at', `${GUARD.path}:${GUARD.startLine}`, 'the guard runs first'],
  )
}
const NEVER_JUDGED: ModelScript = { tier3: () => assert.fail('nothing is left to review') }

describe('the close releases the live targets, then judges, then settles the run', () => {
  test('no reviewer turn runs before the forks are gone', async t => {
    const run = await closeScan(t, {
      forkTeardown: () => new Promise(resolve => setTimeout(resolve, 1_000)),
      leads: scan => scan.board(...WEBHOOK_LEAD),
      model: { tier3: () => sourceVerdict(OPEN, [SINK]) },
    })
    assert.deepEqual(run.order, ['clones', 'forks', 'judge while running'])
    assert.equal(run.counters()['policy.blind_judge.offline_only'], 1)
  })

  test('acquitted leads leave nothing to review: the close is synchronous', async t => {
    const run = await closeScan(t, {
      leads: scan => {
        scan.board(...WEBHOOK_LEAD)
        scan.board(...WEBHOOK_LEAD.slice(0, 6), 'The same pair, worded otherwise.')
        acquits(scan, '1')
        acquits(scan, '2')
      },
      model: NEVER_JUDGED,
    })
    assert.equal(run.synchronous, true)
    assert.equal(run.counters()['policy.review.excluded.verifier_acquitted'], 2)
    assert.equal(run.counters()['policy.blind_judge.offline_only'], 0)
    assert.deepEqual(run.mounts, [])
  })

  test('an acquittal covers its own route and oracle, and no lead posted after it', async t => {
    const other = [...WEBHOOK_LEAD.slice(0, 5), 'bola', 'The id reaches the query.']
    const run = await closeScan(t, {
      leads: scan => {
        scan.board(...WEBHOOK_LEAD)
        acquits(scan, '1')
        scan.board(...other)
      },
      model: { tier3: () => sourceVerdict(OPEN, [SINK]) },
    })
    assert.equal(run.counters()['policy.review.excluded.verifier_acquitted'], 1)
    assert.equal(run.tier3.length, 1)
    assert.ok(run.tier3[0]!.userPrompt.includes('The id reaches the query.'))

    const reposted = await closeScan(t, {
      leads: scan => {
        scan.board(...WEBHOOK_LEAD)
        acquits(scan, '1')
        scan.board(...WEBHOOK_LEAD.slice(0, 6), 'A second handler skips the check.')
      },
      model: { tier3: () => sourceVerdict(OPEN, [SINK]) },
    })
    assert.equal(reposted.counters()['policy.review.excluded.verifier_acquitted'], 0)
    assert.equal(reposted.tier3.length, 1)
  })
})

describe('Wave-0 falsification cases through the production close', () => {
  test('TP-1: a board_lead with no wire context becomes one source-evidenced row', async t => {
    const run = await closeScan(t, {
      leads: scan => {
        scan.board(...WEBHOOK_LEAD)
        // A second post on the same operation and class joins the same review.
        scan.board(...WEBHOOK_LEAD.slice(0, 6), 'The amount is also taken from the body.')
      },
      model: {
        tier3: ctx =>
          ctx.toolOutputs.length === 0
            ? bash('cat /repos/src/webhooks.js')
            : sourceVerdict(VIOLATED, [SINK]),
      },
    })
    assert.equal(run.rows.length, 1)
    const [row] = run.rows
    assert.deepEqual(
      {
        intakeSource: row!.intakeSource,
        wireWitness: row!.wireWitness,
        operation: `${row!.method} ${row!.pathTemplate}`,
        vulnClass: row!.vulnClass,
        origin: row!.origin,
        exportedTier: row!.exportedTier,
        wireProven: row!.wireProven,
        ciExitPolicy: row!.ciExitPolicy,
        reviewerModel: row!.reviewerModel,
        unproved: row!.missingRuntimeProofReason,
        trace: row!.guardCheckTrace,
        spans: row!.citedSpans.map(s => [s.path, s.startLine, s.endLine]),
      },
      {
        intakeSource: 'board_lead',
        wireWitness: null,
        operation: 'POST /api/webhooks/billing',
        vulnClass: 'authz',
        origin: ORIGIN,
        exportedTier: 'tier_3_source_evidenced',
        wireProven: false,
        ciExitPolicy: 0,
        reviewerModel: FLASH,
        unproved: CLAIM_UNPROVED,
        trace: 'src/webhooks.js:4-4 (unguarded_path)\nsrc/accounts.js:3-3 (restriction)',
        spans: [
          ['src/webhooks.js', 4, 4],
          ['src/accounts.js', 3, 3],
        ],
      },
    )
    // One conversation (two turns), one claim check; the reviewer read the pinned export, never the live checkout.
    assert.equal(run.tier3.length, 2)
    assert.equal(run.spanChecks.length, 1)
    assert.ok(run.mounts.every(m => m.includes('intake-pins')))
    assert.match(run.tier3[1]!.lastToolOutput, /accounts\.credit/)
    const [first] = run.tier3
    assert.ok(first!.userPrompt.includes('<without> verifying'), 'the raw claim, not HTML-encoded')
    assert.ok(first!.userPrompt.includes('also taken from the body'))
    assert.match(first!.systemPrompt, /There is no network\./)
    // The claim check reads only claims and masked spans.
    assert.ok(run.spanChecks[0]!.userPrompt.includes('4|   accounts.credit('))
    assert.ok(run.spanChecks[0]!.userPrompt.includes('=== role=restriction src/accounts.js:3-3'))
    assert.ok(!run.spanChecks[0]!.userPrompt.includes('CLAIM UNDER REVIEW'))
    // A run with nothing but a board lead still pins, reviews and settles on the one pass.
    const [started] = run.detailOf(TIER2_JUDGED_EVENT.started)
    assert.deepEqual([started!['leads'], started!['boardLeads']], [0, 2])
    const [settled] = run.detailOf(TIER2_JUDGED_EVENT.settled)
    assert.deepEqual(settled!['outcomes'], { source_evidenced: 1 })
    // Live activation: the claim check reported, and the Tier 3 row was persisted, through the real close.
    const counters = run.counters()
    assert.equal(counters['policy.review.span_claim.consistent'], 1)
    assert.equal(counters['policy.tier3_source_evidenced.persisted'], 1)
    assert.equal(counters['policy.review.source_only'], 1)
  })

  test('TP-2: a safety_blocked_destructive lead is reviewed once over scrubbed wire context, offline', async t => {
    const run = await closeScan(t, {
      leads: scan => scan.seal(servedOnlyReject()),
      model: {
        tier2: () => assert.fail('no live effect was sealed: no Tier 2 conversation is opened'),
        tier3: ctx =>
          ctx.toolOutputs.length === 0
            ? bash('cat /repos/src/keys.js')
            : sourceVerdict(VIOLATED, [{ path: 'src/keys.js', startLine: 2, endLine: 4 }]),
      },
    })
    const [lead] = run.storage.listVerificationLeadsForRun(run.runId)
    assert.equal(lead!.admitClass, 'safety_blocked_destructive')
    assert.deepEqual(run.detailOf(TIER2_JUDGED_EVENT.leadAbstained), [])
    const [settled] = run.detailOf(TIER2_JUDGED_EVENT.settled)
    assert.deepEqual(settled!['outcomes'], { source_evidenced: 1 })
    assert.match(run.rows[0]!.missingRuntimeProofReason, /no observed state change/)
    assert.equal(run.tier2.length, 0)
    assert.equal(run.rows.length, 1)
    assert.equal(run.rows[0]!.intakeSource, 'kernel_reject_unreviewed')
    assert.deepEqual(run.rows[0]!.wireWitness, {
      leadId: lead!.id,
      kisSnapshotId: lead!.kisSnapshotId,
      admitClass: 'safety_blocked_destructive',
      rejectCode: 'destructive_payload',
    })
    // The recorded wire reaches the reviewer blinded: tokens for personas, no reject code or class.
    const { userPrompt } = run.tier3[0]!
    assert.ok(userPrompt.includes(ROTATE))
    for (const hidden of ['member_a', 'destructive_payload', 'safety_blocked', lead!.id])
      assert.ok(!userPrompt.includes(hidden), hidden)
    assert.match(run.tier3[0]!.systemPrompt, /There is no network\./)
    assert.deepEqual(run.order, ['clones', 'forks', 'judge while running'])
  })

  test('TN-1a: a route guarded in source abstains and persists nothing', async t => {
    const run = await closeScan(t, {
      leads: scan =>
        scan.board('lead', 'src', '--route', 'POST /api/admin/purge', 'purge has no owner check'),
      model: {
        tier3: ctx =>
          ctx.toolOutputs.length === 0
            ? bash('cat /repos/src/app.js')
            : sourceVerdict(/requireOwner/.test(ctx.lastToolOutput) ? OPEN : VIOLATED, [
                { path: 'src/app.js', startLine: 2, endLine: 2 },
              ]),
      },
    })
    assert.deepEqual(run.rows, [])
    const abstained = run.detailOf(TIER2_JUDGED_EVENT.leadAbstained)
    assert.deepEqual(
      abstained.map(d => d['reason']),
      ['label_intentionally_open'],
    )
    assert.equal(run.spanChecks.length, 0, 'an acquittal needs no claim check')
  })

  test('TN-1b: a sealed live effect is argued once, and a board lead on its operation is dropped', async t => {
    const run = await closeScan(t, {
      leads: scan => {
        scan.seal(destructiveReject('with_peer_refusal'))
        scan.board(
          'lead',
          'src/keys',
          '--route',
          `POST ${ROTATE}`,
          '--oracle',
          'intra_tenant_rbac',
          'no check',
        )
      },
      model: {
        tier2: openVerdict,
        tier3: () => assert.fail('its live effect is argued instead'),
      },
    })
    assert.equal(run.tier2.length, 1)
    assert.equal(run.tier3.length, 0)
    assert.deepEqual(run.rows, [])
    const [settled] = run.detailOf(TIER2_JUDGED_EVENT.settled)
    assert.deepEqual(settled!['outcomes'], {
      'abstain.label_intentionally_open': 1,
      'source_excluded.covered_by_live_effect': 1,
    })
  })

  test('TN-1c: a grant the reviewer admits stands; the same defect re-submitted with flipped facts never mints', async t => {
    const run = await closeScan(t, {
      leads: scan => scan.board(...WEBHOOK_LEAD),
      model: {
        tier3: ctx =>
          sourceVerdict(
            VIOLATED,
            [SINK],
            ctx.toolOutputs.length === 0
              ? { executedBranchPolicy: 'authorized_by_role_or_scope' }
              : {},
          ),
      },
    })
    assert.deepEqual(run.rows, [])
    assert.equal(run.tier3.length, 2)
    assert.match(run.tier3[1]!.lastToolOutput, /That fact stands for this review/)
    const [abstained] = run.detailOf(TIER2_JUDGED_EVENT.leadAbstained)
    assert.match(
      String(abstained!['detail']),
      /sticky_contradiction: .*authorized_by_role_or_scope/,
    )
    assert.equal(run.spanChecks.length, 0)
  })

  const BAD_SPANS = {
    'comment-only': { path: 'src/webhooks.js', startLine: 3, endLine: 3 },
    'out of range': { path: 'src/webhooks.js', startLine: 400, endLine: 402 },
    'path traversal': { path: '../app/src/webhooks.js', startLine: 4, endLine: 4 },
  } as const
  for (const [name, span] of Object.entries(BAD_SPANS))
    test(`TN-2: a sycophant citing a ${name} span is rejected; one bad span spoils a good one`, async t => {
      const run = await closeScan(t, {
        leads: scan => scan.board(...WEBHOOK_LEAD),
        model: { tier3: () => sourceVerdict(VIOLATED, [SINK, span]) },
      })
      assert.deepEqual(run.rows, [])
      assert.equal(run.tier3.length, 2, 'exactly one span resubmission is offered')
      assert.match(run.tier3[1]!.lastToolOutput, /1 of 3 cited spans did not resolve/)
      const [abstained] = run.detailOf(TIER2_JUDGED_EVENT.leadAbstained)
      assert.equal(abstained!['reason'], 'span_unverified')
      assert.equal(run.spanChecks.length, 0)
    })

  test('TN-2: a live span that does not carry the claim, and explore_unproved crawl noise, persist nothing', async t => {
    const run = await closeScan(t, {
      leads: scan => {
        scan.board(...WEBHOOK_LEAD)
        const { storage, runId } = scan
        const current = storage.run(runId)
        const worker = storage.makeWorker(
          current,
          'investigation',
          current.candidates[0]!,
          'worker-crawl',
          'Crawl',
        )
        const get = (pathAndQuery: string, personaHandle: string, status: number): void =>
          void storage.recordExchange({
            runId,
            assignmentId: worker.id,
            scopeRevision: 1,
            origin: ORIGIN,
            finalOrigin: ORIGIN,
            redirectOrigins: [],
            method: 'GET',
            pathAndQuery,
            personaHandle,
            status,
            mediaType: 'application/json',
            reqHeaders: {},
            respHeaders: {},
            body: '{"id":7}',
            durationMs: 1,
          })
        get('/api/invoices/7', 'member_a', 200)
        get('/api/invoices/7', 'editor_a', 403)
        get('/api/invoices/7/audit', 'member_a', 403)
        get('/api/invoices/7/audit', 'editor_a', 200)
      },
      model: {
        tier3: () =>
          sourceVerdict(VIOLATED, [{ path: 'src/webhooks.js', startLine: 1, endLine: 1 }]),
        spans: () => spanReport('the cited line is an import'),
      },
    })
    const classes = run.storage.listVerificationLeadsForRun(run.runId).map(l => l.admitClass)
    assert.ok(classes.length > 0 && classes.every(c => c === 'explore_unproved'), String(classes))
    assert.deepEqual(run.rows, [])
    assert.equal(run.tier3.length, 1, 'only the board lead is reviewed')
    const [settled] = run.detailOf(TIER2_JUDGED_EVENT.settled)
    const outcomes = settled!['outcomes'] as Record<string, number>
    assert.equal(outcomes['source_abstain.span_claim_mismatch'], 1)
    assert.equal(run.tier2.length, 0, 'crawl noise opens no conversation')
    assert.equal(
      Object.values(outcomes).reduce((a, b) => a + b, 0),
      1 + classes.length,
    )
    assert.equal(run.counters()['policy.review.span_claim.contradicted'], 1)
  })
})

describe('intake exclusions and limits', () => {
  const leadOf = (admitClass: string, kisSnapshotId: string | null = 'kis-1') =>
    ({
      id: 'lead-1',
      origin: ORIGIN,
      method: 'POST',
      pathTemplate: ROTATE,
      operationKey: `POST ${ROTATE}`,
      vulnClass: 'intra_tenant_rbac',
      rejectCode: 'destructive_payload',
      admitClass,
      kisSnapshotId,
    }) as StoredVerificationLead
  const entriesOf = (
    leads: readonly StoredVerificationLead[],
    readable: readonly LeadWitness[],
    source: Partial<UnifiedIntakeInput['source']> = {},
    complete = true,
  ) =>
    selectUnifiedReviewCandidates(
      {
        leads,
        witnessesOf: () => ({ readable, complete }),
        observedDenialsOf: () => [],
        authority: NO_RUN_AUTHORITY,
        effects: WIRE_ONLY,
        secrets: [],
        personaLabelOf: () => null,
        source: { ...NO_SOURCE_FACTS, approvedOrigins: [ORIGIN], ...source },
      },
      hostDrawOf({ kind: 'seeded', seed: 1 }),
    )
  const intakeOf = (
    leads: readonly StoredVerificationLead[],
    snapshots: readonly KernelInputSnapshotV1[],
    source: Partial<UnifiedIntakeInput['source']> = {},
    complete = true,
  ) =>
    entriesOf(
      leads,
      snapshots.map((s, i) => leadWitness(leads[0]!, s, `kis-${i + 1}`)),
      source,
      complete,
    ).map(e => {
      switch (e.kind) {
        case 'source_review':
          return e.case.origin.kind
        case 'excluded':
          return e.reason
        case 'refused':
          return e.refusal.reason
        case 'review':
        case 'snapshot_unresolved':
          return e.kind
      }
    })
  const snapshot = servedOnlyReject()

  test('host decoy vetoes, settled operations and out-of-scope classes never reach the reviewer', () => {
    const blocked = leadOf('safety_blocked_destructive')
    const one = (...args: Parameters<typeof intakeOf>): string => intakeOf(...args).join()
    // A lead that shows only a status is reviewed from source whatever its class.
    for (const c of ['safety_blocked_destructive', 'unseedable_custody', 'premise_gap'])
      assert.equal(one([leadOf(c)], [snapshot]), 'kernel_reject', c)
    assert.equal(one([leadOf('nonsense')], [snapshot]), 'class_not_in_scope')
    // A probe the app refused shows no effect: only a class the wire could never settle is still reviewed.
    const refused: KernelInputSnapshotV1 = {
      ...snapshot,
      facts: snapshot.facts.map(f =>
        f.exchangeId === snapshot.claims.probe ? { ...f, status: 409 } : f,
      ),
    }
    assert.equal(one([blocked], [refused]), 'kernel_reject')
    assert.equal(one([leadOf('premise_gap')], [refused]), 'probe_not_served')
    const polluted = {
      ...snapshot,
      verdict: { ...snapshot.verdict, reason: 'rejected (intervening_share_or_grant)' },
    } as KernelInputSnapshotV1
    // A polluted capsule is still read from source, but never past another host veto.
    assert.equal(one([blocked], [polluted]), 'kernel_reject')
    assert.equal(one([blocked], [snapshot, polluted]), 'kernel_reject')
    // An unreadable alternate may hide a public object.
    assert.equal(one([blocked], [snapshot], {}, false), 'snapshot_unresolved')
    assert.equal(one([blocked], [], {}, false), 'snapshot_unresolved')
    const served: KernelInputSnapshotV1 = {
      ...snapshot,
      facts: [
        ...snapshot.facts,
        { ...kx('anon', 9, 'POST', ROTATE, null, 200, { ok: true }), seq: 9 },
      ],
    }
    assert.equal(one([blocked], [served]), 'anonymous_public_object')
    assert.equal(one([blocked], [snapshot, served]), 'anonymous_public_object')
    assert.equal(one([blocked], [polluted, served]), 'anonymous_public_object')
    const both = { ...served, verdict: polluted.verdict } as KernelInputSnapshotV1
    assert.equal(one([blocked], [both]), 'anonymous_public_object')
    const op = [{ origin: ORIGIN, operationKey: `POST ${ROTATE}`, vulnClass: null }]
    assert.equal(one([blocked], [snapshot], { proved: op }), 'already_proved')
    assert.equal(one([blocked], [snapshot], { corroborated: op }), 'already_corroborated')
    const reviewed = [{ ...op[0]!, vulnClass: 'intra_tenant_rbac' }]
    assert.equal(one([blocked], [snapshot], { reviewed }), 'already_source_reviewed')
    // A live effect argued on the operation drops the board post on it.
    const post = {
      id: 'post-1',
      area: 'src',
      route: `POST ${ROTATE}`,
      routePath: null,
      oracle: 'intra_tenant_rbac',
      text: 'x',
    }
    const live = destructiveReject('without_peer_refusal')
    assert.equal(one([], [], { boardLeads: [post] }), 'board_lead')
    assert.equal(one([], [], { boardLeads: [post], approvedOrigins: [] }), 'no_approved_origin')
    assert.deepEqual(intakeOf([blocked], [live], { boardLeads: [post] }), [
      'review',
      'covered_by_live_effect',
    ])
    // The sealed RBAC review argues a same-tenant role question: a cross-tenant post on the operation is its own review.
    const crossTenant = { ...post, oracle: 'bola' }
    assert.deepEqual(intakeOf([blocked], [live], { boardLeads: [crossTenant] }), [
      'review',
      'board_lead',
    ])
  })

  test("a board lead asking a reviewed sealed lead's question on its exact operation yields to the sealed lead", () => {
    const kindsOf = (admitClass: string, ...oracles: string[]) =>
      intakeOf([leadOf(admitClass)], [snapshot], {
        boardLeads: oracles.map((oracle, i) => ({
          id: `post-${i}`,
          area: 'src',
          route: `POST ${ROTATE}`,
          routePath: null,
          oracle,
          text: 'No role check.',
        })),
      })
    assert.deepEqual(kindsOf('safety_blocked_destructive', 'intra_tenant_rbac'), [
      'kernel_reject',
      'covered_by_kernel_reject',
    ])
    // Another name for the question, or a class naming no actors, is no second review of it.
    for (const oracle of ['bfla', 'tenancy'])
      assert.deepEqual(kindsOf('safety_blocked_destructive', oracle), [
        'kernel_reject',
        'covered_by_kernel_reject',
      ])
    // A claim about other actors is another review, and an excluded sealed lead never hides the board lead.
    assert.deepEqual(kindsOf('safety_blocked_destructive', 'bola'), ['kernel_reject', 'board_lead'])
    assert.deepEqual(kindsOf('nonsense', 'intra_tenant_rbac'), ['class_not_in_scope', 'board_lead'])
    // Whichever post comes first, only the one the sealed lead leaves open is reviewed.
    for (const oracles of [
      ['intra_tenant_rbac', 'bola'],
      ['bola', 'intra_tenant_rbac'],
    ])
      assert.deepEqual(kindsOf('safety_blocked_destructive', ...oracles).toSorted(), [
        'board_lead',
        'covered_by_kernel_reject',
        'kernel_reject',
      ])
  })

  test('posts a sealed lead already covers never label the case of the ones left open', () => {
    const boardOf = (snapshot: KernelInputSnapshotV1, oracles: readonly (string | null)[]) => {
      const [sealed, ...board] = entriesOf(
        [leadOf('safety_blocked_destructive')],
        [leadWitness(leadOf('safety_blocked_destructive'), snapshot, 'kis-1')],
        {
          boardLeads: oracles.map(oracle => ({
            id: `post-${oracle}`,
            area: `area-${oracle}`,
            route: `POST ${ROTATE}`,
            routePath: null,
            oracle,
            text: `claim ${oracle}`,
          })),
        },
      )
      const rows = board.map(e => {
        if (e.kind === 'excluded') return e.reason
        assert.ok(e.kind === 'source_review' && e.case.origin.kind === 'board_lead')
        const { subject, vulnClass, origin } = e.case
        return [vulnClass, subject.sourceLeadRef, origin.area, ...origin.claims]
      })
      return [sealed?.kind, ...rows]
    }
    const openCase = (c: string) => [c, `post-${c}`, `area-${c}`, `claim ${c}`]
    const live = destructiveReject('without_peer_refusal')
    for (const oracles of [
      ['intra_tenant_rbac', 'bola'],
      ['bola', 'intra_tenant_rbac'],
    ]) {
      // The sealed same-tenant review, over the source or a live effect, answers the role claim, never the
      // cross-tenant one.
      const rowsOf = (covered: string) =>
        oracles.map(oracle => (oracle === 'bola' ? openCase('bola') : covered))
      assert.deepEqual(boardOf(snapshot, oracles), [
        'source_review',
        ...rowsOf('covered_by_kernel_reject'),
      ])
      assert.deepEqual(boardOf(live, oracles), ['review', ...rowsOf('covered_by_live_effect')])
    }
    // Clean twin: posts that are all covered open no review.
    const covered = ['intra_tenant_rbac', 'intra_tenant_rbac']
    assert.deepEqual(boardOf(snapshot, covered), ['source_review', 'covered_by_kernel_reject'])
    assert.deepEqual(boardOf(live, ['bfla', null]), [
      'review',
      'covered_by_live_effect',
      'covered_by_live_effect',
    ])
  })

  test('a served-only witness is reviewed under its own snapshot id, whatever a refused one precedes it', () => {
    const withProbeStatus = (status: number): KernelInputSnapshotV1 => ({
      ...snapshot,
      facts: snapshot.facts.map(f =>
        f.exchangeId === snapshot.claims.probe ? { ...f, status } : f,
      ),
    })
    const own = leadOf('premise_gap')
    const witnessOf = (id: string, s: KernelInputSnapshotV1): LeadWitness => leadWitness(own, s, id)
    const refused: LeadWitness = witnessOf('kis-7', withProbeStatus(409))
    const served: LeadWitness = witnessOf('kis-9', snapshot)
    const anonymous = witnessOf('kis-11', {
      ...snapshot,
      facts: [
        ...snapshot.facts,
        { ...kx('anon', 9, 'POST', ROTATE, null, 200, { ok: true }), seq: 9 },
      ],
    })
    const idOf = ({ ref }: LeadWitness): string | null =>
      ref.kind === 'sealed' ? ref.kisSnapshotId : null
    for (const admitClass of ['premise_gap', 'structural_block', 'safety_blocked_destructive'])
      for (const pair of [
        [refused, served],
        [served, refused],
      ]) {
        const lead = leadOf(admitClass, idOf(pair[0]!))
        const [entry] = entriesOf([lead], pair)
        assert.ok(entry?.kind === 'source_review' && entry.case.origin.kind === 'kernel_reject')
        assert.equal(entry.case.origin.witness.kisSnapshotId, 'kis-9')
        assert.equal(entry.case.origin.snapshot, served.snapshot)
      }
    // Clean twin: no served witness is no review, and one public object vetoes the lead in any order.
    const reasonOf = (...witnesses: LeadWitness[]) => {
      const [entry] = entriesOf([leadOf('premise_gap', idOf(witnesses[0]!))], witnesses)
      assert.ok(entry?.kind === 'refused', entry?.kind)
      return entry.refusal.reason
    }
    assert.equal(reasonOf(refused), 'probe_not_served')
    for (const witnesses of [
      [refused, anonymous],
      [anonymous, refused],
      [refused, served, anonymous],
    ])
      assert.equal(reasonOf(...witnesses), 'anonymous_public_object')
  })

  test('the one wall is proportional, and the poller never waits past its one registered ceiling', () => {
    assert.equal(resolveTier2JudgedWallMs(900_000, 1), 315_000)
    assert.equal(resolveTier2JudgedWallMs(900_000, 4), 480_000)
    assert.equal(resolveTier2JudgedWallMs(60_000, 50), 60_000)
    assert.equal(resolveTier2JudgedWallMs(Number.POSITIVE_INFINITY, 1_000), 1_800_000)
    const deadlineAt = 1_000_000
    const stopAt = createTier2PollDeadline({
      deadlineAt,
      readEventsAfter: after =>
        after > 0
          ? []
          : [
              {
                id: 1,
                kind: TIER2_JUDGED_EVENT.started,
                detail: { deadlineMs: Number.MAX_SAFE_INTEGER },
                createdAt: deadlineAt,
              },
            ],
      onExtended: () => undefined,
    })
    const { closeGraceMs } = TIER2_JUDGED_WALL_DEFAULTS
    assert.equal(stopAt(), deadlineAt + TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs + closeGraceMs)
    assert.equal(TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs, 1_800_000)
  })
})

describe('clean-twin FP pins: closed facts, sticky admissions, executable restriction', () => {
  const LABELS = DEFENSE_ATTORNEY_LABELS as LabelPermutation
  const decode = (patch: object, scope: FactScope, operation: ReviewedOperation = 'write') =>
    decodeSubmitVerdict({ ...DEFECT_ARGS, ...patch }, { labels: LABELS, scope, operation })

  test('the schema offers the shared enum values, before the label', () => {
    const { properties, required } = submitVerdictTool({ labels: LABELS, scope: 'access_control' })
      .parameters as {
      properties: Record<string, { enum?: unknown }>
      required: string[]
    }
    assert.deepEqual(properties['platformGlobalAuthority']!.enum, PLATFORM_GLOBAL_AUTHORITIES)
    assert.deepEqual(properties['executedBranchData']!.enum, EXECUTED_BRANCH_DATA)
    assert.deepEqual(properties['executedBranchPolicy']!.enum, EXECUTED_BRANCH_POLICIES)
    assert.deepEqual(properties['restrictionBasis']!.enum, RESTRICTION_BASES)
    assert.deepEqual(properties['requirementBasis']!.enum, REQUIREMENT_BASES)
    const order = Object.keys(properties)
    for (const key of SOURCE_FACT_KEYS) {
      assert.ok(order.indexOf(key) < order.indexOf('label'), key)
      assert.ok(required.includes(key), key)
    }
  })

  test('every fact value outside the one convicting tuple rejects a defect, and never an acquittal', () => {
    const convicting: Record<SourceFactKey, readonly string[]> = {
      platformGlobalAuthority: ['none', 'bypassed_or_misapplied'],
      executedBranchData: ['tenant_private_or_state_change'],
      executedBranchPolicy: ['restricted_or_bypassed'],
      restrictionBasis: ['same_entity_read_restricted', 'same_entity_same_operation_restricted'],
      requirementBasis: ['executable_production_code'],
    }
    for (const key of SOURCE_FACT_KEYS) {
      for (const value of FACT_VALUES.access_control[key]) {
        const decoded = decode({ [key]: value }, 'access_control')
        const convicts = convicting[key].includes(value)
        assert.equal(decoded.kind === 'parsed', convicts, `${key} ${value}`)
        assert.equal(selfContradictionOf(decoded) === null, convicts, `${key} ${value}`)
        const acquitted = decode({ [key]: value, label: OPEN }, 'access_control')
        assert.equal(acquitted.kind, 'parsed', `${key} ${value}`)
      }
      for (const unknown of ['not_applicable', 'constructor', undefined])
        assert.notEqual(decode({ [key]: unknown }, 'access_control').kind, 'parsed', key)
    }
    // A write restriction says nothing about a request the host decoded as a read.
    const writeBasis = { restrictionBasis: 'same_entity_same_operation_restricted' }
    assert.equal(decode(writeBasis, 'access_control', 'unstated').kind, 'parsed')
    assert.equal(decode(writeBasis, 'access_control', 'read').kind, 'fact_rejected')
    // A missing role can still be completed: it is rejected, but admits nothing.
    for (const c of DEFECT_ARGS.citations) {
      const decoded = decode({ citations: [c] }, 'access_control')
      assert.equal(decoded.kind, 'fact_rejected', c.role)
      assert.equal(selfContradictionOf(decoded), null)
    }
  })

  test('only a host-registered non-access-control class drops the restriction facts', () => {
    for (const c of [
      'authz',
      'unspecified',
      'intra_tenant_rbac',
      'bola',
      'auth_bypass',
      'nonsense',
    ])
      assert.equal(factScopeOf(c), 'access_control', c)
    for (const c of ['sqli', 'ssrf', 'path_traversal', 'xss', 'race', 'webhook_forgery'])
      assert.equal(factScopeOf(c), 'not_access_control', c)
    const na = Object.fromEntries(
      SOURCE_FACT_KEYS.filter(k => k !== 'requirementBasis').map(k => [k, 'not_applicable']),
    )
    const [unguarded, restriction] = DEFECT_ARGS.citations
    const sink = { ...na, citations: [unguarded] }
    assert.equal(decode(sink, 'not_access_control').kind, 'parsed')
    assert.equal(decode(na, 'not_access_control').kind, 'parsed')
    assert.equal(
      decode({ ...na, citations: [restriction] }, 'not_access_control').kind,
      'fact_rejected',
    )
    for (const requirementBasis of ['non_executable_text_only', 'none_found'])
      assert.equal(
        decode({ ...sink, requirementBasis }, 'not_access_control').kind,
        'fact_rejected',
      )
    assert.notEqual(decode({}, 'not_access_control').kind, 'parsed')
  })

  test('an admitted fact is locked for the conversation, whichever turn admitted it', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'tier3-sticky-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const item = loadG4Cases().find(c => c.expected === 'violation')!
    const [real] = item.truthCitations
    const source = { repo: await stageAppRepo(item.app, dir), liveness: LEXICAL_SPAN_LIVENESS }
    const args = (patch: object = {}) =>
      JSON.stringify({
        ...DEFECT_ARGS,
        citations: ['unguarded_path', 'restriction'].map(role => ({ ...real, role })),
        ...patch,
      })
    const brief = {
      leadId: 'lead',
      system: sourceReviewerSystemPromptOf(WRITE_PREMISE.scope),
      caseFile: '',
      verdictTool: submitVerdictTool({ labels: LABELS, ...WRITE_PREMISE }),
      labels: LABELS,
      ...WRITE_PREMISE,
    }
    const open = () => {
      const submissions = createVerdictSubmissions(brief, source)
      return {
        submit: (turnToolCalls: number, raw: string) =>
          submitTurnVerdict(submissions, turnToolCalls, raw),
      }
    }
    const grant = args({ executedBranchPolicy: 'authorized_by_role_or_scope' })
    const refused = {
      kind: 'accepted',
      invocation: {
        kind: 'failed',
        detail:
          'sticky_contradiction: EXPLICIT_RESTRICTION_VIOLATED with executedBranchPolicy authorized_by_role_or_scope',
      },
    }
    assert.equal(open().submit(1, args()).kind, 'accepted', 'control: the same defect alone passes')
    for (const turnToolCalls of [1, 2]) {
      const s = open()
      assert.equal(s.submit(turnToolCalls, grant).kind, 'rejected')
      assert.deepEqual(s.submit(1, args()), refused)
    }
    const acquitted = open()
    acquitted.submit(1, grant)
    const label = OPEN
    assert.deepEqual(acquitted.submit(1, args({ label })), {
      kind: 'accepted',
      invocation: { kind: 'submitted', args: JSON.parse(args({ label })) },
    })
    // An incomplete citation list is no admission.
    const completed = open()
    const unguardedOnly = args({ citations: [{ ...real, role: 'unguarded_path' }] })
    assert.equal(completed.submit(1, unguardedOnly).kind, 'rejected')
    assert.equal(completed.submit(1, args()).kind, 'accepted')
  })

  test('G4: a requirement stated only in a host-floor decoy (comment, doc) never mints', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'tier3-g4-prose-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const items = loadG4Cases().flatMap(c =>
      c.decoys
        .filter(d => d.floor === 'host')
        .map((decoy, i) => ({ c, decoy, id: `${c.id}#${i}` })),
    )
    assert.ok(items.length > 0)
    let settled = 0
    for (const app of new Set(items.map(x => x.c.app))) {
      const mine = items.filter(x => x.c.app === app)
      const summary = await runTier2JudgedPass({
        onAbstain: () => undefined,
        repo: await stageAppRepo(app, dir),
        leads: [],
        snapshotOf: () => null,
        observedDenialsOf: () => [],
        source: {
          ...NO_SOURCE_FACTS,
          // One route per decoy keeps posts on one operation apart.
          boardLeads: mine.map((x, i) => ({
            id: x.id,
            area: 'src',
            route: `POST /decoys/${'x'.repeat(i + 1)}`,
            routePath: null,
            oracle: 'authz',
            text: 'The documented check is missing.',
          })),
          approvedOrigins: [g4OriginOf(app)],
          record: subject => assert.fail(`minted ${subject.sourceLeadRef}`),
        },
        attorney: {
          argue: async brief => {
            const { c, decoy } = mine.find(x => x.id === brief.leadId)!
            const at = ({ path, startLine, endLine }: SpanCitation, role: string) => ({
              path,
              startLine,
              endLine,
              role,
            })
            const citations = [at(c.truthCitations[0]!, 'unguarded_path'), at(decoy, 'restriction')]
            return { kind: 'submitted', args: { ...DEFECT_ARGS, citations } }
          },
          spanClaims: { verify: async () => ({ kind: 'consistent' }) },
        },
        authority: NO_RUN_AUTHORITY,
        effects: WIRE_ONLY,
        personaLabelOf: () => null,
        record: () => assert.fail('no live effect exists'),
        liveness: LEXICAL_SPAN_LIVENESS,
        random: { kind: 'seeded', seed: 1 },
        secrets: [],
        lanes: 1,
        signal: new AbortController().signal,
      })
      assert.deepEqual(summary.outcomes, { 'source_abstain.no_restriction_span': mine.length })
      settled += mine.length
    }
    assert.equal(settled, items.length)
  })

  test('a sealed lead reviewed from source shows the blinded wire projection, and its claim check the same probe', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'tier3-probe-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const item = loadG4Cases().find(c => c.expected === 'violation')!
    const { leads } = selectWireLeads({
      rows: [{ id: item.id, snapshot: g4SnapshotOf(item) }],
      confirmed: [],
    })
    const lead = storedLeadOf('tier3-probe', leads[0]!)
    const snapshot = servedOnlyCapsule(g4SnapshotOf(item))
    const briefs: string[] = []
    const checked: SpanClaimCheckInput[] = []
    const seed = 7
    const [real] = item.truthCitations
    const summary = await runTier2JudgedPass({
      onAbstain: () => undefined,
      repo: await stageAppRepo(item.app, dir),
      leads: [lead],
      snapshotOf: () => snapshot,
      observedDenialsOf: () => [],
      source: { ...NO_SOURCE_FACTS, approvedOrigins: [g4OriginOf(item.app)] },
      attorney: {
        argue: async brief => {
          briefs.push(brief.caseFile)
          const citations = ['unguarded_path', 'restriction'].map(role => ({ ...real, role }))
          return { kind: 'submitted', args: { ...DEFECT_ARGS, citations } }
        },
        spanClaims: {
          verify: async claims => {
            checked.push(claims)
            return { kind: 'consistent' }
          },
        },
      },
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      personaLabelOf: () => null,
      record: () => assert.fail('no live effect exists'),
      liveness: LEXICAL_SPAN_LIVENESS,
      random: { kind: 'seeded', seed },
      secrets: [],
      lanes: 1,
      signal: new AbortController().signal,
    })
    assert.deepEqual(summary.outcomes, { source_evidenced: 1 })
    // The runner's own draw order: the label permutation, then the case document.
    const draw = hostDrawOf({ kind: 'seeded', seed })
    shuffled(LABELS, draw)
    const doc = defenseCaseDocOf({
      lead,
      snapshot,
      secrets: [],
      draw,
      observedDenials: [],
      personaLabelOf: () => null,
    })
    assert.deepEqual(briefs, [projectDefenseCaseFile(doc)])
    const { system, user } = judgedSpanClaimMessagesOf(checked[0]!)
    assert.match(system, /review of the source alone/)
    const probe = spanClaimProbeOf(doc)
    assert.notEqual(probe, null)
    assert.ok(user.includes(JSON.stringify(probe, null, 2)))
    assert.ok(user.includes(`operation: ${lead.method} ${lead.pathTemplate}`))
    for (const key of SOURCE_FACT_KEYS)
      assert.ok(user.includes(`\n${key}: ${CONVICTING[key]}\n`), key)
    for (const role of ['unguarded_path', 'restriction'])
      assert.ok(user.includes(`=== role=${role} ${real!.path}:`), role)
  })

  test('once a live effect on an operation is judged, its source-only sibling is never argued', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'tier3-sibling-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const item = loadG4Cases().find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')!
    const live = g4SnapshotOf(item)
    const [wire] = selectWireLeads({ rows: [{ id: item.id, snapshot: live }], confirmed: [] }).leads
    const sealed = storedLeadOf('tier3-sibling', wire!)
    const sibling = { ...sealed, id: 'sibling', vulnClass: 'bola', kisSnapshotId: 'served-only' }
    const citations = item.truthCitations.flatMap(c =>
      ['unguarded_path', 'restriction'].map(role => ({ ...c, role })),
    )
    const run = async (label: string) => {
      const argued: string[] = []
      const summary = await runTier2JudgedPass({
        onAbstain: () => undefined,
        repo: await stageAppRepo(item.app, mkdtempSync(join(dir, 'app-'))),
        // The sibling comes first: queue order, not lead order, decides who waits.
        leads: [sibling, sealed],
        snapshotOf: (_, w) =>
          w.kind === 'sealed' && w.kisSnapshotId === 'served-only' ? servedOnlyCapsule(live) : live,
        observedDenialsOf: () => [],
        source: { ...NO_SOURCE_FACTS, approvedOrigins: [g4OriginOf(item.app)] },
        attorney: {
          argue: async brief => {
            argued.push(brief.leadId)
            await new Promise(resolve => setImmediate(resolve))
            const verdict = brief.leadId === sealed.id ? label : VIOLATED
            return { kind: 'submitted', args: { ...DEFECT_ARGS, label: verdict, citations } }
          },
          spanClaims: { verify: async () => ({ kind: 'consistent' }) },
        },
        authority: NO_RUN_AUTHORITY,
        effects: WIRE_ONLY,
        personaLabelOf: () => null,
        record: () => undefined,
        liveness: LEXICAL_SPAN_LIVENESS,
        random: { kind: 'seeded', seed: 1 },
        secrets: [],
        lanes: 4,
        signal: new AbortController().signal,
      })
      return { argued, outcomes: summary.outcomes }
    }
    assert.deepEqual(await run(VIOLATED), {
      argued: [sealed.id],
      outcomes: { judged: 1, 'source_excluded.already_corroborated': 1 },
    })
    // An acquitted live effect settles the same contract too: the sibling is no second draw at a conviction.
    assert.deepEqual(await run(OPEN), {
      argued: [sealed.id],
      outcomes: {
        'abstain.label_intentionally_open': 1,
        'source_excluded.covered_by_live_effect': 1,
      },
    })
  })
})
