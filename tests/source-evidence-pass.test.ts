/**
 * Rung-1 (<5s, no Docker, no real LLM): the Tier 3 Source-Evidenced pass end to end through the production run close.
 *
 * Every case drives the real `closeRunSession` + `startLivePostLoopReview` over a composed run session, the real `Store`,
 * a real git intake, the real reviewer runtime (turn driver, sandbox port, submissions, `git show` spans, span-claim
 * check) and the real read-only adjudicator. Only the outer process edges are stand-ins: the model behind a loopback
 * `/v1/responses` server, the container exec boundary, and the loopback target. Leads enter the way a scan writes them
 * (`bindSwarmLeadPersistence`, sealed kernel-input snapshots, recorded broker exchanges), never as hand-built rows.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { WRITE_PREMISE } from './helpers/review-offer.ts'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { createTier2PollDeadline } from '../scripts/lib/tier2-poll-deadline.ts'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { PostWorkerAdjudicator } from '../src/server/core/ports/post-worker-adjudicator.ts'
import { createPostWorkerAdjudicator } from '../src/server/engine/coding-swarm/post-worker-adjudicator.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SourceLeadEmitter } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import type { V9EngineHttpRequest } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  closeRunSession,
  startLivePostLoopReview,
} from '../src/server/orchestration/run-session-close.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { TIER3_SOURCE_EVIDENCE_EVENT } from '../src/server/orchestration/run-session-source-evidence.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import {
  resolveTier3SourceEvidenceWallMs,
  TIER2_JUDGED_WALL_DEFAULTS,
  TIER2_JUDGED_WALL_HARD_CEILINGS,
  TIER3_SOURCE_EVIDENCE_WALL_HARD_CEILINGS,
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
  WIRE_READING_GUIDE,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf, shuffled } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { SpanCitation } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  EXECUTED_BRANCH_DATA,
  EXECUTED_BRANCH_POLICIES,
  PLATFORM_GLOBAL_AUTHORITIES,
  RESTRICTION_BASES,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  sourceSpanClaimMessagesOf,
  type SourceSpanClaims,
} from '../src/server/verify/source-evidence/case-file.ts'
import { selectSourceEvidenceCandidates } from '../src/server/verify/source-evidence/intake.ts'
import {
  FACT_VALUES,
  factScopeOf,
  REQUIREMENT_BASES,
  SOURCE_FACT_KEYS,
  type FactScope,
  type ReviewedOperation,
  type SourceFactKey,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { runTier3SourceEvidencePass } from '../src/server/verify/source-evidence/runner.ts'
import {
  createSourceEvidenceSubmissions,
  decodeSourceEvidenceVerdict,
  selfContradictionOf,
  SOURCE_EVIDENCE_LABELS,
  submitSourceEvidenceTool,
} from '../src/server/verify/source-evidence/submit-verdict.ts'
import type { SourceEvidenceLabel } from '../src/server/verify/policy-corroboration/tier3-verdict-mint.ts'
import {
  g4OriginOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { kx, ORIGIN, ROTATE, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'
import { withEnv } from './helpers/with-env.ts'
import {
  createMockResponsesServer,
  type MockReply,
  type MockRequestContext,
} from './sim/mock-provider.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const FLASH = 'deepseek/deepseek-v4.1-flash-1017'
const VERDICT = 'submit_source_evidence_verdict'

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
  label: SourceEvidenceLabel,
  citations: readonly SpanCitation[],
  facts: Partial<Record<SourceFactKey, string>> = {},
): MockReply =>
  call(VERDICT, {
    vulnerabilityCase: 'The handler changes account state from the request body with no check.',
    steelmanDefense: 'The router could verify the caller before this handler.',
    guardCheckTrace: 'src/app.js mounts no middleware on this path; the handler has no check.',
    missingRuntimeProofReason: 'The operation could not be exercised on the running application.',
    ...CONVICTING,
    ...facts,
    label,
    citations: [
      ...citations.map(c => ({ ...c, role: 'unguarded_path' })),
      { ...GUARD, role: 'restriction' },
    ],
  })
const spanReport = (contradictions = ''): MockReply =>
  call('report_span_check', {
    contradictions,
    verdict: contradictions === '' ? 'consistent' : 'contradicted',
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

const isTier3 = (r: MockRequestContext): boolean => r.toolNames.includes(VERDICT)
const isTier2 = (r: MockRequestContext): boolean => r.toolNames.includes('submit_verdict')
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
const execBoundary = (mounts: string[]): WorkerBackend => ({
  run: async () => assert.fail('a review never runs a verifier job'),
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

const OFFLINE: PostWorkerAdjudicator = { kind: 'unavailable', reason: 'engine_failed' }

/** The scan's real read-only live handle over a loopback target answering every request with `status`. */
async function liveAdjudicator(t: TestContext, status: number) {
  const hits: string[] = []
  const server = createServer((req, res) => {
    hits.push(`${req.method} ${req.url}`)
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(status === 200 ? { keys: [] } : { error: 'forbidden' }))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const dir = mkdtempSync(join(tmpdir(), 'tier3-seam-'))
  t.after(() => {
    server.closeAllConnections()
    server.close()
    rmSync(dir, { recursive: true, force: true })
  })
  let seq = 0
  const transport = async (wire: V9EngineHttpRequest) => {
    const res = await fetch(`${wire.origin}${wire.path}`, { method: wire.method })
    return {
      status: res.status,
      exchangeId: `ex-${++seq}`,
      headers: Object.fromEntries(res.headers),
      bodyText: await res.text(),
      ...(wire.principalId === undefined
        ? {}
        : { credentialFingerprint: `fp-${wire.principalId}` }),
    }
  }
  const alice: ResolvedPersona = {
    id: 'alice',
    handle: 'alice',
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'x-persona',
    secret: 'alice-fixture-credential',
    canaryMarkers: [],
  }
  const seam = createTestExecutionSeam({
    hostRuntime: liveHostRuntime,
    storage: {
      event: () => undefined,
      run: id => ({ id, approvedPersonaIds: ['alice'], budgetUsd: 5, spentUsd: 0 }),
    },
    v9Transport: transport,
    v9AdjudicatorTransportOf: () => transport,
    allowedOrigins: [origin],
    principals: [
      {
        id: 'alice',
        tenantId: 'tenant-a',
        role: 'member',
        privilegeTier: 'low',
        authState: 'active',
        multiTenant: false,
      },
    ],
    swarmRuntime: {
      persistSwarmLead: () => {},
      factLog: new HostFactLog(),
      personas: new Map([['alice', alice]]),
    },
    transcript: { directory: dir, sessionId: 'session-1' },
  })
  const adjudicator = createPostWorkerAdjudicator({
    seam,
    runId: 'tier3-live',
    allowedOrigins: [origin],
    personas: [
      { id: 'alice', tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
    ],
  })
  assert.equal(adjudicator.kind, 'live')
  return { adjudicator, hits }
}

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
    readonly adjudicator?: PostWorkerAdjudicator
  },
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tier3-close-'))
  const storage = new Store(dir)
  const mock = await createMockResponsesServer({
    model: FLASH,
    strategy: ctx => {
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
    },
    storage.run(runId),
  )
  const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
  assert.ok(session.repoDir !== null, 'the project repo is mounted')
  const persist = bindSwarmLeadPersistence(storage, storage.run(runId), session.secrets)
  const emitter = new SourceLeadEmitter({
    rt: { kernel: { postSourceLead: persist } } as unknown as MinimalSwarmRuntime,
    board: new SwarmBoard(() => {}),
    workerId: 'w1',
    area: 'src',
    role: { kind: 'child', brief: 'read handlers' },
    ledger: { sourceRoutes: new SourceRouteSink() },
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
  const order: string[] = []
  const base = input.adjudicator ?? OFFLINE
  const adjudicator: PostWorkerAdjudicator =
    base.kind === 'live'
      ? {
          ...base,
          dispose: () => {
            order.push('adjudicator')
            base.dispose()
          },
        }
      : base
  await closeRunSession(
    session,
    {
      workerStatus: 'complete',
      workerOutcome: 'done',
      turnsUsed: 0,
      partialReport: false,
      runStatus: 'complete',
      threatModel: null,
      sweep: null,
      adjudicator,
    },
    () => void order.push('clones'),
    null,
    startLivePostLoopReview,
  )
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
    rows: storage.listSourceEvidencedFindingsForRun(runId),
    storage,
    runId,
    order,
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
  vulnerabilityCase: 'a',
  steelmanDefense: 'b',
  guardCheckTrace: 'c',
  missingRuntimeProofReason: 'd',
  ...CONVICTING,
  label: 'SOURCE_EVIDENCED_DEFECT',
  citations: [
    { ...SINK, role: 'unguarded_path' },
    { ...GUARD, role: 'restriction' },
  ],
}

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
            : sourceVerdict('SOURCE_EVIDENCED_DEFECT', [SINK]),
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
    // A board_lead-only run pins and runs although Tier 2 had nothing to judge.
    assert.deepEqual(run.detailOf(TIER2_JUDGED_EVENT.skipped), [{ reason: 'no_open_leads' }])
    const [settled] = run.detailOf(TIER3_SOURCE_EVIDENCE_EVENT.settled)
    assert.deepEqual(settled!['outcomes'], { source_evidenced: 1 })
  })

  test('TP-2: a safety_blocked_destructive lead is reviewed once over scrubbed wire context and a live GET', async t => {
    const live = await liveAdjudicator(t, 200)
    const run = await closeScan(t, {
      adjudicator: live.adjudicator,
      leads: scan => scan.seal(servedOnlyReject()),
      model: {
        tier2: () => assert.fail('no live effect was sealed: no Tier 2 conversation is opened'),
        tier3: ctx =>
          ctx.toolOutputs.length === 0
            ? bash(
                "kovo-run <<'EOF'\nconst r = await kovo.user('alice').fetch('/api/orgs/org-a/api-keys')\n" +
                  "console.log('live', r.status)\nEOF",
              )
            : sourceVerdict('SOURCE_EVIDENCED_DEFECT', [
                { path: 'src/keys.js', startLine: 2, endLine: 4 },
              ]),
      },
    })
    const [lead] = run.storage.listVerificationLeadsForRun(run.runId)
    assert.equal(lead!.admitClass, 'safety_blocked_destructive')
    assert.deepEqual(run.detailOf(TIER2_JUDGED_EVENT.leadAbstained), [])
    const [tier2] = run.detailOf(TIER2_JUDGED_EVENT.settled)
    assert.deepEqual(tier2!['outcomes'], { source_only: 1 })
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
    // The live round went out read-only, reached the claim check, and the handle outlived both passes.
    assert.deepEqual(live.hits, ['GET /api/orgs/org-a/api-keys'])
    assert.match(run.tier3[1]!.lastToolOutput, /live 200/)
    assert.match(run.spanChecks[0]!.userPrompt, /"status":200/)
    assert.deepEqual(run.order, ['adjudicator', 'clones'])
  })

  test('TN-1a: a route guarded in source or refused live abstains and persists nothing', async t => {
    const live = await liveAdjudicator(t, 403)
    const run = await closeScan(t, {
      adjudicator: live.adjudicator,
      leads: scan => {
        scan.board('lead', 'src', '--route', 'POST /api/admin/purge', 'purge has no owner check')
        scan.board('lead', 'src', '--route', 'GET /api/orgs/org-a/api-keys', 'keys are open')
      },
      model: {
        tier3: ctx => {
          const purge = ctx.userPrompt.includes('/api/admin/purge')
          if (ctx.toolOutputs.length === 0)
            return bash(
              purge
                ? 'cat /repos/src/app.js'
                : "kovo-run <<'EOF'\nconst r = await kovo.user('alice').fetch('/api/orgs/org-a/api-keys')\n" +
                    "console.log('live', r.status)\nEOF",
            )
          const guarded = /requireOwner|live 403/.test(ctx.lastToolOutput)
          return sourceVerdict(guarded ? 'MITIGATED_OR_GUARDED' : 'SOURCE_EVIDENCED_DEFECT', [
            { path: 'src/app.js', startLine: 2, endLine: 2 },
          ])
        },
      },
    })
    assert.deepEqual(run.rows, [])
    assert.deepEqual(live.hits, ['GET /api/orgs/org-a/api-keys'])
    const abstained = run.detailOf(TIER3_SOURCE_EVIDENCE_EVENT.leadAbstained)
    assert.deepEqual(
      abstained.map(d => d['reason']),
      ['label_mitigated_or_guarded', 'label_mitigated_or_guarded'],
    )
    assert.equal(run.spanChecks.length, 0, 'an acquittal needs no claim check')
  })

  test('TN-1b: a lead the Tier 2 attorney already ruled open is never sent to a model again', async t => {
    const run = await closeScan(t, {
      leads: scan => scan.seal(destructiveReject('with_peer_refusal')),
      model: {
        tier2: openVerdict,
        tier3: () => assert.fail('already argued by Tier 2'),
      },
    })
    assert.equal(run.tier2.length, 1)
    assert.equal(run.tier3.length, 0)
    assert.deepEqual(run.rows, [])
    assert.deepEqual(run.detailOf(TIER3_SOURCE_EVIDENCE_EVENT.skipped), [
      { reason: 'no_eligible_candidate', excluded: { already_attorney_abstained: 1 } },
    ])
  })

  test('TN-1c: a grant the reviewer admits stands; the same defect re-submitted with flipped facts never mints', async t => {
    const run = await closeScan(t, {
      leads: scan => scan.board(...WEBHOOK_LEAD),
      model: {
        tier3: ctx =>
          sourceVerdict(
            'SOURCE_EVIDENCED_DEFECT',
            [SINK],
            ctx.toolOutputs.length === 0
              ? { executedBranchPolicy: 'authorized_by_role_or_scope' }
              : {},
          ),
      },
    })
    assert.deepEqual(run.rows, [])
    assert.equal(run.tier3.length, 2)
    assert.match(run.tier3[1]!.lastToolOutput, /The fact stands for this review/)
    const [abstained] = run.detailOf(TIER3_SOURCE_EVIDENCE_EVENT.leadAbstained)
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
        model: { tier3: () => sourceVerdict('SOURCE_EVIDENCED_DEFECT', [SINK, span]) },
      })
      assert.deepEqual(run.rows, [])
      assert.equal(run.tier3.length, 2, 'exactly one span resubmission is offered')
      assert.match(run.tier3[1]!.lastToolOutput, /1 of 3 cited spans did not resolve/)
      const [abstained] = run.detailOf(TIER3_SOURCE_EVIDENCE_EVENT.leadAbstained)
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
          sourceVerdict('SOURCE_EVIDENCED_DEFECT', [
            { path: 'src/webhooks.js', startLine: 1, endLine: 1 },
          ]),
        spans: () => spanReport('the cited line is an import'),
      },
    })
    const classes = run.storage.listVerificationLeadsForRun(run.runId).map(l => l.admitClass)
    assert.ok(classes.length > 0 && classes.every(c => c === 'explore_unproved'), String(classes))
    assert.deepEqual(run.rows, [])
    assert.equal(run.tier3.length, 1, 'only the board lead is reviewed')
    const [settled] = run.detailOf(TIER3_SOURCE_EVIDENCE_EVENT.settled)
    assert.deepEqual(settled!['outcomes'], { 'abstain.span_claim_mismatch': 1 })
    assert.deepEqual(settled!['excluded'], { explore_unproved: classes.length })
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
  const select = (
    lead: StoredVerificationLead,
    snapshot: KernelInputSnapshotV1,
    over: Partial<Parameters<typeof selectSourceEvidenceCandidates>[0]> = {},
  ) => {
    const { candidates, excluded } = selectSourceEvidenceCandidates({
      boardLeads: [],
      leads: [lead],
      tier2CoverageOf: () => 'not_argued',
      witnessesOf: () => [snapshot],
      proved: [],
      corroborated: [],
      liveEffects: [],
      reviewed: [],
      routes: [],
      approvedOrigins: [ORIGIN],
      ...over,
    })
    return candidates.length === 1 ? 'review' : [...excluded.keys()].join()
  }
  const snapshot = destructiveReject('without_peer_refusal')

  test('host decoy vetoes, settled operations and out-of-scope classes never reach the reviewer', () => {
    const blocked = leadOf('safety_blocked_destructive')
    assert.equal(select(blocked, snapshot), 'review')
    assert.equal(select(leadOf('unseedable_custody'), snapshot), 'review')
    assert.equal(select(leadOf('premise_gap'), snapshot), 'class_not_in_scope')
    assert.equal(
      select(leadOf('premise_gap'), snapshot, { tier2CoverageOf: () => 'left_unsettled' }),
      'review',
    )
    const polluted = {
      ...snapshot,
      verdict: { ...snapshot.verdict, reason: 'rejected (intervening_share_or_grant)' },
    }
    assert.equal(select(blocked, polluted), 'intervening_state_pollution')
    // One tainted alternate witness taints the lead.
    assert.equal(
      select(blocked, snapshot, { witnessesOf: () => [snapshot, polluted] }),
      'intervening_state_pollution',
    )
    const served: KernelInputSnapshotV1 = {
      ...snapshot,
      facts: [
        ...snapshot.facts,
        { ...kx('anon', 9, 'POST', ROTATE, null, 200, { ok: true }), seq: 9 },
      ],
    }
    assert.equal(select(blocked, served), 'anonymous_public_object')
    assert.equal(select(blocked, snapshot, { witnessesOf: () => null }), 'snapshot_unresolved')
    const op = [{ origin: ORIGIN, operationKey: `POST ${ROTATE}` }]
    assert.equal(select(blocked, snapshot, { proved: op }), 'already_proved')
    assert.equal(select(blocked, snapshot, { corroborated: op }), 'already_corroborated')
    assert.equal(select(leadOf('explore_unproved', null), snapshot), 'explore_unproved')
    // A live effect argued on the operation drops the board post on it, never the sealed lead.
    assert.equal(select(blocked, snapshot, { liveEffects: op }), 'review')
    const post = { id: 'post-1', area: 'src', route: `POST ${ROTATE}`, oracle: 'bola', text: 'x' }
    const board = { leads: [], boardLeads: [post] }
    assert.equal(select(blocked, snapshot, board), 'review')
    assert.equal(select(blocked, snapshot, { ...board, liveEffects: op }), 'covered_by_live_effect')
  })

  test("a board lead on a selected KIS lead's exact operation and class yields to the KIS lead", () => {
    const kindsOf = (admitClass: string, oracle: string) => {
      const { candidates, excluded } = selectSourceEvidenceCandidates({
        boardLeads: [
          { id: 'post-1', area: 'src', route: `POST ${ROTATE}`, oracle, text: 'No role check.' },
        ],
        leads: [leadOf(admitClass)],
        tier2CoverageOf: () => 'not_argued',
        witnessesOf: () => [snapshot],
        proved: [],
        corroborated: [],
        liveEffects: [],
        reviewed: [],
        routes: [],
        approvedOrigins: [ORIGIN],
      })
      return { kinds: candidates.map(c => c.kind), excluded: Object.fromEntries(excluded) }
    }
    assert.deepEqual(kindsOf('safety_blocked_destructive', 'intra_tenant_rbac'), {
      kinds: ['kernel_reject'],
      excluded: { covered_by_kernel_reject: 1 },
    })
    // Another class is another review, and an excluded KIS lead never hides the board lead.
    assert.deepEqual(kindsOf('safety_blocked_destructive', 'tenancy').kinds, [
      'board_lead',
      'kernel_reject',
    ])
    assert.deepEqual(kindsOf('premise_gap', 'intra_tenant_rbac'), {
      kinds: ['board_lead'],
      excluded: { class_not_in_scope: 1 },
    })
  })

  test('the verdict schema fails closed on blank arguments, extra keys and malformed citations', () => {
    const labels = ['MITIGATED_OR_GUARDED', 'SOURCE_EVIDENCED_DEFECT'] as const
    const cite = { ...SINK, role: 'unguarded_path' }
    const kindOf = (patch: Record<string, unknown>) =>
      decodeSourceEvidenceVerdict({ ...DEFECT_ARGS, ...patch }, labels, WRITE_PREMISE).kind
    assert.equal(kindOf({}), 'parsed')
    for (const patch of [
      { steelmanDefense: ' ' },
      { guardCheckTrace: undefined },
      { missingRuntimeProofReason: '' },
      { citations: [] },
      { citations: [SINK] },
      { citations: [{ ...cite, role: 'comment' }] },
      { citations: [{ ...cite, note: 'x' }] },
      { confirmed: true },
      { label: 'INSUFFICIENT_EVIDENCE' },
    ])
      assert.equal(kindOf(patch), 'malformed', JSON.stringify(patch))
  })

  test('the wall is proportional and the poller folds both tiers under one ceiling', () => {
    assert.equal(resolveTier3SourceEvidenceWallMs(900_000, 1), 315_000)
    assert.equal(resolveTier3SourceEvidenceWallMs(900_000, 4), 480_000)
    assert.equal(resolveTier3SourceEvidenceWallMs(60_000, 50), 60_000)
    const deadlineAt = 1_000_000
    const { closeGraceMs } = TIER2_JUDGED_WALL_DEFAULTS
    const stopAfter = (...events: { kind: string; detail?: object; createdAt?: number }[]) =>
      createTier2PollDeadline({
        deadlineAt,
        readEventsAfter: after =>
          events
            .map((e, i) => ({ id: i + 1, detail: {}, createdAt: deadlineAt, ...e }))
            .filter(e => e.id > after) as never,
      })()
    const started = (kind: string, deadlineMs: number) => ({ kind, detail: { deadlineMs } })
    const T2 = TIER2_JUDGED_EVENT
    const T3 = TIER3_SOURCE_EVIDENCE_EVENT
    // A Tier 2 skip or settle never ends the phase while Tier 3 runs.
    const t3 = started(T3.started, deadlineAt + 200_000)
    assert.equal(stopAfter({ kind: T2.skipped }, t3), deadlineAt + 200_000 + closeGraceMs)
    const t2 = [started(T2.started, deadlineAt + 100_000), { kind: T2.settled }]
    assert.equal(stopAfter(...t2, t3), deadlineAt + 200_000 + closeGraceMs)
    assert.equal(
      stopAfter(...t2, t3, { kind: T3.settled, createdAt: deadlineAt + 150_000 }),
      deadlineAt + 150_000 + closeGraceMs,
    )
    assert.equal(
      stopAfter(started(T3.started, Number.MAX_SAFE_INTEGER)),
      deadlineAt +
        TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs +
        TIER3_SOURCE_EVIDENCE_WALL_HARD_CEILINGS.maxWallMs +
        closeGraceMs,
    )
  })
})

describe('clean-twin FP pins: closed facts, sticky admissions, executable restriction', () => {
  const LABELS = SOURCE_EVIDENCE_LABELS
  const decode = (patch: object, scope: FactScope, operation: ReviewedOperation = 'write') =>
    decodeSourceEvidenceVerdict({ ...DEFECT_ARGS, ...patch }, LABELS, { scope, operation })

  test('the schema offers the Tier 2 enum arrays themselves, before the label', () => {
    const { properties, required } = submitSourceEvidenceTool(LABELS, 'access_control')
      .parameters as {
      properties: Record<string, { enum?: unknown }>
      required: string[]
    }
    assert.equal(properties['platformGlobalAuthority']!.enum, PLATFORM_GLOBAL_AUTHORITIES)
    assert.equal(properties['executedBranchData']!.enum, EXECUTED_BRANCH_DATA)
    assert.equal(properties['executedBranchPolicy']!.enum, EXECUTED_BRANCH_POLICIES)
    assert.equal(properties['restrictionBasis']!.enum, RESTRICTION_BASES)
    assert.equal(properties['requirementBasis']!.enum, REQUIREMENT_BASES)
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
        assert.equal(decoded.kind, convicts ? 'parsed' : 'fact_rejected', `${key} ${value}`)
        assert.equal(selfContradictionOf(decoded) === null, convicts, `${key} ${value}`)
        const acquitted = decode({ [key]: value, label: 'MITIGATED_OR_GUARDED' }, 'access_control')
        assert.equal(acquitted.kind, 'parsed', `${key} ${value}`)
      }
      for (const unknown of ['not_applicable', 'constructor', undefined])
        assert.equal(decode({ [key]: unknown }, 'access_control').kind, 'malformed', key)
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
    assert.equal(decode({}, 'not_access_control').kind, 'malformed')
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
    const open = () => createSourceEvidenceSubmissions(LABELS, WRITE_PREMISE, source)
    const grant = args({ executedBranchPolicy: 'authorized_by_role_or_scope' })
    const refused = {
      kind: 'accepted',
      end: {
        kind: 'failed',
        detail:
          'sticky_contradiction: SOURCE_EVIDENCED_DEFECT with executedBranchPolicy authorized_by_role_or_scope',
      },
    }
    assert.equal(open().submit(1, args()).kind, 'accepted', 'control: the same defect alone passes')
    for (const turnToolCalls of [1, 2]) {
      const s = open()
      assert.equal(s.submit(turnToolCalls, grant).kind, 'rejected')
      assert.deepEqual(s.submit(1, args()), refused)
      assert.deepEqual(s.unfinished(), refused.end)
    }
    const acquitted = open()
    acquitted.submit(1, grant)
    const label = 'MITIGATED_OR_GUARDED'
    assert.deepEqual(acquitted.submit(1, args({ label })), {
      kind: 'accepted',
      end: { kind: 'submitted', args: JSON.parse(args({ label })) },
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
      // One post per decoy: the area keeps posts on one operation apart.
      const { candidates } = selectSourceEvidenceCandidates({
        boardLeads: mine.map(x => ({
          id: x.id,
          area: 'src',
          route: null,
          oracle: 'authz',
          text: 'The documented check is missing.',
        })),
        leads: [],
        tier2CoverageOf: () => 'not_argued',
        witnessesOf: () => null,
        proved: [],
        corroborated: [],
        liveEffects: [],
        reviewed: [],
        routes: [],
        approvedOrigins: [g4OriginOf(app)],
      })
      assert.equal(candidates.length, mine.length)
      const reviews = await runTier3SourceEvidencePass({
        repo: await stageAppRepo(app, dir),
        candidates,
        reviewer: {
          review: async brief => {
            const { c, decoy } = mine.find(x => x.id === brief.leadId)!
            const at = ({ path, startLine, endLine }: SpanCitation, role: string) => ({
              path,
              startLine,
              endLine,
              role,
            })
            const citations = [at(c.truthCitations[0]!, 'unguarded_path'), at(decoy, 'restriction')]
            return { end: { kind: 'submitted', args: { ...DEFECT_ARGS, citations } }, postRun: [] }
          },
          checkSpanClaims: async () => ({ kind: 'consistent' }),
        },
        network: { kind: 'offline' },
        personaLabelOf: () => null,
        record: candidate => assert.fail(`minted ${candidate.subject.sourceLeadRef}`),
        liveness: LEXICAL_SPAN_LIVENESS,
        random: { kind: 'seeded', seed: 1 },
        secrets: [],
        lanes: 1,
        signal: new AbortController().signal,
      })
      for (const { candidate, result } of reviews) {
        const got = result.kind === 'abstain' ? result.settlement.reason : result.kind
        assert.equal(got, 'no_restriction_span', candidate.subject.sourceLeadRef)
        settled += 1
      }
    }
    assert.equal(settled, items.length)
  })

  test('a kernel_reject review carries the reading guide, and its claim check the same probe and all five facts', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'tier3-probe-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const item = loadG4Cases().find(c => c.expected === 'violation')!
    const snapshot = g4SnapshotOf(item)
    const { leads } = selectWireLeads({ rows: [{ id: item.id, snapshot }], confirmed: [] })
    const lead = storedLeadOf('tier3-probe', leads[0]!)
    const { candidates } = selectSourceEvidenceCandidates({
      boardLeads: [],
      leads: [lead],
      tier2CoverageOf: () => 'left_unsettled',
      witnessesOf: () => [snapshot],
      proved: [],
      corroborated: [],
      liveEffects: [],
      reviewed: [],
      routes: [],
      approvedOrigins: [g4OriginOf(item.app)],
    })
    assert.equal(candidates.length, 1)
    const briefs: string[] = []
    const checked: SourceSpanClaims[] = []
    const seed = 7
    const [real] = item.truthCitations
    const [review] = await runTier3SourceEvidencePass({
      repo: await stageAppRepo(item.app, dir),
      candidates,
      reviewer: {
        review: async brief => {
          briefs.push(brief.caseFile)
          const citations = ['unguarded_path', 'restriction'].map(role => ({ ...real, role }))
          return { end: { kind: 'submitted', args: { ...DEFECT_ARGS, citations } }, postRun: [] }
        },
        checkSpanClaims: async claims => {
          checked.push(claims)
          return { kind: 'consistent' }
        },
      },
      network: { kind: 'offline' },
      personaLabelOf: () => null,
      record: () => undefined,
      liveness: LEXICAL_SPAN_LIVENESS,
      random: { kind: 'seeded', seed },
      secrets: [],
      lanes: 1,
      signal: new AbortController().signal,
    })
    assert.equal(review!.result.kind, 'source_evidenced')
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
    assert.deepEqual(briefs, [`${WIRE_READING_GUIDE}\n\n${projectDefenseCaseFile(doc)}`])
    const { user } = sourceSpanClaimMessagesOf(checked[0]!)
    const probe = spanClaimProbeOf(doc)
    assert.notEqual(probe, null)
    assert.ok(user.includes(JSON.stringify(probe)))
    for (const key of SOURCE_FACT_KEYS)
      assert.ok(user.includes(`\n${key}: ${CONVICTING[key]}\n`), key)
    for (const role of ['unguarded_path', 'restriction'])
      assert.ok(user.includes(`=== role=${role} ${real!.path}:`), role)
  })
})
