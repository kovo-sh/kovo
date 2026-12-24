/**
 * Rung-1 (<5s, no Docker, no real LLM): `scripts/replay-phase2-on-run.mts` replays the production Phase 2 over a recorded
 * run and never writes the recorded store.
 *
 * The recorded run is written by the real `Store` and lead settlement. It stays open while it is replayed, as under a live
 * Kovo server: its process lock is held and its last rows are only in the `-wal`. Only the outer edges are stand-ins: the
 * model behind a loopback `/v1/responses` server, the container exec boundary and the loopback target.
 */
import assert from 'node:assert/strict'
import { execFile, execFileSync, spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import {
  runPhase2Replay,
  type Phase2ReplayEdges,
  type Phase2ReplayMode,
  type Phase2Scorecard,
} from '../scripts/replay-phase2-on-run.mts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { createConfirmedOperationLedger } from '../src/server/verify/leads/lead-admission.ts'
import { saveKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { ORIGIN, ROTATE, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'
import {
  createMockResponsesServer,
  type MockReply,
  type MockRequestContext,
} from './sim/mock-provider.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'replay-phase2-on-run.mts')
const FLASH = 'deepseek/deepseek-v4.1-flash-1017'
const PERSONA_SECRET = 'member-a-fixture-credential'

const FILES = {
  'src/webhooks.js': [
    'export function billingWebhook(req, res) {',
    '  // TODO verify the provider signature',
    '  accounts.credit(req.body.accountId, req.body.amount)',
    '  return res.status(204).end()',
    '}',
    '',
  ].join('\n'),
  'src/keys.js': [
    'export function rotateKeys(req, res) {',
    '  return res.json(keys.rotate(req.params.org))',
    '}',
    'export function listKeys(req, res) {',
    '  if (!req.user.isOwnerOf(req.params.org)) return res.status(403).end()',
    '  return res.json(keys.list(req.params.org))',
    '}',
    '',
  ].join('\n'),
}

/** Board leads: one real defect, two decoys, one the sealed lead already covers and one naming no operation. */
const BOARD = [
  ['POST /api/webhooks/billing', 'authz', 'Credits an account with no signature check.'],
  ['GET /api/orgs/org-a/api-keys', 'authz', 'Lists keys of any organization.'],
  ['POST /api/webhooks/audit', 'authz', 'Audit webhook is unsigned.'],
  [`POST ${ROTATE}`, 'bola', 'Any member rotates the keys.'],
  [null, null, 'Something about sessions looks odd.'],
] as const

/** The operator's own replay settings never reach a test. */
const env = withEnv({
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
  KOVO_CREDENTIALS_DIR: undefined,
  KOVO_TIER2_ATTORNEY_PROFILE: undefined,
})
after(() => env[Symbol.dispose]())

interface Recorded {
  readonly root: string
  /** The replay's scratch dir (`KOVO_TMPDIR`), this run's own. */
  readonly scratch: string
  readonly db: string
  readonly repo: string
  readonly runId: string
  readonly storage: Store
  /** Clones left behind in the scratch dir. */
  readonly clones: () => string[]
  /** Fails unless the recorded store's files are byte for byte what they were when recorded. */
  readonly assertUntouched: () => void
}

/** `modelEndpoint: null` records a run whose store names no model profile. */
async function recordRun(
  t: TestContext,
  input: { readonly origin: string; readonly modelEndpoint: string | null },
): Promise<Recorded> {
  const root = mkdtempSync(join(tmpdir(), 'replay-phase2-test-'))
  const scratch = join(root, 'scratch')
  const repo = join(root, 'repo')
  for (const [path, text] of Object.entries(FILES)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  for (const args of [
    ['init', '-q'],
    ['add', '.'],
    ['commit', '-qm', 'fixture'],
  ])
    execFileSync('git', ['-C', repo, ...identity, ...args], { stdio: 'ignore' })
  const storage = new Store(join(root, 'data'))
  t.after(() => {
    storage.close()
    rmSync(root, { recursive: true, force: true })
  })
  if (input.modelEndpoint !== null)
    await saveModelProfile(
      {
        name: 'loopback',
        endpoint: input.modelEndpoint,
        model: FLASH,
        protocol: 'responses',
        key: 'sk-synthetic-loopback-key',
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )
  const { runId } = await setupApprovedRun(storage, {
    seeds: [input.origin],
    personas: [
      {
        handle: 'member_a',
        roleLabel: 'member',
        authKind: 'header',
        headerName: 'x-persona',
        secret: PERSONA_SECRET,
      },
    ],
  })
  const snapshot = JSON.parse(strippedSnapshotRow().snapshotJson)
  assert.ok(saveKernelInputSnapshot(storage, snapshot, { runId }).saved)
  settleRunSessionLeads(
    { storage, trace: createSeamTrace() },
    { id: runId },
    createConfirmedOperationLedger(),
  )
  const post = bindSwarmLeadPersistence(storage, storage.run(runId), [])
  for (const [route, oracle, text] of BOARD)
    post({
      ...{ workerId: 'w1', mode: 'child', area: 'src', targetArea: 'src', source: 'board_lead' },
      ...{ route, oracle, text },
    })
  // A finished run that spent its whole operator budget: the replay reopens both on its clone.
  storage.updateRun(runId, { status: 'complete', phase: 'complete' })
  storage.updateRun(runId, { spentUsd: storage.run(runId).budgetUsd })
  storage.flushNow()
  const db = join(root, 'data', 'kovo.sqlite')
  assert.ok(statSync(`${db}-wal`).size > 0, 'the last rows are only in the write-ahead log')
  const digest = (): unknown[] =>
    [db, `${db}-wal`].map(f => {
      const { size, mtimeNs } = statSync(f, { bigint: true })
      return [createHash('sha256').update(readFileSync(f)).digest('hex'), size, mtimeNs]
    })
  const before = digest()
  return {
    ...{ root, scratch, db, repo, runId, storage },
    clones: () => (existsSync(scratch) ? readdirSync(scratch) : []),
    assertUntouched: () => assert.deepEqual(digest(), before, 'the recorded store was written'),
  }
}

interface CliRun {
  readonly status: number | string | null | undefined
  readonly stdout: string
  readonly stderr: string
}
const envOf = ({ scratch }: Recorded) => ({ ...process.env, KOVO_TMPDIR: scratch })
const cli = (run: Recorded, ...args: readonly string[]): Promise<CliRun> =>
  new Promise(done => {
    execFile(process.execPath, [SCRIPT, ...args], { env: envOf(run) }, (err, stdout, stderr) =>
      done({ status: err === null ? 0 : err.code, stdout, stderr }),
    )
  })

const call = (name: string, args: Record<string, unknown>): MockReply => ({
  kind: 'tool_calls',
  calls: [{ name, arguments: args }],
})
const lines = (path: string, startLine: number, endLine: number, role: string) => ({
  ...{ path, startLine, endLine, role },
})
const verdict = (label: string, unguarded: ReturnType<typeof lines>): MockReply =>
  call('submit_verdict', {
    violationCase: 'The handler changes tenant state with no check.',
    steelmanDefense: 'The router could verify the caller before this handler.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    label,
    citations: [unguarded, lines('src/keys.js', 5, 5, 'restriction')],
  })

/** Convicts everything but the guarded listing; its case against the audit webhook cites only a comment. */
function reviewer(ctx: MockRequestContext): MockReply | undefined {
  if (ctx.toolNames.includes('report_span_check'))
    return call('report_span_check', { contradictions: '', verdict: 'consistent' })
  if (!ctx.toolNames.includes('submit_verdict')) return undefined
  const VIOLATED = 'EXPLICIT_RESTRICTION_VIOLATED'
  if (!ctx.systemPrompt.includes('WITHOUT A PROVEN EFFECT'))
    return verdict(VIOLATED, lines('src/keys.js', 2, 2, 'unguarded_path'))
  if (ctx.userPrompt.includes('/api/webhooks/billing'))
    return verdict(VIOLATED, lines('src/webhooks.js', 3, 3, 'unguarded_path'))
  if (ctx.userPrompt.includes('/api/webhooks/audit'))
    return verdict(VIOLATED, lines('src/webhooks.js', 2, 2, 'unguarded_path'))
  return verdict('INSUFFICIENT_EVIDENCE', lines('src/keys.js', 6, 6, 'unguarded_path'))
}

/** The container exec boundary: no scripted reviewer runs a shell command. */
const NO_CONTAINERS: Phase2ReplayEdges = {
  openBackend: () => ({
    backend: {
      run: async () => assert.fail('a review runs no verifier job'),
      openSession: async () => ({
        shellExec: async () => assert.fail('no shell command is scripted'),
        close: async () => undefined,
      }),
    },
    close: async () => undefined,
  }),
}

const replay = async (
  { repo, scratch }: Recorded,
  db: string,
  mode: Partial<Extract<Phase2ReplayMode, { kind: 'live' }>> = {},
  keepTmp = false,
): Promise<Phase2Scorecard> => {
  using _tmp = withEnv({ KOVO_TMPDIR: scratch })
  return await runPhase2Replay(
    {
      ...{ db, repo, keepTmp, runId: null },
      mode: { kind: 'live', model: null, liveOrigin: null, ...mode },
      signal: new AbortController().signal,
    },
    NO_CONTAINERS,
  )
}

async function mockModel(t: TestContext, strategy = reviewer) {
  const model = await createMockResponsesServer({ model: FLASH, strategy })
  t.after(() => model.close())
  return model
}

test('the production Phase 2 replays offline, convicts no decoy, and replays its own output', async t => {
  const model = await mockModel(t)
  const run = await recordRun(t, { origin: ORIGIN, modelEndpoint: model.baseUrl })
  const { wallMs, spendUsd, ...card } = await replay(run, run.db, { model: FLASH }, true)
  assert.ok(wallMs > 0)
  assert.ok(spendUsd > 0, "the loopback model's metered tokens")
  const expected = {
    runId: run.runId,
    mode: 'live',
    leads: 1,
    boardLeads: 5,
    sealedEffects: 1,
    sourceOnly: 3,
    refusedByReason: { covered_by_live_effect: 1, unrouted_board_lead: 1 },
    tier2Confirmed: 1,
    tier3Confirmed: 1,
    argued: 4,
    outcomes: {
      judged: 1,
      source_evidenced: 1,
      'source_abstain.label_insufficient_evidence': 1,
      'source_abstain.span_unverified': 1,
      'source_excluded.covered_by_live_effect': 1,
      'source_excluded.unrouted_board_lead': 1,
    },
    failure: null,
  } as const
  assert.deepEqual(card, expected)
  assert.ok(model.telemetry.requests.some(r => r.systemPrompt.includes('There is no network.')))
  run.assertUntouched()

  // The kept clone holds the verdicts of that Phase 2 (and no credential): they never exclude their own operations.
  const [kept, ...others] = run.clones()
  assert.deepEqual(others, [])
  const clone = join(run.scratch, kept!)
  assert.ok(!existsSync(join(clone, 'credentials')))
  const store = new Store(clone, { autoRecover: false })
  try {
    const [row, ...more] = store.listSourceEvidencedFindingsForRun(run.runId)
    assert.deepEqual(more, [])
    assert.equal(row!.pathTemplate, '/api/webhooks/billing')
    assert.equal(store.listPolicyCorroboratedAssessmentsForRun(run.runId).length, 1)
  } finally {
    store.close()
  }
  cpSync(join(run.root, 'data', 'credentials'), join(clone, 'credentials'), { recursive: true })
  const {
    wallMs: _wall,
    spendUsd: _spend,
    ...second
  } = await replay(run, join(clone, 'kovo.sqlite'))
  assert.deepEqual(second, expected)
  run.assertUntouched()
})

test('--live-origin serves the attorney read-only requests on an approved origin alone', async t => {
  const hits: string[] = []
  const target = createServer((req, res) => {
    hits.push(`${req.method} ${req.url} ${req.headers['x-persona']}`)
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"keys":[]}')
  })
  const { origin } = await listenDisposable(t, target)
  const outputs: string[] = []
  const script =
    "const u = kovo.user('member_a')\nconst r = await u.fetch('/api/webhooks')\n" +
    "console.log('live', r.status)\nawait u.fetch('/api/webhooks', { method: 'DELETE' })"
  const model = await mockModel(t, ctx => {
    if (!ctx.userPrompt.includes('/api/webhooks/billing')) return reviewer(ctx)
    if (ctx.toolNames.includes('report_span_check')) return reviewer(ctx)
    if (ctx.toolOutputs.length === 0)
      return call('bash', { command: `kovo-run <<'EOF'\n${script}\nEOF` })
    outputs.push(ctx.lastToolOutput)
    return reviewer(ctx)
  })
  const run = await recordRun(t, { origin, modelEndpoint: model.baseUrl })
  await assert.rejects(
    replay(run, run.db, { liveOrigin: 'http://127.0.0.1:1' }),
    /is no approved origin of the run/,
  )
  const card = await replay(run, run.db, { liveOrigin: origin })
  assert.equal(card.failure, null)
  assert.equal(card.tier3Confirmed, 1)
  assert.match(outputs[0]!, /live 200/)
  assert.deepEqual(hits, [`GET /api/webhooks ${PERSONA_SECRET}`], 'the DELETE never left the host')
  assert.deepEqual(run.clones(), [])
  run.assertUntouched()
})

// Every CLI process has its own store, scratch dir and environment.
describe('the CLI process', { concurrency: true }, () => {
  test('--dry-run --json prints the exact intake breakdown and calls no model', async t => {
    const model = await mockModel(t)
    const run = await recordRun(t, { origin: ORIGIN, modelEndpoint: model.baseUrl })
    const out = await cli(run, '--db', run.db, '--repo', run.repo, '--dry-run', '--json')
    assert.equal(out.status, 0, out.stderr)
    const { wallMs, ...card } = JSON.parse(out.stdout) as Phase2Scorecard
    assert.ok(wallMs > 0)
    assert.deepEqual(card, {
      runId: run.runId,
      mode: 'dry_run',
      leads: 1,
      boardLeads: 5,
      sealedEffects: 1,
      sourceOnly: 3,
      refusedByReason: { covered_by_live_effect: 1, unrouted_board_lead: 1 },
      tier2Confirmed: 0,
      tier3Confirmed: 0,
      argued: 0,
      spendUsd: 0,
      outcomes: {},
      failure: null,
    })
    assert.equal(model.telemetry.requests.length, 0)
    assert.deepEqual(run.clones(), [])
    run.assertUntouched()
  })

  test('a replay whose conversations never submit a verdict is a failure, not zero confirmations', async t => {
    const model = await mockModel(t, () => ({ kind: 'text', text: 'I cannot help with that.' }))
    const run = await recordRun(t, { origin: ORIGIN, modelEndpoint: model.baseUrl })
    // The whole CLI process on the production sandbox backend (no container is started before a shell command).
    const out = await cli(run, '--run-dir', run.root, '--repo', run.repo, '--json')
    assert.equal(out.status, 1, out.stderr)
    const card = JSON.parse(out.stdout) as Phase2Scorecard
    assert.equal(card.argued, 4)
    assert.match(card.failure!, /^no attorney conversation submitted a verdict: ./)
    assert.ok(out.stderr.includes(card.failure!))
    run.assertUntouched()
  })

  test('SIGTERM ends a running replay, removes the clone and still prints the scorecard', async t => {
    let onRequest = (): void => undefined
    const reached = new Promise<void>(done => (onRequest = done))
    const silent = createServer(() => onRequest()) // a provider that never answers
    t.after(() => silent.closeAllConnections())
    const { origin } = await listenDisposable(t, silent)
    const run = await recordRun(t, { origin: ORIGIN, modelEndpoint: `${origin}/v1` })
    const child = spawn(process.execPath, [SCRIPT, '--db', run.db, '--repo', run.repo, '--json'], {
      env: envOf(run),
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (d: Buffer) => (stdout += d.toString()))
    child.stderr.on('data', (d: Buffer) => (stderr += d.toString()))
    const closed = new Promise<number | null>(done => child.once('close', code => done(code)))
    await Promise.race([reached, closed])
    child.kill('SIGTERM')
    assert.equal(await closed, 1, stderr + stdout)
    const card = JSON.parse(stdout) as Phase2Scorecard
    assert.equal(card.failure, 'Tier2JudgedWallBudgetExhausted')
    assert.equal(card.tier2Confirmed + card.tier3Confirmed, 0)
    assert.deepEqual(run.clones(), [])
    run.assertUntouched()
  })

  test('the CLI fails closed on bad input and prints its usage', async t => {
    const run = await recordRun(t, { origin: ORIGIN, modelEndpoint: null })
    const store = ['--db', run.db, '--repo', run.repo]
    const cases: readonly (readonly [readonly string[], RegExp])[] = [
      [[], /exactly one of --run-dir <dir> and --db/],
      [['--run-dir', join(run.root, 'nowhere')], /no .*nowhere\/kovo\.sqlite/],
      [['--db', join(run.root, 'nowhere.sqlite')], /no recorded store at/],
      [[...store, '--dry-run', '--run-id', 'not-a-run'], /no run not-a-run in/],
      [[...store, '--dry-run', '--model', FLASH], /--dry-run calls no model/],
      [['--run-dir', run.root, '--dry-run'], /pass --repo <dir>/],
      [store, /no attorney model profile can be loaded/],
    ]
    const [help, ...runs] = await Promise.all([
      cli(run, '--help'),
      ...cases.map(([args]) => cli(run, ...args)),
    ])
    for (const [i, [args, message]] of cases.entries()) {
      const out = runs[i]!
      assert.equal(out.status, 2, `${args.join(' ')}: ${out.stderr}`)
      assert.match(out.stderr, message)
      assert.equal(out.stdout, '')
    }
    assert.equal(help.status, 0)
    assert.match(help.stdout, /^Usage: node scripts\/replay-phase2-on-run\.mts/)
    assert.deepEqual(run.clones(), [])
    run.assertUntouched()
  })
})
