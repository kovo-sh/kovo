/**
 * Rung-1 (<5s, no Docker, no real LLM): `scripts/replay-phase2-on-run.mts` replays the production Phase 2 over a recorded
 * run and never writes the recorded store.
 *
 * The recorded run is written by the real `Store` and lead settlement. It stays open while it is replayed, as under a live
 * Kovo server: its process lock is held and its last rows are only in the `-wal`. Only the outer edges are stand-ins: the
 * model behind a loopback `/v1/responses` server, the container exec boundary and the loopback target.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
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
import { saveKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { ORIGIN, ROTATE, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'
import { startLiveEvalStandIn } from './helpers/live-eval-stand-in.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import type { Phase2Diff } from '../scripts/replay-phase2-on-run.mts'
import {
  promptAwarePolicy,
  type PromptReply,
  type PromptRequest,
} from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, DEFAULT_SYNTH_SESSION } from '../scripts/lib/synth-llm/server.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { stubWorkerBackend, stubWorkerSession } from './helpers/worker-backend-stub.ts'
import { evidenceOf } from './helpers/lead-witness.ts'
import { placeRun } from './helpers/place-run.ts'

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'replay-phase2-on-run.mts')
const DIFF = join(import.meta.dirname, '..', 'scripts', 'eval-tier2-judged-replay.mts')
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
  ['POST /api/webhooks/billing', 'auth_bypass', 'Credits an account with no signature check.'],
  ['GET /api/orgs/org-a/api-keys', 'auth_bypass', 'Lists keys of any organization.'],
  ['POST /api/webhooks/audit', 'auth_bypass', 'Audit webhook is unsigned.'],
  [`POST ${ROTATE}`, 'intra_tenant_rbac', 'Any member rotates the keys.'],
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
  const { runId, repoDir } = await setupApprovedRun(storage, {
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
  // A recorded store travels without its checkout: the replay is told where the source is.
  rmSync(repoDir, { recursive: true })
  const snapshot = JSON.parse(strippedSnapshotRow().snapshotJson)
  assert.ok(saveKernelInputSnapshot(storage, snapshot, { runId }).saved)
  settleRunSessionLeads(
    { storage, trace: createSeamTrace() },
    { id: runId },
    evidenceOf({ storage, trace: createSeamTrace() }, runId),
  )
  const post = bindSwarmLeadPersistence(storage, storage.run(runId), [])
  for (const [route, oracle, text] of BOARD)
    post({
      ...{ workerId: 'w1', mode: 'child', area: 'src', targetArea: 'src', source: 'board_lead' },
      ...{ boardSeq: 1, attachedFrom: null },
      ...{ route, origin: null, routePath: null, oracle, text },
    })
  // A finished run that spent its whole operator budget: the replay reopens both on its clone.
  placeRun(storage, runId, { status: 'complete', phase: 'complete' })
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

/** One real CLI process with `run`'s own scratch dir. */
function startCli(t: TestContext, run: Recorded, args: readonly string[]) {
  const { child } = spawnDisposable(t, process.execPath, [SCRIPT, ...args], {
    env: { ...process.env, KOVO_TMPDIR: run.scratch },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout!.on('data', (d: Buffer) => (stdout += d.toString()))
  child.stderr!.on('data', (d: Buffer) => (stderr += d.toString()))
  const ended = new Promise<{ status: number | null; stdout: string; stderr: string }>(done =>
    child.once('close', status => done({ status, stdout, stderr })),
  )
  return { child, ended }
}
const cli = (t: TestContext, run: Recorded, ...args: readonly string[]) =>
  startCli(t, run, args).ended

const call = (name: string, args: Record<string, unknown>): PromptReply => ({
  kind: 'tool_calls',
  calls: [{ name, arguments: args }],
})
const lines = (path: string, startLine: number, endLine: number, role: string) => ({
  ...{ path, startLine, endLine, role },
})
const verdict = (label: string, unguarded: ReturnType<typeof lines>): PromptReply =>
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

/** Convicts the one sealed effect; a source-only review would be a pass this run never opens. */
function reviewer(ctx: PromptRequest): PromptReply | undefined {
  if (ctx.toolNames.includes('report_span_check'))
    return call('report_span_check', { contradictions: [], verdict: 'consistent' })
  if (!ctx.toolNames.includes('submit_verdict')) return undefined
  const VIOLATED = 'EXPLICIT_RESTRICTION_VIOLATED'
  assert.ok(!ctx.systemPrompt.includes('WITHOUT A PROVEN EFFECT'), 'no source-only review')
  return verdict(VIOLATED, lines('src/keys.js', 2, 2, 'unguarded_path'))
}

/** The container exec boundary: no scripted reviewer runs a shell command. */
const NO_CONTAINERS: Phase2ReplayEdges = {
  openBackend: () => ({
    backend: stubWorkerBackend({ openSession: async () => stubWorkerSession() }),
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
      mode: { kind: 'live', model: null, ...mode },
      signal: new AbortController().signal,
    },
    NO_CONTAINERS,
  )
}

async function mockModel(t: TestContext, strategy = reviewer) {
  const policy = promptAwarePolicy(strategy)
  const server = await createSynthLlmServer({ policy, seed: 'phase2' })
  t.after(() => server.close())
  return { baseUrl: server.baseUrlFor(DEFAULT_SYNTH_SESSION), requests: policy.requests }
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
    sourceOnly: 0,
    refusedByReason: {},
    tier2Confirmed: 1,
    tier3Confirmed: 0,
    argued: 1,
    outcomes: { judged: 1 },
    failure: null,
  } as const
  assert.deepEqual(card, expected)
  assert.ok(model.requests.some(r => r.systemPrompt.includes('There is no network.')))
  run.assertUntouched()

  // The kept clone holds the verdicts of that Phase 2 (and no credential): they never exclude their own operations.
  const [kept, ...others] = run.clones()
  assert.deepEqual(others, [])
  const clone = join(run.scratch, kept!)
  assert.ok(!existsSync(join(clone, 'credentials')))
  const store = new Store(clone, { autoRecover: false })
  try {
    assert.deepEqual(store.listSourceEvidencedFindingsForRun(run.runId), [])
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

/** The kept clone of `run`'s one replay, as a recorded run: its Phase 2 events, verdicts and persona credentials. */
function recordedClone(run: Recorded): string {
  const [kept, ...others] = run.clones()
  assert.deepEqual(others, [])
  const clone = join(run.scratch, kept!)
  cpSync(join(run.root, 'data', 'credentials'), join(clone, 'credentials'), { recursive: true })
  return clone
}
const acquit = (ctx: PromptRequest): PromptReply | undefined =>
  ctx.toolNames.includes('submit_verdict')
    ? call('submit_verdict', {
        violationCase: 'The handler changes tenant state with no check.',
        steelmanDefense: 'Nothing in the repository restricts it.',
        platformGlobalAuthority: 'none',
        executedBranchData: 'tenant_private_or_state_change',
        executedBranchPolicy: 'unspecified',
        restrictionBasis: 'none',
        requirementBasis: 'none_found',
        label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
        // An acquittal is kept for a later close only when it read the refused sibling too.
        citations: [
          lines('src/keys.js', 2, 2, 'unguarded_path'),
          lines('src/keys.js', 5, 5, 'restriction'),
        ],
      })
    : undefined

test('a case the recorded Phase 2 acquitted is argued again, never settled by that acquittal', async t => {
  const model = await mockModel(t, acquit)
  const run = await recordRun(t, { origin: ORIGIN, modelEndpoint: model.baseUrl })
  const first = await replay(run, run.db, {}, true)
  assert.deepEqual([first.argued, first.tier2Confirmed, first.failure], [1, 0, null])
  const clone = recordedClone(run)
  const store = new Store(clone, { autoRecover: false })
  const kept = store.client
    .prepare(
      "SELECT json_extract(detail, '$.acquittalKey') AS key FROM events WHERE kind LIKE '%lead_abstained'",
    )
    .all()
  store.close()
  assert.ok(kept.length === 1 && typeof kept[0]!['key'] === 'string', JSON.stringify(kept))
  const second = await replay(run, join(clone, 'kovo.sqlite'))
  assert.deepEqual([second.argued, second.outcomes], [1, first.outcomes])
})

test('only the locked model reviews: another one is refused by name and never picked', async t => {
  const model = await mockModel(t)
  const run = await recordRun(t, { origin: ORIGIN, modelEndpoint: model.baseUrl })
  const other = 'example/other-model'
  await saveModelProfile(
    {
      ...{ name: 'other', endpoint: model.baseUrl, model: other, protocol: 'responses' },
      ...{ key: 'sk-synthetic-other-key', priority: 900, enabled: true },
      ...{ contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium' },
      roleAffinity: 'tactical',
      ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
    },
    run.storage,
    { skipConnectionCheck: true },
  )
  run.storage.flushNow()
  await assert.rejects(
    replay(run, run.db, { model: other }),
    /is example\/other-model: Tier 2 is reviewed by deepseek\//,
  )
  assert.equal(model.requests.length, 0)
  assert.equal((await replay(run, run.db)).tier2Confirmed, 1)
  const asked = model.requests.map(r => (r.body as { model?: unknown }).model)
  assert.ok(asked.length > 0)
  assert.deepEqual([...new Set(asked)], [FLASH])
})

test('--run-dir --diff: $0 over the intake; --live names the conviction another reviewer drops', async t => {
  const model = await mockModel(t)
  const run = await recordRun(t, { origin: ORIGIN, modelEndpoint: model.baseUrl })
  await replay(run, run.db, {}, true)
  const clone = recordedClone(run)
  const args = ['--run-dir', clone, '--repo', run.repo, '--diff', '--json']
  // The operator's own OpenRouter profile, never the recorded store's.
  const standIn = await startLiveEvalStandIn(t, {
    answer: ({ tools, system, user }) => {
      const reply = acquit({ toolNames: tools, systemPrompt: system, userPrompt: user } as never)
      assert.ok(reply?.kind === 'tool_calls')
      return {
        toolCalls: reply.calls.map(c => ({
          ...{ name: c.name, arguments: JSON.stringify(c.arguments) },
        })),
      }
    },
  })
  const env = { ...standIn.env, KOVO_TMPDIR: join(run.root, 'diff-scratch') }
  const diff = (extra: readonly string[], over: NodeJS.ProcessEnv = {}) =>
    spawnAsync(t, process.execPath, [...standIn.nodeArgs, DIFF, ...args, ...extra], {
      ...{ cwd: run.root, env: { ...env, ...over }, signal: t.signal },
    })
  const asked = model.requests.length
  const [intake, gated] = await Promise.all([diff([]), diff(['--live'], { KOVO_MERGE_GATE: '1' })])
  assert.equal(intake.status, 0, intake.stderr + intake.stdout)
  const same = JSON.parse(intake.stdout) as Phase2Diff
  assert.deepEqual([same.changed, same.recorded.tier2Confirmed], [[], 1])
  assert.deepEqual([gated.status, gated.stdout], [2, ''])
  assert.match(gated.stderr, /live_provider_refused/)
  assert.equal(standIn.calls.length, 0)

  const live = await diff(['--live'])
  assert.equal(live.status, 1, live.stderr + live.stdout)
  const changed = JSON.parse(live.stdout) as Phase2Diff
  assert.deepEqual(changed.changed, [
    { what: `convicted ${ORIGIN} POST ${ROTATE}`, recorded: 1, replayed: 0 },
  ])
  assert.equal(changed.replayed.failure, null)
  assert.ok(standIn.calls.length > 0)
  assert.equal(model.requests.length, asked, 'the recorded profile is never called')

  // The source store was never through a Phase 2, so there is nothing to compare with.
  const none = await spawnAsync(
    t,
    process.execPath,
    [DIFF, '--run-dir', run.root, '--repo', run.repo, '--diff'],
    { cwd: run.root, env, signal: t.signal },
  )
  assert.equal(none.status, 2)
  assert.match(none.stderr, /recorded no Phase 2/)
  run.assertUntouched()
})

// Every CLI process has its own store, scratch dir and environment.
describe('the CLI process', { concurrency: true }, () => {
  test('--dry-run --json prints the exact intake breakdown and calls no model', async t => {
    const model = await mockModel(t)
    const run = await recordRun(t, { origin: ORIGIN, modelEndpoint: model.baseUrl })
    const out = await cli(t, run, '--db', run.db, '--repo', run.repo, '--dry-run', '--json')
    assert.equal(out.status, 0, out.stderr)
    const { wallMs, ...card } = JSON.parse(out.stdout) as Phase2Scorecard
    assert.ok(wallMs > 0)
    assert.deepEqual(card, {
      runId: run.runId,
      mode: 'dry_run',
      leads: 1,
      boardLeads: 5,
      sealedEffects: 1,
      sourceOnly: 0,
      refusedByReason: {},
      tier2Confirmed: 0,
      tier3Confirmed: 0,
      argued: 0,
      spendUsd: 0,
      outcomes: {},
      failure: null,
    })
    assert.equal(model.requests.length, 0)
    assert.deepEqual(run.clones(), [])
    run.assertUntouched()
  })

  test('a replay whose conversations never submit a verdict is a failure, not zero confirmations', async t => {
    const model = await mockModel(t, () => ({ kind: 'text', text: 'I cannot help with that.' }))
    const run = await recordRun(t, { origin: ORIGIN, modelEndpoint: model.baseUrl })
    // The whole CLI process on the production sandbox backend (no container is started before a shell command).
    const out = await cli(t, run, '--run-dir', run.root, '--repo', run.repo, '--json')
    assert.equal(out.status, 1, out.stderr)
    const card = JSON.parse(out.stdout) as Phase2Scorecard
    assert.equal(card.argued, 1)
    assert.match(card.failure!, /^no attorney conversation submitted a verdict: ./)
    assert.ok(out.stderr.includes(card.failure!))
    run.assertUntouched()
  })

  test('SIGTERM ends a running replay, removes the clone and still prints the scorecard', async t => {
    let onRequest = (): void => undefined
    const reached = new Promise<void>(done => (onRequest = done))
    // A provider that never answers.
    const { origin } = await listenDisposable(t, () => onRequest())
    const run = await recordRun(t, { origin: ORIGIN, modelEndpoint: `${origin}/v1` })
    const { child, ended } = startCli(t, run, ['--db', run.db, '--repo', run.repo, '--json'])
    await Promise.race([reached, ended])
    child.kill('SIGTERM')
    const { status, stdout, stderr } = await ended
    assert.equal(status, 1, stderr + stdout)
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
      cli(t, run, '--help'),
      ...cases.map(([args]) => cli(t, run, ...args)),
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
