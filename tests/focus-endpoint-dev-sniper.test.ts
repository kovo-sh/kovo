/**
 * Dev-only `kovo scan --focus-endpoint <spec>` sniper hook:
 *   - CLI: repeatable / comma-separated specs are trimmed and deduplicated; omitted => `[]`; an empty or
 *     whitespace-only spec (and `--no-llm`) fails closed, in-process and as a real `kovo scan` process;
 *   - intake: a focused run stamps `run.focus_endpoints_intake` with `scoredBenchmarkEligible: false` and round-trips;
 *     an unfocused run stamps nothing (reads `[]`); a malformed stamp fails closed;
 *   - Root brief: unfocused facts render byte-identically; focus appends exactly 1 line after a byte-identical prefix;
 *   - engine (REAL `codingSwarmEngine`, scripted LLM): the focus reaches the Root's Turn-0 user brief while the system
 *     prompt stays byte-identical to an unfocused run's.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'
import { formatCliHelp, parseCliArgs } from '../scripts/lib/cli-args.ts'
import type { KovoEngineConfig } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import {
  FOCUS_ENDPOINTS_INTAKE_EVENT,
  readFocusEndpointsIntake,
  stampFocusEndpointsIntake,
} from '../src/server/discovery/focus-endpoints-intake.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  renderRootBrief,
  type RootBriefFacts,
} from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { COORDINATOR_BOARD_ID } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const ORIGIN = 'http://127.0.0.1:9'
const A = 'GET /api/records/:id'
const B = 'PATCH /api/records/:id'

test('--focus-endpoint parses repeatable + comma-separated specs (trimmed, deduplicated); omitted => []', () => {
  assert.deepEqual(parseCliArgs(['scan']).focusEndpoints, [])
  assert.deepEqual(parseCliArgs(['scan', '--focus-endpoint', `  ${A} `]).focusEndpoints, [A])
  assert.deepEqual(
    parseCliArgs(['scan', '--focus-endpoint', `${A}, ${B}`, '--focus-endpoint', A]).focusEndpoints,
    [A, B],
  )
  assert.match(
    formatCliHelp(),
    /--focus-endpoint <spec> {4}DEV\/DIAGNOSTIC ONLY \(excluded from graded sweeps\)/,
  )
})

test('--focus-endpoint rejects empty / whitespace-only specs and --no-llm', () => {
  for (const bad of ['', '   ', `${A},`, `${A}, ,${B}`]) {
    assert.throws(
      () => parseCliArgs(['scan', '--focus-endpoint', bad]),
      /empty endpoint spec/,
      JSON.stringify(bad),
    )
  }
  assert.throws(
    () => parseCliArgs(['scan', '--focus-endpoint']),
    /Missing value for --focus-endpoint/,
  )
  assert.throws(
    () => parseCliArgs(['scan', '--focus-endpoint', A, '--no-llm']),
    /--focus-endpoint is agentic only/,
  )
})

test('a real `kovo scan --focus-endpoint " "` process exits 1 before any run', () => {
  const run = spawnSync(
    process.execPath,
    [
      '--disable-proto=delete',
      '--enable-experimental-regexp-engine-on-excessive-backtracks',
      '--regexp-backtracks-before-fallback=10000',
      'scripts/cli.ts',
      'scan',
      '--focus-endpoint',
      ' ',
    ],
    { cwd: REPO_ROOT, encoding: 'utf8', timeout: 30_000 },
  )
  assert.equal(run.status, 1, run.stderr)
  assert.match(run.stderr, /empty endpoint spec/)
})

test('intake: a focused run is stamped scoredBenchmarkEligible=false; unfocused stamps nothing; tamper fails closed', async t => {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage)
  stampFocusEndpointsIntake(storage, runId, [])
  assert.deepEqual(readFocusEndpointsIntake(storage, runId), [])
  const stamps = () =>
    storage.client
      .prepare('SELECT detail FROM events WHERE run_id = ? AND kind = ?')
      .all(runId, FOCUS_ENDPOINTS_INTAKE_EVENT) as { detail: string }[]
  assert.equal(stamps().length, 0)

  stampFocusEndpointsIntake(storage, runId, [A, B])
  assert.deepEqual(readFocusEndpointsIntake(storage, runId), [A, B])
  assert.deepEqual(
    stamps().map(r => JSON.parse(r.detail)),
    [{ focusEndpoints: [A, B], scoredBenchmarkEligible: false }],
    'run metadata carries the focus stamp',
  )

  storage.event(runId, FOCUS_ENDPOINTS_INTAKE_EVENT, 'tampered', {
    focusEndpoints: [A],
    scoredBenchmarkEligible: true,
  })
  assert.throws(() => readFocusEndpointsIntake(storage, runId), /malformed stamp/)
})

const FACTS: RootBriefFacts = {
  target: `${ORIGIN}/`,
  targetMode: { kind: 'blackbox', liveBaseUrl: ORIGIN },
  orientationCard: '[orientation card] floor',
  maxChildren: 2,
  wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
}

test('renderRootBrief: unfocused is byte-identical; focus appends exactly 1 line naming every endpoint', () => {
  const base = renderRootBrief(FACTS)
  assert.equal(renderRootBrief({ ...FACTS, focusEndpoints: [] }), base)
  assert.doesNotMatch(base, /Focus endpoints/)
  const focus = renderRootBrief({ ...FACTS, focusEndpoints: [A, B] })
  assert.ok(focus.startsWith(`${base}\n`), 'the unfocused brief is a byte-identical prefix')
  const added = focus.slice(base.length + 1).split('\n')
  assert.equal(added.length, 1)
  assert.ok(added[0]!.includes(JSON.stringify(A)) && added[0]!.includes(JSON.stringify(B)))
})

// ---- the real engine over an in-memory host runtime ----

let seq = 0
const finish = (): SwarmLlmResponse => ({
  text: 'done',
  toolCalls: [
    {
      id: `c${++seq}`,
      type: 'function' as const,
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'none' }),
      },
    },
  ],
  finishReason: 'tool_calls',
  usage: { inputTokens: 20, cachedInputTokens: 10, outputTokens: 5, costUsd: 0.001 },
  model: 'mock',
})

async function runEngine(cfg: Partial<KovoEngineConfig>): Promise<SwarmLlmRequest> {
  const requests: SwarmLlmRequest[] = []
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => requests.length,
    spendUsd: () => 0,
    async complete(req) {
      requests.push(req)
      return finish()
    },
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    runId: 'run-focus-endpoint',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: {
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {},
      prove: async input => ({
        confirmed: false,
        oracle: input.oracle,
        reasonCode: 'insufficient',
      }),
      listOracles: () => ['cross_tenant_read'],
      runProofScript: async input => ({
        confirmed: false,
        oracle: input.oracle,
        round: 1,
        receipt: {},
      }),
      runExploreScript: async () => ({
        ok: true,
        exitCode: 0 as const,
        consoleLines: [],
        notes: [],
        exchanges: [],
        browserExchanges: 0,
        autoSettle: NO_AUTO_SETTLE,
      }),
    },
    vault: {
      listTemplates: () => [
        {
          method: 'GET',
          pathTemplate: '/api/records',
          opId: 'listRecords',
          provenance: 'captured',
        },
      ],
      listConcreteGets: () => [],
      roleDenialCount: () => 0,
    },
    surface: { read: () => null },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: () => {},
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    runScratchDir: null,
  }
  await codingSwarmEngine.run(rt, {
    target: `${ORIGIN}/`,
    budgetUsd: 1,
    concurrencyTopology: { explicitOverride: 1 },
    signal: AbortSignal.timeout(20_000),
    ...cfg,
  })
  const opening = requests.find(
    r => r.conversation?.id === COORDINATOR_BOARD_ID && r.conversation.turn === 0,
  )
  assert.ok(opening, 'the Root opened a Turn-0 request')
  return opening
}

const systemPrompt = (req: SwarmLlmRequest): string =>
  req.messages.find(m => m.role === 'system')!.content ?? ''
const userText = (req: SwarmLlmRequest): string =>
  req.messages
    .filter(m => m.role === 'user')
    .map(m => m.content ?? '')
    .join('\n')

test('engine: --focus-endpoint reaches the Root Turn-0 user brief; the system prompt stays byte-identical', async () => {
  const plain = await runEngine({})
  const focused = await runEngine({ focusEndpoints: [A, B] })
  assert.equal(
    systemPrompt(focused),
    systemPrompt(plain),
    'system prompt (KV prefix) byte-identical',
  )
  assert.doesNotMatch(systemPrompt(focused), /Focus endpoints/)
  assert.match(
    userText(focused),
    /Focus endpoints \(operator --focus-endpoint\): "GET \/api\/records\/:id", "PATCH/,
  )
  assert.doesNotMatch(userText(plain), /Focus endpoints/)
})
