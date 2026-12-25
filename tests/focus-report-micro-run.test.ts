/**
 * `--focus-report` seeded-lead micro-run over the existing `--report` intake seam:
 *   - CLI: `--focus-report` without `--report` (or with `--no-llm`) fails closed, in-process and as a real `kovo scan`
 *     process; `--budget-usd` admits the 0.02 micro floor;
 *   - intake: the stamp carries `focusReport: true` beside `scoredBenchmarkEligible: false` and round-trips; a
 *     non-`true` focus flag is a malformed stamp; a full `--report` run keeps its exact pre-focus shape;
 *   - engine (REAL `codingSwarmEngine`, scripted LLM): the floor crawl and the depth-0 browser seed are skipped, one
 *     GET per persona feeds the `$0` auth preflight (custody-degraded personas fail before any LLM call, all-401 sends
 *     alone do not), the Root brief gains the 2 report lines after a byte-identical prefix, and the worker system prompt is byte-identical to a full run's.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { parseCliArgs } from '../scripts/lib/cli-args.ts'
import {
  EXTERNAL_REPORT_INTAKE_EVENT,
  inspectExternalReport,
  readExternalReportIntake,
  stampExternalReportIntake,
} from '../src/server/discovery/external-report-intake.ts'
import { personaAuthHealthFeed } from '../src/server/boundary/transport/persona-auth-health.ts'
import type { KovoEngineConfig } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  renderRootBrief,
  type RootBriefFacts,
} from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { LANDING_VISIT_SCRIPT } from '../src/server/engine/coding-swarm/floor-bootstrap-scripts.ts'
import { SwarmRunFailedError } from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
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
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const ORIGIN = 'http://127.0.0.1:9'
const DOC = 'external-report.sarif'

function writeReport(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-focus-report-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const path = join(dir, 'leads.sarif')
  writeFileSync(path, '{"runs":[{"results":[{"ruleId":"lead-1"}]}]}\n')
  return path
}

test('--focus-report fails closed without --report or with --no-llm; --budget-usd admits 0.02', t => {
  assert.throws(() => parseCliArgs(['scan', '--focus-report']), /--focus-report requires --report/)
  const report = writeReport(t)
  assert.throws(
    () => parseCliArgs(['--report', report, '--focus-report', '--no-llm']),
    /--focus-report is agentic only/,
  )
  const opts = parseCliArgs(['--report', report, '--focus-report', '--budget-usd', '0.02'])
  assert.equal(opts.focusReport, true)
  assert.equal(opts.budgetUsd, 0.02)
  assert.equal(parseCliArgs(['--report', report]).focusReport, undefined)
  assert.throws(() => parseCliArgs(['--budget-usd', '0.01']), /expected 0\.02\.\.500/)
})

test('a real `kovo scan --focus-report` process without --report exits 1 before any run', () => {
  const flags = [
    '--disable-proto=delete',
    '--enable-experimental-regexp-engine-on-excessive-backtracks',
    '--regexp-backtracks-before-fallback=10000',
  ]
  const run = spawnSync(process.execPath, [...flags, 'scripts/cli.ts', 'scan', '--focus-report'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: 30_000,
  })
  assert.equal(run.status, 1, run.stderr)
  assert.match(run.stderr, /--focus-report requires --report/)
})

test('the focus intake stays scoredBenchmarkEligible=false, round-trips, and a bad focus flag fails closed', async t => {
  const path = writeReport(t)
  const full = inspectExternalReport(path)
  assert.equal('focusReport' in full, false, 'a full --report run keeps its pre-focus shape')
  const focus = inspectExternalReport(path, 'focus')
  assert.equal(focus.focusReport, true)
  assert.equal(focus.scoredBenchmarkEligible, false)
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage)
  stampExternalReportIntake(storage, runId, focus)
  const read = readExternalReportIntake(storage, runId)
  assert.deepEqual(read, focus)
  assert.equal(read?.sha256, focus.sha256)
  storage.event(runId, EXTERNAL_REPORT_INTAKE_EVENT, 'tampered', {
    ...focus,
    sha256: focus.sha256,
    focusReport: 'yes',
  })
  assert.throws(() => readExternalReportIntake(storage, runId), /malformed provenance stamp/)
})

test('renderRootBrief: --focus-report appends exactly 2 report lines after a byte-identical brief', () => {
  const facts: RootBriefFacts = {
    target: `${ORIGIN}/`,
    targetMode: { kind: 'blackbox', liveBaseUrl: ORIGIN },
    orientationCard: '[orientation card] floor',
    maxChildren: 2,
    wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
  }
  const base = renderRootBrief(facts)
  const focus = renderRootBrief({ ...facts, focusReport: { sharedDoc: DOC } })
  assert.ok(focus.startsWith(`${base}\n`), 'the full-run brief is a byte-identical prefix')
  const added = focus.slice(base.length + 1).split('\n')
  assert.equal(added.length, 2)
  assert.match(added[0]!, new RegExp(`/kovo-shared/${DOC.replace('.', '\\.')}`))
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

function harness(status: number, custody: 'ok' | 'degraded' = 'ok') {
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
  const counters = new Map<string, number>()
  const sends: string[] = []
  const landings: string[] = []
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    runId: 'run-focus-report',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [
      { id: 'alice', authenticated: true, tenant: null, role: null },
      { id: 'bob', authenticated: true, tenant: null, role: null },
    ],
    broker: {
      send: async (persona, req) => {
        sends.push(`${persona} ${req.method} ${req.url}`)
        if (custody === 'degraded')
          personaAuthHealthFeed.publish('run-focus-report', {
            kind: 'degraded',
            persona,
            generation: 1,
            reason: 'liveness_401',
          })
        return { status, headers: {}, body: '{}' }
      },
      factLogCount: () => 0,
    },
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
      runExploreScript: async input => {
        if (input.script === LANDING_VISIT_SCRIPT) landings.push('visit')
        return {
          ok: true,
          exitCode: 0 as const,
          consoleLines: [],
          notes: [],
          exchanges: [],
          browserExchanges: 0,
          autoSettle: NO_AUTO_SETTLE,
        }
      },
    },
    vault: {
      listTemplates: () => [
        { method: 'GET', pathTemplate: '/api/items', opId: 'listItems', provenance: 'captured' },
      ],
      listConcreteGets: () => [],
      roleDenialCount: () => 0,
    },
    surface: { read: () => null },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    runScratchDir: null,
  }
  const run = (cfg: Partial<KovoEngineConfig>) =>
    codingSwarmEngine.run(rt, {
      target: `${ORIGIN}/`,
      budgetUsd: 1,
      concurrencyTopology: { explicitOverride: 1 },
      signal: AbortSignal.timeout(20_000),
      ...cfg,
    })
  return { rt, run, requests, counters, sends, landings }
}

const rootOpening = (reqs: readonly SwarmLlmRequest[]): SwarmLlmRequest =>
  reqs.find(r => r.conversation?.id === COORDINATOR_BOARD_ID && r.conversation.turn === 0)!
const systemPrompt = (req: SwarmLlmRequest): string =>
  req.messages.find(m => m.role === 'system')!.content ?? ''
const userText = (req: SwarmLlmRequest): string =>
  req.messages
    .filter(m => m.role === 'user')
    .map(m => m.content ?? '')
    .join('\n')

test('engine: --focus-report skips the floor crawl + browser seed, keeps 1 GET/persona, same system prompt', async () => {
  const full = harness(200)
  await full.run({})
  assert.ok(
    (full.counters.get('coding_swarm.floor.ops_probed') ?? 0) > 0,
    'the full run crawls the floor',
  )
  assert.ok(full.landings.length > 0, 'the full run seeds the browser')

  const focus = harness(200)
  await focus.run({ focusReport: { sharedDoc: DOC } })
  assert.equal(
    focus.counters.get('coding_swarm.floor.ops_probed'),
    undefined,
    'floor crawl skipped',
  )
  assert.deepEqual(focus.landings, [], 'depth-0 browser seed skipped')
  assert.equal(focus.counters.get('coding_swarm.focus_report.browser_seed_skipped'), 1)
  assert.deepEqual(
    focus.sends.slice(0, 2),
    [`alice GET ${ORIGIN}/`, `bob GET ${ORIGIN}/`],
    '1 GET per persona',
  )
  assert.equal(focus.counters.get('coding_swarm.focus_report.preflight_sends'), 2)

  const fullOpening = rootOpening(full.requests)
  const focusOpening = rootOpening(focus.requests)
  assert.equal(
    systemPrompt(focusOpening),
    systemPrompt(fullOpening),
    'worker system prompt byte-identical',
  )
  assert.match(
    userText(focusOpening),
    new RegExp(`Focus report: /kovo-shared/${DOC.replace('.', '\\.')}`),
  )
  assert.match(
    userText(focusOpening),
    /focus-report boot \(\/kovo-shared\/external-report\.sarif\)/,
  )
  assert.doesNotMatch(userText(fullOpening), /Focus report:/)
})

test('engine: --focus-report custody-degraded personas fail the $0 auth preflight before any LLM call', async () => {
  const dead = harness(401, 'degraded')
  await assert.rejects(dead.run({ focusReport: { sharedDoc: DOC } }), (err: unknown) => {
    assert.ok(err instanceof SwarmRunFailedError)
    assert.match(
      String(err.errors[0]),
      /PERSONA_AUTH_UNHEALTHY_PREFLIGHT: custody_degraded=alice,bob/,
    )
    return true
  })
  assert.equal(dead.requests.length, 0, '$0.00 LLM')
  assert.equal(dead.sends.length, 2)
})

test('engine: all-401 sends without a custody-degraded persona still reach Root Turn 0', async () => {
  const gated = harness(401)
  await gated.run({ focusReport: { sharedDoc: DOC } })
  assert.ok(gated.requests.length > 0, 'the Root ran')
  assert.equal(gated.counters.get('coding_swarm.stop.persona_auth_unhealthy_preflight'), undefined)
})
