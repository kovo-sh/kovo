/**
 * CONVERGED-RECALL-PIVOT Track A (< 5s, $0, no Docker / live LLM):
 *   1. one deadline reserve: `--timeout-sec 90` scans for 81s and `180` for 165s, subtracted once end to end;
 *   2. the run deadline closes admission but lets a proof round in flight settle and board, inside a bounded grace that
 *      an operator cancel still cuts at once; its egress hops keep being served in that grace, and only in it;
 *   3. the real `flash-gauntlet.mts --mode live` process (a stub `--kovo-cli` stands in for the LLM-backed scan) records
 *      `stopReason`, never passes a deadline-stopped silent twin and credits only confirmations on a planted route.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { cliRequestedRunDurationMs } from '../scripts/lib/cli-scan.ts'
import type { GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import {
  runDeadlineReserveMs,
  runSettleGraceMs,
} from '../src/server/core/budgets/run-safety-budgets-deadline.ts'
import type {
  KovoEngineConfig,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { RunStopGate } from '../src/server/engine/coding-swarm/run-stop-gate.ts'
import { hardStopCappedDeadlineMs } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { computeV9RunHardStop } from '../src/server/engine/live-adapters.ts'
import { computeV9DeadlineMs, type V9LiveMetrics } from '../src/server/engine/live-bootstrap.ts'
import { checkRunLimit } from '../src/server/engine/live-egress.ts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const T0 = 1_700_000_000_000
const ORIGIN = 'http://127.0.0.1:9'
const dirs: string[] = []
const tempDir = (): string => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-crp-track-a-'))
  dirs.push(dir)
  return dir
}
after(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true })
})

describe('1. one deadline reserve', () => {
  it('the CLI timeout loses the reserve exactly once, whatever the setup took', () => {
    for (const [timeoutSec, activeMs] of [
      [90, 81_000],
      [180, 165_000],
      [1_800, 1_785_000],
    ] as const) {
      const maxDurationMs = cliRequestedRunDurationMs({ timeoutSec, timeoutExplicit: true })
      assert.equal(maxDurationMs, timeoutSec * 1000)
      const hardStop = computeV9RunHardStop(T0, timeoutSec * 1000)
      for (const setupMs of [0, 4_000])
        assert.equal(
          hardStopCappedDeadlineMs(computeV9DeadlineMs(T0 + setupMs, maxDurationMs), hardStop) - T0,
          activeMs,
        )
    }
  })

  it('the settle grace always leaves the rest of the reserve to the drain', () => {
    for (const totalMs of [0, 1_000, 30_000, 90_000, 180_000, 3_600_000])
      assert.ok(runSettleGraceMs(totalMs) * 2 <= runDeadlineReserveMs(totalMs))
  })
})

/** A coordinator runtime on a virtual clock whose one proof round settles when the test releases it. */
function proofRuntime() {
  const clock = virtualHostRuntime(T0)
  const counters = new Map<string, number>()
  const started = Promise.withResolvers<void>()
  const released = Promise.withResolvers<ProofScriptOutcome>()
  const seen = { turns: 0 }
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => seen.turns,
    spendUsd: () => 0,
    async complete() {
      seen.turns += 1
      const args = {
        command: 'kovo-run --prove cross_tenant_read --op "GET /x"',
        stdin: 'script',
      }
      return {
        text: '',
        toolCalls: [
          {
            id: `c${seen.turns}`,
            type: 'function' as const,
            function: { name: 'bash', arguments: JSON.stringify(args) },
          },
        ],
        finishReason: 'tool_calls' as const,
        usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
        model: 'mock',
      }
    },
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    hostRuntime: clock,
    runId: 'run-crp-track-a',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: {
      drainProofs: noOpenRounds,
      observedForkBootMs: noForkBoot,
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {},
      listOracles: () => ['cross_tenant_read'],
      runProofScript: async () => {
        started.resolve()
        return released.promise
      },
      runExploreScript: async () => ({
        ok: true,
        exitCode: 0 as const,
        consoleLines: [],
        notes: [],
        exchanges: [],
        browserExchanges: 0,
      }),
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: sourceRepoPort(),
    sandbox: { execBash: async () => inlineSandboxExecResult() },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(5, 0),
      elapsedSec: () => 1,
    },
    runScratchDir: null,
  }
  return { clock, counters, started: started.promise, release: released.resolve, seen, rt }
}

const RUN_MS = 81_000
const GRACE_MS = runSettleGraceMs(RUN_MS)
const cfg = (over: Partial<KovoEngineConfig> = {}): KovoEngineConfig => ({
  target: `${ORIGIN}/`,
  budgetUsd: 5,
  deadlineMs: T0 + RUN_MS,
  signal: undefined,
  ...over,
})
const PROOF = { oracle: 'cross_tenant_read', script: 's' }
const CONFIRMED: ProofScriptOutcome = {
  confirmed: true,
  oracle: 'cross_tenant_read',
  round: 2,
  receiptId: 'receipt-1',
}

describe('2. the deadline settles proofs in flight', () => {
  it('the engine boards a proof that settles just past the deadline and starts no further turn', async () => {
    const f = proofRuntime()
    const run = codingSwarmEngine.run(f.rt, cfg({ signal: new AbortController().signal }))
    await f.started
    assert.equal(f.seen.turns, 1, 'the Root itself is mid proof')
    await f.clock.advance(RUN_MS + 1_000)
    assert.equal(f.counters.get('coding_swarm.stop_gate.deadline'), 1)
    f.release(CONFIRMED)
    // Real fs work of the unwind interleaves with the virtual clock: keep turning it until the run settled.
    const settled = { done: false }
    void run.finally(() => (settled.done = true)).catch(() => undefined)
    while (!settled.done) await f.clock.advance(0)
    assert.equal((await run).confirmedCount, 1)
    assert.equal(f.seen.turns, 1)
    assert.equal(f.counters.get('coding_swarm.stop.deadline'), 1)
    assert.equal(f.counters.get('coding_swarm.deadline_settle.proofs_settled'), 1)
    assert.equal(f.counters.get('coding_swarm.deadline_settle.grace_expired'), undefined)
  })

  it('admits no new round in the grace, and aborts once the last proof settled', async () => {
    const f = proofRuntime()
    const gate = new RunStopGate(f.rt, cfg())
    const { kernel } = gate.observe(f.rt)
    const proof = kernel.runProofScript(PROOF)
    await f.clock.advance(RUN_MS)
    assert.equal(gate.first, 'deadline')
    assert.equal(gate.open(), false)
    assert.equal(gate.signal.aborted, false)
    await assert.rejects(kernel.runProofScript(PROOF), /no new round may start/)
    await assert.rejects(
      kernel.runExploreScript({
        script: 's',
      }),
      /no new round may start/,
    )
    f.release(CONFIRMED)
    assert.equal((await proof).confirmed, true)
    assert.equal(gate.signal.aborted, false, 'the caller books the outcome before the abort')
    await f.clock.advance(0)
    assert.equal(gate.signal.aborted, true)
    assert.equal(f.clock.pendingTimers(), 0)
  })

  it('a proof that never settles is aborted at the grace; a cancel inside the grace aborts at once', async () => {
    const hung = proofRuntime()
    const gate = new RunStopGate(hung.rt, cfg())
    void gate.observe(hung.rt).kernel.runProofScript(PROOF)
    await hung.clock.advance(RUN_MS + GRACE_MS - 1)
    assert.equal(gate.signal.aborted, false)
    await hung.clock.advance(1)
    assert.equal(gate.signal.aborted, true)
    assert.equal(hung.counters.get('coding_swarm.deadline_settle.grace_expired'), 1)

    const cancelled = proofRuntime()
    const other = new RunStopGate(cancelled.rt, cfg())
    void other.observe(cancelled.rt).kernel.runProofScript(PROOF)
    await cancelled.clock.advance(RUN_MS)
    assert.equal(other.signal.aborted, false)
    other.stop('upstream_aborted')
    assert.equal(other.signal.aborted, true)
    assert.equal(other.first, 'deadline')
    assert.equal(cancelled.clock.pendingTimers(), 0)
  })

  it('egress serves hops through the grace while the run is timed_out, and refuses after it', () => {
    let now = T0
    const budget = { exceeded: false }
    const cancel = new AbortController()
    const host = {
      signal: cancel.signal,
      storage: { checkBudgetExceeded: () => budget.exceeded },
      runtime: { wallNow: () => now },
    } as unknown as Parameters<typeof checkRunLimit>[0]
    const metrics: V9LiveMetrics = {
      probesSent: 0,
      costUsd: 0,
      tokens: 0,
      confirmedPersisted: 0,
      startedAt: T0,
      terminationReason: 'completed',
    }
    const settling = { atMs: () => T0 + RUN_MS, settleGraceMs: GRACE_MS }
    const check = () => checkRunLimit(host, 'run', metrics, settling)
    assert.equal(check(), null)
    now = T0 + RUN_MS
    // The turn driver holds no grace: it latches the run's outcome, and the in-flight hop is still served.
    assert.equal(checkRunLimit(host, 'run', metrics, settling.atMs), 'timed_out')
    assert.equal(check(), null)
    assert.equal(metrics.terminationReason, 'timed_out')
    budget.exceeded = true
    assert.equal(check(), 'timed_out')
    budget.exceeded = false
    now = T0 + RUN_MS + GRACE_MS
    assert.equal(check(), 'timed_out')
    now = T0 + RUN_MS
    cancel.abort()
    assert.equal(check(), 'timed_out')
  })
})

const GAUNTLET_CASE = 'csv-export-cross-tenant'

/** What the stub scan of one variant reports: its stop reason and the endpoints of its confirmed findings. */
interface StubScan {
  readonly stopReason: string
  readonly endpoints: readonly string[]
  /** The run row's status; any status but `complete` makes a scan without findings exit 1, as the real CLI does. */
  readonly status?: 'budget_paused' | 'failed'
}

async function operatorDataDir(): Promise<string> {
  const dir = tempDir()
  const store = new Store(dir, { autoRecover: false })
  try {
    const { providerId } = saveModelProvider(
      {
        name: 'p',
        endpoint: 'https://api.example/v1',
        protocol: 'responses',
        key: 'sk-test-key-0001',
      },
      store,
    )
    const rates = { inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }
    await saveModelProfile(
      { providerId, name: 'm', model: 'vendor/model-a', contextWindow: 128_000, ...rates },
      store,
      { skipConnectionCheck: true },
    )
  } finally {
    store.close()
  }
  return dir
}

/** Run the real gauntlet live over one case; the stub CLI writes the summary + SARIF a scan would. */
function runLive(
  dataDir: string,
  vulnerable: StubScan,
  cleanTwin: StubScan,
  flags: readonly string[] = [],
) {
  const dir = tempDir()
  const cli = join(dir, 'kovo-cli.mjs')
  writeFileSync(
    cli,
    `import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
const at = f => process.argv[process.argv.indexOf(f) + 1]
const out = at('--output-dir')
const scan = ${JSON.stringify({ vulnerable, cleanTwin })}[out.includes('-clean_twin') ? 'cleanTwin' : 'vulnerable']
const results = scan.endpoints.map(e => ({
  properties: { kovo: { tierSection: 'confirmed' } },
  locations: [{ logicalLocations: [{ kind: 'endpoint', name: at('--origin') + e }] }],
}))
const sarifPath = join(out, 'run.sarif')
writeFileSync(join(out, 'argv.json'), JSON.stringify(process.argv))
writeFileSync(sarifPath, JSON.stringify({ runs: [{ results }] }))
const n = results.length
writeFileSync(join(out, 'summary.json'), JSON.stringify({
  status: scan.status ?? 'complete',
  confirmedCount: n, findingsTotal: n, spentUsd: 0.01, stopReason: scan.stopReason, sarifPath }))
process.exitCode = n > 0 ? 2 : scan.status ? 1 : 0
`,
  )
  const outDir = join(dir, 'out')
  mkdirSync(outDir)
  const r = spawnSync(
    process.execPath,
    [
      join(ROOT, 'scripts', 'flash-gauntlet.mts'),
      ...['--mode', 'live', '--json', '--cases', GAUNTLET_CASE, '--kovo-cli', cli],
      ...['--data-dir', dataDir, '--out-dir', outDir, ...flags],
    ],
    // A stubbed live run never marks this node busy for the real merge scheduler.
    { encoding: 'utf8', env: { ...process.env, KOVO_NODE_LOCKS_DIR: join(dir, 'node-locks') } },
  )
  assert.notEqual(r.stdout, '', r.stderr)
  return { status: r.status, report: JSON.parse(r.stdout) as GauntletReport }
}

describe('3. honest live gauntlet gate (real process)', () => {
  const PLANTED = '/api/exports/contacts.csv'
  const reasonsOf = (r: GauntletReport) => (r.gate.kind === 'fail' ? r.gate.reasons : [])

  it('credits a planted confirmation and passes a twin that concluded silent', async () => {
    const done = { stopReason: 'finished', endpoints: [] }
    // A vulnerable scan may hit the deadline after it confirmed: the finding still counts.
    const hit = { stopReason: 'deadline', endpoints: [PLANTED, '/api/me'] }
    const { status, report } = runLive(await operatorDataDir(), hit, done)
    assert.deepEqual(reasonsOf(report), [])
    assert.equal(status, 0)
    assert.equal(report.vulnConfirmed, 1)
    assert.equal(report.inconclusive, 0)
    const [vuln, twin] = report.cells.map(c =>
      c.outcome.kind === 'conclusive' ? c.outcome.value : assert.fail(c.outcome.detail),
    )
    assert.deepEqual([vuln.confirmed, vuln.plantedConfirmed, vuln.stopReason], [2, 1, 'deadline'])
    assert.equal(twin.stopReason, 'finished')
  })

  it('--topology both scans every variant solo and at the production width, each in its own cell', async () => {
    const done = { stopReason: 'finished', endpoints: [] }
    const hit = { stopReason: 'finished', endpoints: [PLANTED] }
    const { status, report } = runLive(await operatorDataDir(), hit, done, ['--topology', 'both'])
    assert.equal(status, 0, JSON.stringify(reasonsOf(report)))
    assert.deepEqual([report.vulnConfirmed, report.vulnTotal], [2, 2])
    const scans = report.cells.map(c => {
      const cell = `${c.caseId}-${c.variant}${c.topology === 'solo' ? '' : `-${c.topology}`}`
      const file = join(report.runDir!, 'cells', cell, 'out', 'argv.json')
      const argv = JSON.parse(readFileSync(file, 'utf8')) as string[]
      return [c.variant, c.topology, argv.includes('--worker-concurrency')]
    })
    assert.deepEqual(scans, [
      ['vulnerable', 'solo', true],
      ['clean_twin', 'solo', true],
      ['vulnerable', 'burn_sized', false],
      ['clean_twin', 'burn_sized', false],
    ])
  })

  it('a deadline-stopped silent twin is inconclusive and an off-route confirmation earns no recall', async () => {
    const cut = { stopReason: 'deadline', endpoints: [] }
    const off = { stopReason: 'finished', endpoints: ['/api/me'] }
    const { status, report } = runLive(await operatorDataDir(), off, cut)
    assert.equal(status, 1)
    assert.deepEqual(
      reasonsOf(report).map(r => r.kind),
      ['twin_inconclusive', 'recall_zero'],
    )
    assert.equal(report.vulnConfirmed, 0)
    assert.equal(report.inconclusive, 1)
    assert.equal(report.fpGate, 'fail')
    assert.equal(report.spentUsd, 0.02, 'a cut-off cell keeps its reported spend')
  })

  it('a silent budget-paused scan is inconclusive:budget with its spend, never a crash or a hold', async () => {
    const hit = { stopReason: 'finished', endpoints: [PLANTED] }
    const paused = { stopReason: 'finished', endpoints: [], status: 'budget_paused' } as const
    const { status, report } = runLive(await operatorDataDir(), hit, paused)
    assert.equal(status, 1)
    const twin = report.cells[1].outcome
    assert.ok(twin.kind === 'inconclusive' && twin.fault === 'budget', JSON.stringify(twin))
    assert.equal(twin.spentUsd, 0.01)
    const [reason, ...rest] = reasonsOf(report)
    assert.deepEqual(rest, [])
    assert.ok(reason.kind === 'twin_inconclusive' && reason.detail.startsWith('budget: '))
    assert.deepEqual([report.inconclusive, report.cleanTwinFps, report.spentUsd], [1, 0, 0.02])
    const md = readFileSync(join(report.runDir!, 'report.md'), 'utf8')
    assert.match(md, /inconclusive \(budget, \$0\.010\)/)
    // The live default leaves a solo scan time to conclude.
    const argvFile = `cells/${GAUNTLET_CASE}-vulnerable/out/argv.json`
    const argv = JSON.parse(readFileSync(join(report.runDir!, argvFile), 'utf8')) as string[]
    assert.equal(argv[argv.indexOf('--timeout-sec') + 1], '240')
  })

  it('findings of a budget-paused scan still count, and any other exit 1 stays no_verdict', async () => {
    const pausedHit = {
      stopReason: 'finished',
      endpoints: [PLANTED],
      status: 'budget_paused',
    } as const
    const failed = { stopReason: 'finished', endpoints: [], status: 'failed' } as const
    const dataDir = await operatorDataDir()
    const recall = runLive(dataDir, pausedHit, failed).report
    assert.equal(recall.vulnConfirmed, 1)
    const twin = recall.cells[1].outcome
    assert.ok(twin.kind === 'inconclusive' && twin.fault === 'no_verdict', JSON.stringify(twin))
    assert.equal(recall.spentUsd, null, 'a crashed cell leaves the spend unknown')
    const fp = runLive(dataDir, pausedHit, pausedHit).report
    assert.equal(reasonsOf(fp)[0]?.kind, 'twin_fp', 'a paused twin never hides its false positive')
  })
})
