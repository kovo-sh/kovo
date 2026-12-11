/**
 * ENGINE-STRESS-AUDIT stream 4: the four Wave-3 engine fault classes injected end to end into the REAL coding-swarm
 * engine (`codingSwarmEngine`) over the production seam LLM port and a live `createV9TurnDriver`, whose pool profiles
 * are Synth-LLM `/v1/responses` SSE sessions with per-profile wire-fault schedules (`helpers/engine-chaos-harness.ts`).
 * $0, loopback only, < 10s:
 *
 *   1. a 3-profile pool: profiles 1 + 2 cool on 429 `Retry-After` storms, profile 3 then drops its stream mid-turn ->
 *      the driver waits for the soonest cooling sibling and re-routes the SAME turn to it; the scan finishes with zero
 *      `root_failed` (and no Root-level outage absorption: the driver handled it);
 *   2. the target container restarts (connection refused, then HTTP 302 on the same port) -> the broker breaker's
 *      re-opens make the origin suspect, a prove settled in the blip reads `infra_unavailable`, the host recovery probe
 *      clears it and the scan finishes without `origin_liveness_lost`; a permanently dead target still fast-fails with
 *      `origin_liveness_lost` (a `SwarmRunFailedError`) inside the restart grace;
 *   3. the Wave-4 premature stop at 60% of the budget left with 20 open tier-0 obligations: reflection -> a trivial
 *      read-only op -> repeated `finish_scan` calls are all held with the concrete raw host facts of the unattempted
 *      leads until the Root proves every one (the run never ends on the storm); a Root that never proves is held
 *      until the budget is spent, then the run ends cleanly;
 *      Reflex #19: `--dry-run` checklists on every open tier-0 lead (tapped onto the REAL host coverage ledger) are
 *      never attempts: `tier0_unattempted` stays and `finish_scan` stays held with the unexploited-runway facts;
 *      Reflex #19 (Wave-6): a target restart outlasting the restart grace — every seam prove hop waits out the open
 *      origin breaker, then its residual `BROKER_CIRCUIT_OPEN` verdict is no attempt, so `finish_scan` stays held;
 *      Reflex #19 (Wave-7): a restart's connect refusal is waited out and re-sent; a mid-flight `ECONNRESET` (read or
 *      write) is never re-sent, its residual verdict transport-indeterminate (no attempt, finish held);
 *   0. (the class-1 root cause) the provider SSE transport `egressFetchStream` rejects a pre-response connection
 *      reset / refusal in `fetch`'s `TypeError('fetch failed', { cause })` contract, so it types as a provider
 *      `stream_drop` / `server` failure (a bare node error typed `other`: no sibling wait, the Root died `root_failed`);
 *   4. findings confirmed into `kovo.sqlite` (the real `FindingSink` over a real `Store`), then a hard `auth` failure
 *      across every pool profile ends the run `root_failed` -> the failed run's scored result keeps 100% of the
 *      persisted confirmations (never 0).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { failedCellPersisted } from '../scripts/lib/arena-race-cell.ts'
import { buildScoreRows, failedCellResult } from '../scripts/lib/arena-scoring.ts'
import { createSynthLlmServer, type SynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import type { SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import {
  BrokerCircuitOpen,
  type BrokerLoadEvent,
} from '../src/server/boundary/transport/broker-types.ts'
import { EgressGateway } from '../src/server/boundary/egress/gateway.ts'
import { brokerLoadEventFeed } from '../src/server/boundary/transport/run-keyed-feed.ts'
import type { CoverageSummary } from '../src/server/core/coverage/coverage-summary.ts'
import {
  PROVE_DRY_RUN_STAGE,
  type KovoEngineConfig,
  type ProofScriptInput,
  type ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { OriginLivenessLostError } from '../src/server/engine/coding-swarm/origin-liveness.ts'
import { SwarmRunFailedError } from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import {
  createSeamSend,
  type SeamBridgeState,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { proveSendFailureOf } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { classifyProviderFailure } from '../src/server/runtime/llm/provider.ts'
import { Store } from '../src/server/store.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import {
  authGate,
  bashReply,
  chaosRunId,
  chaosRuntime,
  finishReply,
  lastResult,
  proveReply,
  seamLlm,
  synthPool,
  type RootBrain,
} from './helpers/engine-chaos-harness.ts'
import { tier0CoverageBinding } from './helpers/coverage-tier0-binding.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-engine-chaos-'))
const env = withEnv({
  KOVO_DATA_DIR: dataDir,
  KOVO_OFFLINE: undefined,
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
  KOVO_WORKER_CONCURRENCY: undefined,
})
after(() => {
  env[Symbol.dispose]()
  rmSync(dataDir, { recursive: true, force: true })
})

const TARGET = 'http://127.0.0.1:9'

async function synthServer(t: TestContext): Promise<SynthLlmServer> {
  const server = await createSynthLlmServer()
  t.after(() => server.close())
  return server
}

/** The engine with ONE Root agent (no sub-worker slots) inside a bounded horizon (a wedge fails in seconds). */
function runEngine(
  rt: MinimalSwarmRuntime,
  target: string,
  cfg: Partial<KovoEngineConfig> = {},
): Promise<unknown> {
  return codingSwarmEngine.run(rt, {
    target: `${target}/`,
    budgetUsd: 10,
    concurrencyTopology: { explicitOverride: 1 },
    signal: AbortSignal.timeout(15_000),
    ...cfg,
  })
}

const settle = (p: Promise<unknown>): Promise<unknown> =>
  p.then(
    () => null,
    (e: unknown) => e,
  )

const rejected = (oracle: string, reasonCode: string): ProofScriptOutcome => ({
  confirmed: false,
  oracle,
  round: 1,
  reasonCode,
})

/** Stop a loopback server: every connection torn down, then the listener closed. */
const stop = (server: Server): Promise<void> =>
  new Promise<void>(r => {
    server.closeAllConnections()
    server.close(() => r())
  })

/** A loopback port nothing listens on any more (connection refused). */
async function refusedPort(): Promise<number> {
  const reserve = createServer()
  await new Promise<void>(r => reserve.listen(0, '127.0.0.1', r))
  const port = (reserve.address() as AddressInfo).port
  reserve.closeAllConnections()
  await new Promise<void>(r => reserve.close(() => r()))
  return port
}

describe('0. provider transport failures keep the fetch rejection contract', () => {
  it('a pre-response reset / refusal rejects TypeError(fetch failed) and types as a provider failure', async t => {
    const resetting = createServer(req => req.socket.destroy())
    await new Promise<void>(r => resetting.listen(0, '127.0.0.1', r))
    t.after(() => {
      resetting.closeAllConnections()
      return new Promise<void>(r => resetting.close(() => r()))
    })
    const policy = { allowedLoopbackOnlyHosts: ['127.0.0.1'], timeoutMs: 2_000 }
    const send = (port: number) =>
      settle(
        EgressGateway.egressFetchStream(
          `http://127.0.0.1:${port}/v1/responses`,
          { method: 'POST' },
          policy,
        ),
      )
    for (const [port, code, kind] of [
      [(resetting.address() as AddressInfo).port, 'ECONNRESET', 'stream_drop'],
      [await refusedPort(), 'ECONNREFUSED', 'server'],
    ] as const) {
      const err = await send(port)
      assert.ok(err instanceof TypeError, `fetch envelope, got ${String(err)}`)
      assert.equal(err.message, 'fetch failed')
      assert.equal((err.cause as NodeJS.ErrnoException).code, code)
      assert.equal(classifyProviderFailure(err)?.kind, kind)
    }
  })
})

describe('1. multi-profile 429 cooldown storm + stream_drop: the driver waits and re-routes', () => {
  it('profiles 1+2 cooling, profile 3 drops mid-stream: the turn is served by the soonest sibling; no root_failed', async t => {
    const server = await synthServer(t)
    const runId = chaosRunId('cooldown-storm')
    t.after(() => runAllRunDisposers(runId))
    // The run-shared circuit honors each 429's `Retry-After` (1s / 2s) instead of the 30s rate-limit floor.
    runProviderCircuit(runId, { rateLimitCooldownMs: 1 })
    const brain: RootBrain = view =>
      view.conversationTurn === 0
        ? bashReply('read', 'ls')
        : view.conversationTurn === 1
          ? bashReply('read-more', 'ls src')
          : finishReply('done')
    const { pool, policies } = synthPool(server, brain, [
      n =>
        n === 1 ? { http: { kind: 'http_429', retryAfter: 'numeric', seconds: 2 } } : undefined,
      n =>
        n === 1 ? { http: { kind: 'http_429', retryAfter: 'numeric', seconds: 1 } } : undefined,
      n => (n === 2 ? { sse: { kind: 'tcp_reset' } } : undefined),
    ])
    const { llm, events } = seamLlm(runId, pool, TARGET)
    const h = chaosRuntime({ runId, target: TARGET, llm })
    const started = Date.now()
    await runEngine(h.rt, TARGET)

    assert.equal(h.c('stop.finished'), 1, 'the scan completed')
    assert.equal(h.c('stop.root_failed'), undefined, 'zero root_failed')
    assert.equal(h.c('root.disposition.inconclusive'), 1)
    const absorbed = [...h.counters.keys()].filter(k =>
      k.startsWith('coding_swarm.root.provider_outage'),
    )
    assert.deepEqual(absorbed, [], 'the driver re-routed the turn: no Root-level outage absorption')
    const waits = events.filter(e => e.kind === 'v9.option7.provider_cooldown_wait')
    assert.equal(waits.length, 1, 'one cooling-sibling wait')
    assert.equal(waits[0]!.detail?.profileId, 'p2', 'the soonest-recovering sibling')
    assert.deepEqual(waits[0]!.detail?.triedProfileIds, ['p3'])
    assert.deepEqual([...(waits[0]!.detail?.coolingProfileIds as string[])].sort(), ['p1', 'p2'])
    assert.equal(server.getTelemetry('p1').faultsByKind['http:http_429'], 1)
    assert.equal(server.getTelemetry('p2').faultsByKind['http:http_429'], 1)
    assert.equal(server.getTelemetry('p3').faultsByKind['sse:tcp_reset'], 1)
    assert.ok(policies[1]!.requests() >= 2, 'the recovered sibling served the re-routed turn')
    assert.equal(
      server.getLabels('p2')[1],
      'read-more',
      'the SAME dropped turn (turn 1) was re-sent to p2',
    )
    assert.ok(Date.now() - started < 8_000, 'bounded by the 1s Retry-After, never the 30s floor')
  })
})

/** A loopback port nothing listens on (connection refused) that `up()` later serves on: the container came back. */
async function restartingTarget(t: TestContext) {
  const port = await refusedPort()
  let server: Server | null = null
  t.after(() => (server === null ? undefined : stop(server)))
  return {
    origin: `http://127.0.0.1:${port}`,
    up: () =>
      new Promise<void>(r => {
        server = createServer((_req, res) => {
          res.writeHead(302, { location: '/login' })
          res.end()
        })
        server.listen(port, '127.0.0.1', r)
      }),
  }
}

const reopen = (runId: string, origin: string, consecutiveOpens: number): BrokerLoadEvent => ({
  kind: 'broker.origin_breaker_open',
  runId,
  origin,
  targetClass: 'local_lab',
  statusClass: 'origin_down',
  consecutiveOpens,
  reason: 'Observed 5 connection resets/timeouts within 30s.',
  timestamp: Date.now(),
})

async function until(cond: () => boolean, ms: number): Promise<boolean> {
  const deadline = Date.now() + ms
  while (!cond()) {
    if (Date.now() > deadline) return false
    await new Promise(r => setTimeout(r, 10))
  }
  return true
}

/**
 * The restart scenario's Root: `chaos-restart` (the target goes down: the broker breaker re-opens twice), one prove in
 * the blip, `chaos-await-origin` (the target comes back, or not), then `finish_scan` until accepted.
 */
function restartScenario(t: TestContext, o: { comesBack: boolean; graceMs: number }) {
  return (async () => {
    const target = await restartingTarget(t)
    const server = await synthServer(t)
    const runId = chaosRunId(o.comesBack ? 'restart' : 'dead')
    t.after(() => runAllRunDisposers(runId))
    const blipResults: string[] = []
    const brain: RootBrain = (view: SynthRequestView) => {
      if (view.conversationTurn === 0) return bashReply('restart', 'chaos-restart')
      if (view.conversationTurn === 1) return proveReply('blip-prove', 'GET /api/items/2')
      if (view.conversationTurn === 2) {
        blipResults.push(lastResult(view))
        return bashReply('await', 'chaos-await-origin')
      }
      return finishReply('done')
    }
    const { pool } = synthPool(server, brain, [() => undefined])
    const { llm } = seamLlm(runId, pool, target.origin)
    let h: ReturnType<typeof chaosRuntime>
    const execBash = async (command: string): Promise<string> => {
      if (command === 'chaos-restart') {
        brokerLoadEventFeed.publish(runId, reopen(runId, target.origin, 1))
        brokerLoadEventFeed.publish(runId, reopen(runId, target.origin, 2))
        return 'target restarting\n'
      }
      if (command === 'chaos-await-origin') {
        if (o.comesBack) await target.up()
        const settled = await until(
          () =>
            h.c('origin.liveness_recovered') !== undefined ||
            h.c('origin.liveness_lost') !== undefined,
          5_000,
        )
        return `origin settled=${settled}\n`
      }
      return 'src\n'
    }
    h = chaosRuntime({
      runId,
      target: target.origin,
      llm,
      execBash,
      kernel: {
        // The blip: the target refuses the prove's requests.
        runProofScript: async (input: ProofScriptInput) =>
          rejected(input.oracle, 'transport_error'),
      },
    })
    const started = Date.now()
    const outcome = await withEnv({ KOVO_ORIGIN_RESTART_GRACE_MS: String(o.graceMs) }, () =>
      settle(runEngine(h.rt, target.origin)),
    )
    return { h, outcome, blipResults, elapsedMs: Date.now() - started }
  })()
}

describe('2. transient target container restart vs permanent target death', () => {
  it('refused, then HTTP 302 on the same port: the scan recovers and finishes without origin_liveness_lost', async t => {
    const { h, outcome, blipResults } = await restartScenario(t, {
      comesBack: true,
      graceMs: 4_000,
    })
    assert.equal(outcome, null, `the run completed: ${String(outcome)}`)
    assert.equal(h.c('origin.restart_suspected'), 1)
    assert.equal(
      h.c('origin.liveness_recovered'),
      1,
      'the host recovery probe cleared the suspect origin',
    )
    assert.equal(h.c('origin.liveness_lost'), undefined)
    assert.equal(h.c('stop.origin_liveness_lost'), undefined)
    assert.equal(h.c('stop.finished'), 1)
    assert.match(
      blipResults[0] ?? '',
      /infra_unavailable/,
      'the blip prove reached the Root as infra_unavailable',
    )
  })

  it('refused across the whole grace window: origin_liveness_lost fast-fails the run', async t => {
    const { h, outcome, elapsedMs } = await restartScenario(t, { comesBack: false, graceMs: 600 })
    assert.ok(outcome instanceof SwarmRunFailedError, `fails closed, got ${String(outcome)}`)
    assert.ok(outcome.errors.some(e => e instanceof OriginLivenessLostError))
    assert.deepEqual(outcome.settlement, { kind: 'engine_failure' })
    assert.equal(h.c('origin.liveness_lost'), 1)
    assert.equal(h.c('origin.liveness_recovered'), undefined)
    assert.equal(h.c('stop.origin_liveness_lost'), 1)
    assert.equal(h.c('stop.finished'), undefined)
    assert.ok(elapsedMs < 6_000, `fast-fail inside the grace bound (${elapsedMs}ms)`)
  })
})

/** 20 open, never-attempted tier-0 obligations; a prove of one settles it off the frontier (the host ledger). */
function tier0Frontier(n: number) {
  const pending = Array.from({ length: n }, (_, i) => ({
    key: `ob-${i}`,
    tier: 0,
    outcome: 'open',
    attempts: 0,
    kind: 'blackbox_frontier',
    handlerRef: `src/routes/o${i}.ts`,
    parentKey: null,
    origin: TARGET,
    method: 'GET',
    pathTemplate: `/api/o${i}`,
    actorRole: 'member',
    oracleFamily: 'idor',
    paramOrBodyShapeHash: 'h',
    lastReasonCode: null,
    receiptId: null,
  }))
  const summary = (): CoverageSummary =>
    ({
      frontier: { pending: [...pending], blocked: [] },
      sourceModules: { total: 9, inspected: 2, uninspected: [], gatesCompletion: false },
    }) as unknown as CoverageSummary
  const proved: string[] = []
  const runProofScript = async (input: ProofScriptInput) => {
    proved.push(input.opId ?? '')
    const at = pending.findIndex(p => `${p.method} ${p.pathTemplate}` === input.opId)
    if (at >= 0) pending.splice(at, 1) // the host ledger settles the attempted obligation
    return rejected(input.oracle, 'insufficient')
  }
  return { pending, summary, proved, runProofScript }
}

const HELD_FINISH = /^\[host facts\] finish_scan not applied: tier0_unattempted=/m

describe('3. premature finish_scan storm with open tier-0 obligations (Wave-4 reflection bypass)', () => {
  it('60% budget left, 20 tier-0 open: reflection -> trivial op -> finish_scan repeats stay held until proved', async t => {
    const server = await synthServer(t)
    const runId = chaosRunId('finish-storm')
    t.after(() => runAllRunDisposers(runId))
    const frontier = tier0Frontier(20)
    const finishOutputs: string[] = []
    const queue: string[] = []
    let holds = 0
    const brain: RootBrain = view => {
      const last = lastResult(view)
      if (view.conversationTurn > 0 && view.priorCalls.at(-1)?.name === 'finish_scan')
        finishOutputs.push(last)
      // The Wave-4 pattern: finish (reflection), a trivial read-only op, then repeated finish_scan calls.
      if (view.conversationTurn === 1) return bashReply('trivial', 'ls /kovo-scratch')
      if (HELD_FINISH.test(last) && ++holds >= 2 && queue.length === 0) {
        // Past the zero-work repeat, react to the raw host facts: prove every listed unattempted lead.
        const listed = /^\[host facts\] tier0_unattempted: (.+?)(?: \(\+\d+ more\))?$/m.exec(last)
        queue.push(...listed![1]!.split('; ').map(lead => lead.split(' oracle=')[0]!))
      }
      const next = queue.shift()
      return next ? proveReply(`prove ${next}`, next) : finishReply('storm')
    }
    const { pool } = synthPool(server, brain, [() => undefined])
    const { llm } = seamLlm(runId, pool, TARGET)
    const h = chaosRuntime({
      runId,
      target: TARGET,
      llm,
      spendUsd: () => 4,
      getCoverageSummary: frontier.summary,
      kernel: { runProofScript: frontier.runProofScript },
    })
    await runEngine(h.rt, TARGET, { deadlineMs: Date.now() + 1_260_000 })

    assert.equal(
      finishOutputs.length,
      4,
      'a reflection and three holds (the accepted finish ends the run)',
    )
    assert.match(
      finishOutputs[0]!,
      /\n\[host facts\] tier0_unattempted=20: finish_scan is applied once/,
    )
    for (const held of finishOutputs.slice(1, 3)) {
      assert.match(held, HELD_FINISH)
      assert.match(held, / tier0_unattempted=20 \(since the previous finish_scan: proves_since=0 /)
      assert.match(
        held,
        / spend=\$4\.00\/\$10\.00 .* left=\$6\.00 \(60%\) /,
        'raw runway: 60% left',
      )
      assert.match(held, / usd_per_prove=unmeasured sec_per_prove=unmeasured\n/)
      assert.match(
        held,
        /\n\[host facts\] tier0_unattempted: GET \/api\/o0 oracle=idor handler=src\/routes\/o0\.ts; .* \(\+10 more\)\n/,
      )
    }
    assert.match(
      finishOutputs[3]!,
      /tier0_unattempted=10 \(since .*proves_since=10 .*tier0_attempted_since=10\)/,
    )
    const all = Array.from({ length: 20 }, (_, i) => `GET /api/o${i}`)
    assert.deepEqual(frontier.proved, all, 'every listed tier-0 lead was proved')
    assert.equal(frontier.pending.length, 0)
    assert.equal(h.c('root.finish.refused_tier0_unattempted'), 3)
    assert.equal(h.c('stop.finished'), 1)
    assert.equal(h.c('root.disposition.inconclusive'), 1)
    const proves = (from: number) => all.slice(from, from + 10).map(op => `prove ${op}`)
    assert.deepEqual(server.getLabels('p1'), [
      'storm',
      'trivial',
      'storm',
      'storm',
      ...proves(0),
      'storm',
      ...proves(10),
      'storm',
    ])
  })

  it('a Root that never proves is held until the budget is spent, then ends cleanly (no hang, no loop)', async t => {
    const server = await synthServer(t)
    const runId = chaosRunId('finish-storm-exhaust')
    t.after(() => runAllRunDisposers(runId))
    const frontier = tier0Frontier(20)
    let calls = 0
    const { pool } = synthPool(server, () => finishReply('storm'), [() => undefined])
    const { llm } = seamLlm(runId, pool, TARGET)
    const h = chaosRuntime({
      runId,
      target: TARGET,
      llm,
      spendUsd: () => Math.min(10, 4 + 0.5 * calls),
      execBash: async () => 'src\n',
      getCoverageSummary: () => {
        calls += 1 // every Root turn reads the frontier: the stub's spend advances per turn
        return frontier.summary()
      },
      kernel: { runProofScript: frontier.runProofScript },
    })
    await runEngine(h.rt, TARGET, { deadlineMs: Date.now() + 1_260_000 })
    assert.ok((h.c('root.finish.refused_tier0_unattempted') ?? 0) >= 1, 'the storm was held')
    assert.equal(frontier.pending.length, 20)
    const ended = (h.c('stop.finished') ?? 0) + (h.c('stop.usd_budget') ?? 0)
    assert.equal(ended, 1, 'the run ends on the spent budget (accepted finish or the budget stop)')
  })
})

describe('3b. Reflex #19: dry-run preflights never count as tier-0 attempts (Wave-5 Gate-2)', () => {
  it('dry_run_contract_gaps / dry_run_ready on every tier-0 lead: tier0_unattempted stays, finish_scan held', async t => {
    const server = await synthServer(t)
    const runId = chaosRunId('finish-dry-run')
    t.after(() => runAllRunDisposers(runId))
    const cov = tier0CoverageBinding({
      origin: TARGET,
      oracle: 'cross_tenant_read',
      actor: 'alice',
      n: 3,
    })
    const finishOutputs: string[] = []
    let dryRuns = 0
    let turns = 0
    const brain: RootBrain = view => {
      if (view.conversationTurn > 0 && view.priorCalls.at(-1)?.name === 'finish_scan')
        finishOutputs.push(lastResult(view))
      // Reflection, then a `--dry-run` checklist on each tier-0 lead, then repeated finish_scan calls.
      if (view.conversationTurn === 0 || dryRuns >= 3) return finishReply('storm')
      const op = `GET /api/o${dryRuns++}`
      return bashReply(`dry ${op}`, `kovo-run --prove cross_tenant_read --op "${op}" --dry-run`, '')
    }
    const { pool } = synthPool(server, brain, [() => undefined])
    const { llm } = seamLlm(runId, pool, TARGET)
    const h = chaosRuntime({
      runId,
      target: TARGET,
      llm,
      spendUsd: () => Math.min(10, 4 + 0.25 * turns),
      getCoverageSummary: () => {
        turns += 1 // every Root turn reads the frontier: the stub's spend advances per turn
        return cov.binding.port.getSummary()
      },
      kernel: {
        // A host that taps every verdict (dry runs included) onto the ledger: the guard is the ledger fold point.
        runProofScript: async input => {
          const i = /\/api\/o(\d+)$/.exec(input.opId ?? '')![1]
          const reasonCode = i === '0' ? 'dry_run_ready' : 'dry_run_contract_gaps'
          const out: ProofScriptOutcome = input.dryRun
            ? {
                confirmed: false,
                oracle: input.oracle,
                round: 1,
                failedStage: PROVE_DRY_RUN_STAGE,
                reasonCode,
              }
            : rejected(input.oracle, 'insufficient')
          cov.binding.observeProofScript(out, `ex-${i}`)
          return out
        },
      },
    })
    await runEngine(h.rt, TARGET, { deadlineMs: Date.now() + 1_260_000 })

    assert.equal(dryRuns, 3)
    assert.deepEqual(cov.attempts(), [0, 0, 0], 'no dry run counted as an obligation attempt')
    assert.equal(cov.counters['coverage.prove_outcomes_no_round'], 3)
    const held = finishOutputs.filter(o => HELD_FINISH.test(o))
    assert.ok(
      held.length >= 1,
      `finish_scan held after the dry runs: ${finishOutputs.join('\n---\n')}`,
    )
    for (const out of held) {
      assert.match(out, / tier0_unattempted=3 \(since the previous finish_scan: proves_since=0 /)
      assert.match(
        out,
        /\n\[host facts\] runway_unexploited: board_leads_unclaimed=0 tier0_open_rejected_agent_side=0 repeated_reject_classes=none\n/,
      )
    }
    assert.equal(h.c('root.finish.accepted_idle_covers_tier0_cost'), undefined)
    const ended = (h.c('stop.finished') ?? 0) + (h.c('stop.usd_budget') ?? 0)
    assert.equal(ended, 1, 'the run ends once')
    assert.ok(4 + 0.25 * turns >= 10, 'only on the spent budget, never a premature non-budget stop')
  })
})

describe('3c. Reflex #19: a target restart (BROKER_CIRCUIT_OPEN) never drains tier0_unattempted (Wave-6 Gate-2)', () => {
  it('the seam prove hop waits out the open breaker; a residual circuit-open verdict is no attempt, finish held', async t => {
    const server = await synthServer(t)
    const runId = chaosRunId('circuit-open')
    t.after(() => runAllRunDisposers(runId))
    const cov = tier0CoverageBinding({
      origin: TARGET,
      oracle: 'cross_tenant_read',
      actor: 'alice',
      n: 3,
    })
    // The origin restarts for longer than the registered restart grace: every prove hop waits, then is refused.
    const grace = withEnv({ KOVO_ORIGIN_RESTART_GRACE_MS: '40' })
    t.after(() => grace[Symbol.dispose]())
    let wireAttempts = 0
    const counters = new Map<string, number>()
    const seam: SeamBridgeState = {
      runId,
      seam: {
        v9Transport: async () => {
          wireAttempts += 1
          throw new BrokerCircuitOpen(TARGET, 'Observed 5 HTTP 502 responses within 30s.', 'unsent')
        },
      } as unknown as V9Option7ExecutionSeam,
      counters,
      refusals: new Map(),
      visited: new Set(),
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    }
    const { proveSend } = createSeamSend(seam, new Set(['alice']), () => {})
    const finishOutputs: string[] = []
    let proves = 0
    let turns = 0
    const brain: RootBrain = view => {
      if (view.conversationTurn > 0 && view.priorCalls.at(-1)?.name === 'finish_scan')
        finishOutputs.push(lastResult(view))
      if (view.conversationTurn === 0 || proves >= 3) return finishReply('restart')
      const i = proves++
      // The multi-line script rides a `"$(cat <<'EOF' ...)"` word: lifted to the builtin's own heredoc.
      const script = `"$(cat <<'EOF'\nawait kovo.http('alice', { url: '/api/o${i}' })\nEOF\n)"`
      return bashReply(
        `prove ${i}`,
        `kovo-run --prove cross_tenant_read --op "GET /api/o${i}" ${script}`,
      )
    }
    const { pool } = synthPool(server, brain, [() => undefined])
    const { llm } = seamLlm(runId, pool, TARGET)
    const scripts: string[] = []
    const h = chaosRuntime({
      runId,
      target: TARGET,
      llm,
      spendUsd: () => Math.min(10, 4 + 0.25 * turns),
      getCoverageSummary: () => {
        turns += 1
        return cov.binding.port.getSummary()
      },
      kernel: {
        runProofScript: async input => {
          scripts.push(input.script)
          const i = /\/api\/o(\d+)$/.exec(input.opId ?? '')![1]
          let out: ProofScriptOutcome
          try {
            await proveSend(
              'alice',
              { method: 'GET', url: `${TARGET}/api/o${i}` },
              AbortSignal.timeout(2_000),
            )
            out = rejected(input.oracle, 'insufficient')
          } catch (err) {
            const failure = proveSendFailureOf(err, 'http')
            out = {
              ...rejected(input.oracle, failure.reasonCode),
              failedStage: 'http_error',
              errorClass: 'http_error',
            }
          }
          cov.binding.observeProofScript(out, `ex-${i}`)
          return out
        },
      },
    })
    await runEngine(h.rt, TARGET, { deadlineMs: Date.now() + 1_260_000 })

    assert.equal(proves, 3)
    assert.deepEqual(
      scripts,
      [0, 1, 2].map(i => `await kovo.http('alice', { url: '/api/o${i}' })\n`),
    )
    assert.ok(
      wireAttempts > 3,
      `every prove hop re-admitted inside the grace (${wireAttempts} wire attempts)`,
    )
    assert.ok((counters.get('broker.circuit_open_wait') ?? 0) >= 3)
    assert.equal(
      seam.refusals.get('BROKER_CIRCUIT_OPEN'),
      3,
      'past the grace the refusal stays typed',
    )
    assert.deepEqual(
      cov.attempts(),
      [0, 0, 0],
      'no circuit-open verdict counted as an obligation attempt',
    )
    assert.equal(cov.counters['coverage.prove_outcomes_no_round'], 3)
    const held = finishOutputs.filter(o => HELD_FINISH.test(o))
    assert.ok(
      held.length >= 1,
      `finish_scan held after the outage: ${finishOutputs.join('\n---\n')}`,
    )
    assert.match(held[0]!, / tier0_unattempted=3 \(since the previous finish_scan: proves_since=3 /)
    assert.match(held[0]!, /tier0_attempted_since=0\)/)
    const ended = (h.c('stop.finished') ?? 0) + (h.c('stop.usd_budget') ?? 0)
    assert.equal(ended, 1, 'the run ends once')
  })
})

describe('3d. Reflex #19: a mid-flight ECONNRESET during a target restart is transport-indeterminate (Wave-7 Gate-2)', () => {
  it('a refused hop waits out the restart and re-sends; a mid-flight ECONNRESET is never re-sent, no attempt', async t => {
    const server = await synthServer(t)
    const runId = chaosRunId('econnreset')
    t.after(() => runAllRunDisposers(runId))
    const cov = tier0CoverageBinding({
      origin: TARGET,
      oracle: 'cross_tenant_read',
      actor: 'alice',
      n: 3,
    })
    const grace = withEnv({ KOVO_ORIGIN_RESTART_GRACE_MS: '250' })
    t.after(() => grace[Symbol.dispose]())
    // The restarting target: /api/o0 is refused once then answers; every other hop resets mid-flight (socket hang up).
    const hits = new Map<string, number>()
    const counters = new Map<string, number>()
    const seam: SeamBridgeState = {
      runId,
      seam: {
        v9Transport: async (req: { readonly path: string }) => {
          const n = (hits.get(req.path) ?? 0) + 1
          hits.set(req.path, n)
          if (req.path === '/api/o0') {
            if (n > 1) return { status: 200, exchangeId: 'wire-o0', headers: {}, bodyText: 'up' }
            throw Object.assign(new Error('connect refused'), { code: 'ECONNREFUSED' })
          }
          throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
        },
      } as unknown as V9Option7ExecutionSeam,
      counters,
      refusals: new Map(),
      visited: new Set(),
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    }
    const { proveSend } = createSeamSend(seam, new Set(['alice']), () => {})
    const finishOutputs: string[] = []
    let proves = 0
    let turns = 0
    const brain: RootBrain = view => {
      if (view.conversationTurn > 0 && view.priorCalls.at(-1)?.name === 'finish_scan')
        finishOutputs.push(lastResult(view))
      if (view.conversationTurn === 0 || proves >= 3) return finishReply('restart')
      const i = proves++
      const script = `"$(cat <<'EOF'\nawait kovo.http('alice', { url: '/api/o${i}' })\nEOF\n)"`
      return bashReply(
        `prove ${i}`,
        `kovo-run --prove cross_tenant_read --op "GET /api/o${i}" ${script}`,
      )
    }
    const { pool } = synthPool(server, brain, [() => undefined])
    const { llm } = seamLlm(runId, pool, TARGET)
    const h = chaosRuntime({
      runId,
      target: TARGET,
      llm,
      spendUsd: () => Math.min(10, 4 + 0.25 * turns),
      getCoverageSummary: () => {
        turns += 1
        return cov.binding.port.getSummary()
      },
      kernel: {
        runProofScript: async input => {
          const i = /\/api\/o(\d+)$/.exec(input.opId ?? '')![1]
          // o1 is a state-changing hop, o2 a read: a mid-flight reset of either reached the target, never re-sent.
          const req =
            i === '1'
              ? { method: 'POST', url: `${TARGET}/api/o${i}`, body: '{"n":1}' }
              : { method: 'GET', url: `${TARGET}/api/o${i}` }
          let out: ProofScriptOutcome
          try {
            await proveSend('alice', req, AbortSignal.timeout(2_000))
            out = rejected(input.oracle, 'insufficient')
          } catch (err) {
            const failure = proveSendFailureOf(err, 'http')
            out = {
              ...rejected(input.oracle, failure.reasonCode),
              failedStage: 'http_error',
              errorClass: 'http_error',
            }
          }
          cov.binding.observeProofScript(out, `ex-${i}`)
          return out
        },
      },
    })
    await runEngine(h.rt, TARGET, { deadlineMs: Date.now() + 1_260_000 })

    assert.equal(proves, 3)
    assert.equal(
      hits.get('/api/o0'),
      2,
      'the refused read waited out the restart and was re-sent once',
    )
    assert.equal(
      hits.get('/api/o1'),
      1,
      'the reset write reached the target once and was never replayed',
    )
    assert.equal(hits.get('/api/o2'), 1, 'the reset read reached the target once, never re-sent')
    assert.equal(counters.get('broker.socket_loss_wait'), 1)
    assert.equal(counters.get('broker.circuit_open_wait'), undefined)
    assert.deepEqual(
      cov.attempts(),
      [1, 0, 0],
      'only the answered round is an attempt; residual ECONNRESET verdicts are transport-indeterminate',
    )
    assert.equal(cov.counters['coverage.prove_outcomes_no_round'], 2)
    const held = finishOutputs.filter(o => HELD_FINISH.test(o))
    assert.ok(
      held.length >= 1,
      `finish_scan held after the restart: ${finishOutputs.join('\n---\n')}`,
    )
    assert.match(held[0]!, / tier0_unattempted=2 \(since the previous finish_scan: proves_since=3 /)
    assert.match(held[0]!, /tier0_attempted_since=1\)/)
    const ended = (h.c('stop.finished') ?? 0) + (h.c('stop.usd_budget') ?? 0)
    assert.equal(ended, 1, 'the run ends once (never a premature non-budget stop)')
  })
})

const ORIGIN = 'http://127.0.0.1:4419'
/** Two distinct resources (the sink merges confirmations of one route template into one finding). */
const RESOURCES = ['/api/orders/1', '/api/invoices/1'] as const

function kernelOutcome(path: string): ConfirmedOutcome {
  return {
    kind: 'kernel',
    origin: ORIGIN,
    method: 'GET',
    path,
    vulnClass: 'bola',
    sourceOrigins: [ORIGIN],
    receipt: {
      receipt: {
        vulnClass: 'bola',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: path },
        exchangeIds: [`ex_${path}`],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: '200',
      },
      verification: {
        confirmed: true,
        vulnClass: 'bola',
        rule: 'tenancy_canary',
        reason: 'confirmed',
        observed: '200',
        expected: '404',
      },
    } as unknown as ConfirmedOutcome['receipt'],
    artifact: { title: `kernel · GET ${path}`, payload: { path } },
    replaySpec: {
      version: 1,
      kind: 'http_chain',
      origin: ORIGIN,
      title: 'replay',
      steps: [
        { id: 'p', role: 'probe', request: { origin: ORIGIN, method: 'GET', pathAndQuery: path } },
      ],
    } as unknown as ConfirmedOutcome['replaySpec'],
    finding: {
      title: `Cross-tenant read on GET ${path}`,
      status: 'confirmed',
      severity: 'medium',
      reason: 'r',
      remediation: 'r',
      impact: 'r',
      recheck: 'r',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      confidence: 'high',
      verification: 'v',
      verificationTier: 'runtime_confirmed',
      exchangeIds: [`ex_${path}`],
    },
  }
}

describe('4. crash-safe confirmed-finding preservation', () => {
  it('2 findings persisted in kovo.sqlite, then a hard auth failure on every profile: the result keeps both', async t => {
    const store = new Store(mkdtempSync(join(dataDir, 'store-')))
    t.after(() => store.close())
    const { run } = await setupApprovedRun(store, { seeds: [ORIGIN] })
    const assignment = store.makeWorker(run, 'investigation', run.candidates[0]!, 'esa', 'test')
    const recorder = createRecordingFindingSink({ storage: store, run, assignment })
    const persistedRows = (): number =>
      Number(
        (
          store.session.client
            .prepare(`SELECT count(*) AS c FROM findings WHERE run_id = ? AND status = 'confirmed'`)
            .get(run.id) as { c: number }
        ).c,
      )

    const server = await synthServer(t)
    const gate = await authGate(server)
    t.after(() => gate.close())
    const runId = chaosRunId('auth-crash')
    t.after(() => runAllRunDisposers(runId))
    const brain: RootBrain = view =>
      view.conversationTurn < 2
        ? proveReply(`confirm-${view.conversationTurn}`, `GET ${RESOURCES[view.conversationTurn]}`)
        : finishReply('unreachable')
    const { pool } = synthPool(
      server,
      brain,
      [() => undefined, () => undefined, () => undefined],
      gate.origin,
    )
    const { llm } = seamLlm(runId, pool, ORIGIN)
    let receipts = 0
    const h = chaosRuntime({
      runId,
      target: ORIGIN,
      llm,
      kernel: {
        runProofScript: async (input: ProofScriptInput) => {
          // The host confirmation persists through the run's ONE FindingSink before the verdict returns.
          recorder.sink.confirm(kernelOutcome(RESOURCES[receipts++]!))
          // The key is revoked right after the second confirmation lands: the next Root turn hits 401 everywhere.
          if (receipts === 2) gate.revoke()
          return {
            confirmed: true,
            oracle: input.oracle,
            round: 2,
            receiptId: `${runId}:rcpt-${receipts}`,
            receipt: {},
          }
        },
      },
    })
    const started = Date.now()
    const err = await settle(runEngine(h.rt, ORIGIN))

    assert.ok(err instanceof SwarmRunFailedError, `the run failed closed, got ${String(err)}`)
    const auth = err.errors.find(e => e instanceof ProviderFailureError)
    assert.ok(auth instanceof ProviderFailureError)
    assert.equal(auth.kind, 'auth')
    assert.equal(auth.hard, true)
    assert.deepEqual(
      err.settlement,
      { kind: 'engine_failure' },
      'progress was made: never a no-progress outage',
    )
    assert.equal(h.c('stop.root_failed'), 1)
    assert.equal(gate.rejected(), 3, 'every pool profile was tried once, none waited on')
    assert.ok(Date.now() - started < 6_000)

    // The persisted findings survive the crash: the store, the sink's live counter, and the failed run's score.
    assert.equal(persistedRows(), 2, 'kovo.sqlite keeps both confirmed findings')
    assert.equal(recorder.sink.confirmedPersisted, 2)
    const step = { engineId: 'swarm', target: 'app1', role: 'app' as const, budgetUsd: 10 }
    const persisted = failedCellPersisted(
      {
        kind: 'measured',
        probesSent: 0,
        confirmedPersisted: recorder.sink.confirmedPersisted,
        costUsd: 0,
        tokens: 0,
        elapsedMs: Date.now() - started,
        terminationReason: 'completed',
      },
      step,
    )
    const cell = failedCellResult(step, 1, 0, persisted)
    assert.equal(cell.confirmedCount, 2, '100% of the persisted confirmations, never 0')
    assert.equal(cell.cellFailed, true)
    assert.equal(buildScoreRows([cell])[0]?.confirmed, 2)
  })
})
