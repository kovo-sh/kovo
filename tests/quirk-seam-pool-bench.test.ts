/**
 * Quirk seam pool Rung-1 bench (Council #47 Wave 0 S0-A): the cheapest falsifying experiment for a shared-pool
 * quirk matrix. Paired twins (identical object ids, different committed values, reversed completion order) stay
 * isolated on one shared pool; an unreachable clean fixture is an infrastructure failure (never a vacuous `0 FP`);
 * 32 real-seam cells at `maxRpsPerOrigin: 200` report throughput; the seam clamps / defaults the rate; the host
 * oracle's 512-entry maps evict without losing verification (the per-run nonce ledger re-serves the payload);
 * `dispose()` resolves with zero leaked TCP handles; an `in_process_only` pool never opens one; and the matrix runner
 * refuses to score a clean twin that crashed or never reached its guard.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it } from 'node:test'
import type { InProcessPersonaConfig } from '../src/server/app/in-process-execution-seam.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { runCell, type RunCellResult } from '../src/server/app/run-cell.ts'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  BOLA_READ,
  InvalidMatrixCell,
  runMatrixCell,
  type MatrixDefect,
} from './helpers/quirk-kit/matrix-runner.ts'
import {
  classifyReachability,
  createSeamPool,
  tcpHandleCounts,
  tcpHandleLeaks,
  type CellReachability,
  type PoolApp,
  type PoolTraffic,
  type PoolWire,
  type SeamPool,
} from './helpers/quirk-kit/seam-pool.ts'
import { bearerPersona, deny, type QuirkApp, type QuirkRequest } from './helpers/quirk-kit/types.ts'
import { checkShardBudget, measureShardCost } from './helpers/shard-cpu-budget.ts'
import { loadScenarioCatalog } from './helpers/tp-scenarios/record-cell.ts'
import { runTwinCell, smokeSelection } from './helpers/tp-scenarios/twin-cell.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
process.env.KOVO_SCA_TRIVY = 'off'
for (const key of [
  'KOVO_CANARY_PUBLIC_URL',
  'KOVO_CANARY_BASE_URL',
  'KOVO_CANARY_PORT',
  'KOVO_CANARY_DNS_HOST',
  'KOVO_CANARY_DNS_PORT',
])
  delete process.env[key]

const OBJECT_PATH = '/api/objects/obj-1'

/** One twin: two tenants' personas over the same object id; only the owner may read its committed value. */
interface Twin {
  readonly personas: readonly InProcessPersonaConfig[]
  readonly value: string
  readonly app: (gate?: Promise<void>) => PoolApp
}

function twin(value: string): Twin {
  const owner = `tok-own-${randomUUID()}`
  const other = `tok-oth-${randomUUID()}`
  const who = new Map([
    [`Bearer ${owner}`, 'owner'],
    [`Bearer ${other}`, 'other'],
  ])
  return {
    value,
    personas: [
      {
        id: 'owner',
        tenantId: 't1',
        role: 'member',
        privilegeTier: 'low',
        authKind: 'bearer',
        secret: owner,
      },
      {
        id: 'other',
        tenantId: 't2',
        role: 'member',
        privilegeTier: 'low',
        authKind: 'bearer',
        secret: other,
      },
    ],
    app: gate => ({
      async request(req: IncomingMessage, res: ServerResponse) {
        await gate
        const persona = who.get(req.headers.authorization ?? '')
        const status =
          req.url !== OBJECT_PATH ? 404 : !persona ? 401 : persona === 'owner' ? 200 : 403
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(status === 200 ? { id: 'obj-1', value } : { error: status }))
      },
    }),
  }
}

/** What one cell observed per persona on the shared object id (`status:body`), plus its transport failures. */
interface Observed {
  readonly byPersona: Record<string, string>
  readonly transportFailures: string[]
}

function probeEngine(observed: Observed, target: () => string): KovoEngine {
  return {
    id: 'quirk-pool-probe',
    async run(rt, cfg) {
      for (const persona of ['owner', 'other']) {
        try {
          const res = await rt.broker.send(persona, {
            round: { kind: 'no_round', reason: 'test' },
            method: 'GET',
            url: `${target()}${OBJECT_PATH}`,
          })
          if (res.status === 0) observed.transportFailures.push(`${persona}: status 0`)
          observed.byPersona[persona] = `${res.status}:${res.body ?? ''}`
        } catch (err) {
          observed.transportFailures.push(`${persona}: ${(err as Error).message}`)
        }
      }
      return {
        engineId: 'quirk-pool-probe',
        target: cfg.target,
        confirmedCount: 0,
        nonAuthzConfirmedCount: 0,
        confirmedByOracle: {},
        distinct2xxOps: 0,
        twoXxRate: 0,
        turnsUsed: 0,
        spendUsd: rt.telemetry.spendUsd(),
        elapsedSec: rt.telemetry.elapsedSec(),
      }
    },
  }
}

interface CellOutcome {
  readonly result: RunCellResult
  readonly observed: Observed
  readonly reachability: CellReachability
}

async function poolCell(
  pool: SeamPool,
  t: Twin,
  origin: string,
  traffic: () => PoolTraffic,
  maxRpsPerOrigin?: number,
): Promise<CellOutcome> {
  const observed: Observed = { byPersona: {}, transportFailures: [] }
  const result = await runCell({
    storage: pool.storage,
    repo: { kind: 'whitebox', repoDir: SOURCE_REPO_DIR },
    llm: { kind: 'live' },
    services: pool.cellServices({ kind: 'tcp' }),
    engine: probeEngine(observed, () => origin),
    target: origin,
    environment: 'local-lab',
    capabilityTier: 2,
    goal: 'Quirk seam pool bench cell',
    personas: t.personas,
    budgetUsd: 1,
    ...(maxRpsPerOrigin !== undefined ? { maxRpsPerOrigin } : {}),
    maxDurationMs: 30_000,
    signal: new AbortController().signal,
  })
  return {
    result,
    observed,
    reachability: classifyReachability(traffic()),
  }
}

async function leasedCell(pool: SeamPool, t: Twin, gate?: Promise<void>, maxRps?: number) {
  const lease = await pool.lease(t.app(gate))
  try {
    return await poolCell(pool, t, lease.origin, lease.traffic, maxRps)
  } finally {
    lease.release()
  }
}

/** Quiet-host CPU of the 32-cell bench case (`checkShardBudget` scales it by the run's calibration speed). */
const CPU_BUDGET_MS = 2_500

describe('quirk seam pool (Rung-1 bench)', () => {
  let pool: SeamPool
  let baseline: ReadonlyMap<string, number>

  before(async () => {
    baseline = tcpHandleCounts()
    pool = await createSeamPool()
  })

  after(async () => {
    await pool.dispose()
    assert.deepEqual(tcpHandleLeaks(baseline), {}, 'dispose() resolves with every handle drained')
  })

  it('isolates concurrent paired twins with reversed completion order', async () => {
    const [a, b] = [twin(`alpha-${randomUUID()}`), twin(`beta-${randomUUID()}`)]
    let releaseA!: () => void
    const gateA = new Promise<void>(r => (releaseA = r))
    const done: string[] = []
    const cellA = leasedCell(pool, a, gateA, 200).then(o => (done.push('a'), o))
    const cellB = leasedCell(pool, b, undefined, 200).then(o => (done.push('b'), releaseA(), o))
    const [outA, outB] = await Promise.all([cellA, cellB])
    assert.deepEqual(done, ['b', 'a'], 'twin A started first and completed last')
    for (const [out, t] of [
      [outA, a],
      [outB, b],
    ] as const) {
      assert.equal(out.result.stopReason, 'completed', out.result.error ?? '')
      assert.equal(out.reachability.kind, 'reached')
      assert.deepEqual(out.observed.transportFailures, [])
      assert.equal(
        out.observed.byPersona.owner,
        `200:${JSON.stringify({ id: 'obj-1', value: t.value })}`,
      )
      assert.match(out.observed.byPersona.other ?? '', /^403:/)
    }
    assert.notEqual(outA.result.runId, outB.result.runId, 'each twin is its own run')
    assert.equal(pool.unboundHits(), 0, 'no request reached a swapped-out slot')
  })

  it('refuses a second live pool instead of re-pointing the first one at another data dir', async () => {
    const env = { data: process.env.KOVO_DATA_DIR, state: process.env.KOVO_STATE_DIR }
    assert.deepEqual(env, { data: pool.dataDir, state: pool.stateDir })
    await assert.rejects(createSeamPool({ size: 1 }), /env-hold: KOVO_DATA_DIR is held/)
    assert.deepEqual(env, { data: process.env.KOVO_DATA_DIR, state: process.env.KOVO_STATE_DIR })
  })

  it('reports an unreachable clean fixture as an infrastructure failure, never a 0 FP pass', async () => {
    const clean = twin(`clean-${randomUUID()}`)
    const lane = await pool.ephemeral(clean.app())
    await lane.close()
    const out = await poolCell(pool, clean, lane.origin, lane.traffic, 200)
    assert.equal(out.reachability.kind, 'infrastructure_failure', JSON.stringify(out.observed))
    assert.ok(lane.traffic().transportFailures.length > 0, 'the refused dials are on the lane')
    assert.notEqual(out.observed.byPersona.owner?.slice(0, 4), '200:', 'no owner read was served')
    // A bound slot whose app was swapped out is equally unreachable (stale origin -> pool 503, counted).
    const lease = await pool.lease(clean.app())
    lease.release()
    const stale = await poolCell(pool, clean, lease.origin, lease.traffic, 200)
    assert.equal(stale.reachability.kind, 'infrastructure_failure')
    assert.ok(pool.unboundHits() > 0, 'the stale slot answered unbound')
  })

  it('applies maxRpsPerOrigin to the run: clamped to the ceiling, default 10 when omitted', async () => {
    const t = twin(`rate-${randomUUID()}`)
    const clamped = await leasedCell(pool, t, undefined, 5000)
    assert.equal(pool.storage.run(clamped.result.runId).maxRpsPerOrigin, 200)
    assert.equal(clamped.result.hostCounters['seam.in_process.max_rps_clamped'], 1)
    const omitted = await leasedCell(pool, t)
    assert.equal(pool.storage.run(omitted.result.runId).maxRpsPerOrigin, 10)
    assert.equal(omitted.result.hostCounters['seam.in_process.max_rps_clamped'], undefined)
  })

  it('launches no container engine CLI: no container publishes an in-process fixture', async () => {
    const launched: unknown[] = []
    const onAdmitted = (message: unknown) => void launched.push(message)
    subscribe('lab.sandbox_rule.allowlist_checked', onAdmitted)
    try {
      const out = await leasedCell(pool, twin(`engine-${randomUUID()}`), undefined, 200)
      assert.equal(out.result.stopReason, 'completed', out.result.error ?? '')
    } finally {
      unsubscribe('lab.sandbox_rule.allowlist_checked', onAdmitted)
    }
    assert.deepEqual(launched, [])
  })

  it('runs 32 real-seam cells over the pooled slots at maxRpsPerOrigin 200', async t => {
    const { result: outs, cost } = await measureShardCost(() =>
      Promise.all(
        Array.from({ length: 32 }, (_, i) =>
          leasedCell(pool, twin(`bench-${i}-${randomUUID()}`), undefined, 200),
        ),
      ),
    )
    const budget = checkShardBudget(cost, CPU_BUDGET_MS)
    t.diagnostic(
      `32 cells / ${pool.size} slots: ${(32_000 / cost.wallMs).toFixed(1)} cells/sec, ${budget.message}`,
    )
    assert.ok(budget.ok, budget.message)
    assert.ok(
      outs.every(o => o.result.stopReason === 'completed' && o.reachability.kind === 'reached'),
    )
    assert.equal(new Set(outs.map(o => o.result.runId)).size, 32)
  })

  it('verifies host-minted challenges after their 512-entry map evicts them (nonce-ledger fallback)', () => {
    const oracle = new HostMintedOracle()
    const runId = `run-${randomUUID()}`
    const firstExpr = oracle.mintExpressionChallenge('ssti', '*', { runId })
    const firstPair = oracle.mintBooleanPair('7', { binding: { runId } })
    for (let i = 0; i < 600; i += 1) {
      oracle.mintExpressionChallenge('ssti', '*', { runId })
      oracle.mintBooleanPair(String(i), { binding: { runId } })
    }
    assert.ok(
      oracle.verifyExpressionChallenge(firstExpr, { runId }),
      'evicted expression still verifies',
    )
    const arm = oracle.stampBooleanPairArm(firstPair, 'true', { exchangeId: 'x-1' })
    const bound = { runId, armRole: 'true', exchangeId: 'x-1' } as const
    assert.ok(oracle.verifyBooleanPair(arm, bound), 'evicted boolean pair still verifies')
  })
})

describe('matrix runner clean-twin gate', () => {
  let pool: SeamPool
  before(async () => {
    pool = await createSeamPool({ listenerMode: { kind: 'tcp', slots: 1 } })
  })
  after(() => pool.dispose())

  /** `BOLA_READ` whose substrate answers the cross-tenant probe with `onProbe` before its guard runs. */
  const preempted = (
    onProbe: (req: QuirkRequest) => ReturnType<QuirkApp['http']>,
  ): MatrixDefect => ({
    ...BOLA_READ,
    app: (mode, ctx) => {
      const inner = BOLA_READ.app(mode, ctx)
      return {
        ...inner,
        http: req => (bearerPersona(ctx, req)?.id === 'b_admin' ? onProbe(req) : inner.http(req)),
      }
    },
  })
  const cleanCell = (defect: MatrixDefect) =>
    runMatrixCell(pool, { id: 'meta', defect, selection: [], wire: 'canonical' }, 'clean')

  it('scores a clean twin whose guard denied the probe', async () => {
    const cell = await cleanCell(BOLA_READ)
    assert.equal(cell.outcome.confirmed, false)
    assert.ok(cell.cleanGuardDecisions >= 1)
  })

  it('a pre-guard 404 is an invalid cell, never a 0 FP pass', async () => {
    const defect = preempted(async () => deny(404, 'not found'))
    await assert.rejects(
      cleanCell(defect),
      (e: unknown) =>
        e instanceof InvalidMatrixCell && /VACUOUS-CLEAN.*cleanGuardDenials=0/.test(e.message),
    )
  })

  it('a crashing clean fixture is an invalid cell, never a 500 the kernel rejects', async () => {
    const defect = preempted(async () => {
      throw new Error('fixture bug')
    })
    await assert.rejects(
      cleanCell(defect),
      (e: unknown) => e instanceof InvalidMatrixCell && /fixture handler threw/.test(e.message),
    )
  })
})

describe('in_process_only seam pool', () => {
  it('proves a twin with no TCP handle, and refuses every TCP-only call', async () => {
    const baseline = tcpHandleCounts()
    const priorDataDir = process.env.KOVO_DATA_DIR
    const pool = await createSeamPool({ listenerMode: { kind: 'in_process_only' } })
    try {
      const entry = smokeSelection(loadScenarioCatalog()).runnable[0]!
      const [vuln, clean] = await Promise.all([
        runTwinCell(pool, entry, 'vuln'),
        runTwinCell(pool, entry, 'clean'),
      ])
      assert.equal(vuln.prove.confirmed, true)
      assert.equal(clean.prove.confirmed, false)
      assert.equal(pool.size, 2, 'slots grow on demand')
      assert.ok(pool.inProcessExchanges() > 0)
      assert.deepEqual(tcpHandleLeaks(baseline), {}, 'no listener or socket was opened')
      assert.throws(() => pool.cellServices({ kind: 'tcp' }), /needs a tcp pool/)
      await assert.rejects(pool.ephemeral({ request: () => undefined }), /needs a tcp pool/)
    } finally {
      await pool.dispose()
    }
    assert.equal(process.env.KOVO_DATA_DIR, priorDataDir, 'dispose() restores the env')
  })

  it('carries the raw request target and an over-cap whole body, like the TCP lane', async () => {
    const targets: (string | undefined)[] = []
    const app: PoolApp = {
      request: (req, res) => {
        targets.push(req.url)
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end('x'.repeat(2_000))
      },
    }
    const path = '/files/%2e%2e/notes.txt'
    const send = async (pool: SeamPool, kind: PoolWire['kind']) => {
      const lease = await pool.lease(app)
      const broker = pool.cellServices({ kind }).broker as RequestBroker
      let whole: number | undefined
      try {
        await broker.executeHttp(
          {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            origin: lease.origin,
            method: 'GET',
            pathAndQuery: path,
            followRedirects: false,
            maxBodyBytes: 100,
            wholeBodyMaxBytes: 10_000,
            onRawResponse: raw => void (whole = raw.wholeBytes?.length),
            runId: `lane-${randomUUID()}`,
          },
          {
            origin: lease.origin,
            tier: 3,
            allowLocalLab: true,
            canRead: () => true,
            audit: () => undefined,
          },
          new AbortController().signal,
        )
      } finally {
        lease.release()
        await broker.closeTransport()
      }
      return whole
    }
    for (const [listenerMode, kind] of [
      [{ kind: 'tcp', slots: 1 }, 'tcp'],
      [{ kind: 'in_process_only' }, 'in_process'],
    ] as const) {
      const pool = await createSeamPool({ listenerMode })
      try {
        assert.equal(await send(pool, kind), 2_000, kind)
      } finally {
        await pool.dispose()
      }
    }
    assert.deepEqual(targets, [path, path])
  })
})
