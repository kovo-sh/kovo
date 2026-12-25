/**
 * Quirk seam pool Rung-1 bench (Council #47 Wave 0 S0-A): the cheapest falsifying experiment for a shared-pool
 * quirk matrix. Paired twins (identical object ids, different committed values, reversed completion order) stay
 * isolated on one shared pool; an unreachable clean fixture is an infrastructure failure (never a vacuous `0 FP`);
 * 32 real-seam cells at `maxRpsPerOrigin: 200` report throughput; the seam clamps / defaults the rate; the host
 * oracle's 512-entry maps evict without losing verification (the per-run nonce ledger re-serves the payload); and
 * no TCP handle outlives the pool.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it } from 'node:test'
import type { InProcessPersonaConfig } from '../src/server/app/in-process-execution-seam.ts'
import { runCell, type RunCellResult } from '../src/server/app/run-cell.ts'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  classifyReachability,
  createSeamPool,
  settledTcpHandleLeaks,
  tcpHandleCounts,
  type CellReachability,
  type PoolApp,
  type PoolTraffic,
  type SeamPool,
} from './helpers/quirk-kit/seam-pool.ts'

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
    repo: { kind: 'blackbox' },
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
    reachability: classifyReachability(traffic(), observed.transportFailures),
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

let pool: SeamPool
let baseline: ReadonlyMap<string, number>

before(async () => {
  baseline = tcpHandleCounts()
  pool = await createSeamPool()
})

after(async () => {
  await pool.dispose()
  assert.deepEqual(await settledTcpHandleLeaks(baseline), {}, 'no TCP handle outlives the pool')
})

describe('quirk seam pool (Rung-1 bench)', () => {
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

  it('reports an unreachable clean fixture as an infrastructure failure, never a 0 FP pass', async () => {
    const clean = twin(`clean-${randomUUID()}`)
    const lane = await pool.ephemeral(clean.app())
    await lane.close()
    const out = await poolCell(pool, clean, lane.origin, lane.traffic, 200)
    assert.equal(out.reachability.kind, 'infrastructure_failure', JSON.stringify(out.observed))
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

  it('runs 32 real-seam cells over the pooled slots at maxRpsPerOrigin 200', async () => {
    const started = performance.now()
    const outs = await Promise.all(
      Array.from({ length: 32 }, (_, i) =>
        leasedCell(pool, twin(`bench-${i}-${randomUUID()}`), undefined, 200),
      ),
    )
    const sec = (performance.now() - started) / 1000
    console.log(
      `[quirk-seam-pool] 32 cells / ${pool.size} slots: ${(32 / sec).toFixed(1)} cells/sec`,
    )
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
