/**
 * Every fork checkout leaves one durable `fork_checkout.settled` run event (`<5s`, `$0`, no Docker): the production
 * kernel port and prove host over the REAL `LabForkPool`, whose launches boot when the test says so, read back from the
 * run's SQLite store.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import type { Store } from '../src/server/store.ts'
import { boundForkUniverse } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { POOL_RUN, scriptedForkPool, settle } from './helpers/lab-fork-pool-harness.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:3000'
const HOP = "await kovo.users.anon.fetch('/notes/1')"

/** The per-run summary the baselines are measured with: waits by purpose, how many a ready standby served, and p50 / p90. */
const WAITS_SQL = `
WITH c AS (
  SELECT detail->>'purpose' AS purpose, detail->>'waitMs' AS ms, detail->>'servedFrom' AS served,
         ROW_NUMBER() OVER w AS n, COUNT(*) OVER (PARTITION BY detail->>'purpose') AS total
  FROM events
  WHERE run_id = ? AND kind = 'fork_checkout.settled' AND detail->>'outcome' = 'delivered'
  WINDOW w AS (PARTITION BY detail->>'purpose' ORDER BY detail->>'waitMs'))
SELECT purpose, total AS checkouts,
       MAX(ms) FILTER (WHERE n = (total * 50 + 99) / 100) AS p50_ms,
       MAX(ms) FILTER (WHERE n = (total * 90 + 99) / 100) AS p90_ms,
       AVG(served = 'ready_standby') AS hit_rate, SUM(ms) AS total_wait_ms
FROM c GROUP BY purpose ORDER BY purpose`

async function lab(t: TestContext, store: 'ok' | 'dead') {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fork-checkout-'))
  const storage: Store = openPrimedStore(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage, {
    ...{ environment: 'local-lab', seeds: [ORIGIN], tier: 2, budgetRequests: 10 },
  })
  const h = scriptedForkPool(t)
  const bumps: string[] = []
  const event = (...args: Parameters<Store['event']>) => {
    if (store === 'dead') throw new Error('ENOSPC: run store unavailable')
    return storage.event(...args)
  }
  const kernel = createSeamKernelPort(
    {
      runId,
      seam: {
        ...{ hostRuntime: liveHostRuntime, browser: null, deadlineMs: Date.now() + 60_000 },
        signal: new AbortController().signal,
        storage: { event, run: (id: string) => storage.run(id) },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
        v9ForkUniverse: boundForkUniverse({
          forkability: forkableAtS0,
          fork: (signal, need) => h.pool.fork(POOL_RUN, signal, need),
          prewarm: signal => h.pool.prewarm(POOL_RUN, signal),
        }),
      },
      counters: new Map(),
      bump: (name: string) => void bumps.push(name),
    } as unknown as Parameters<typeof createSeamKernelPort>[0],
    async () => ({ status: 200, headers: {}, body: '{}' }),
    [ORIGIN],
    [{ id: 'anonymous', tenant: '', role: 'anonymous', authenticated: false, routingHeaders: {} }],
  )
  const settled = () =>
    storage
      .eventsAfter(runId, 0, 10_000)
      .filter(e => e.kind === 'fork_checkout.settled')
      .map(e => e.detail)
  return { h, storage, runId, kernel, bumps, settled }
}

test('a standby hit, a cold launch and a refusal are read back with their wait, purpose and source', async t => {
  const { h, storage, runId, kernel, settled } = await lab(t, 'ok')
  const stock = new AbortController()
  await h.prewarm(1, stock.signal)
  const explored = await kernel.runExploreScript({ script: `${HOP}; return 1` })
  assert.equal(explored.ok, true, JSON.stringify(explored.error))
  stock.abort() // no standby any more: the proof's checkout launches its own fork
  await h.bootAll()

  const launched = h.launched()
  const proof = kernel.runProofScript({ oracle: 'tenancy_canary', script: HOP } as never)
  while (h.launched() === launched) await settle()
  await new Promise(resolve => setTimeout(resolve, 30))
  await h.bootAll()
  assert.equal((await proof).confirmed, false)

  h.sim.template = null
  await kernel.runProofScript({ oracle: 'tenancy_canary', script: HOP } as never)

  const [hit, cold, ...rest] = settled()
  assert.ok(hit && cold)
  const { waitMs: hitMs, ...hitFacts } = hit
  assert.deepEqual(hitFacts, {
    ...{ purpose: 'explore', outcome: 'delivered', forkId: 'f1', servedFrom: 'ready_standby' },
    forkGrade: 'independent_boot',
    ...{ vitalityMs: 0, readmitMs: 0 }, // the scripted engine's clock stands still
  })
  const { waitMs: coldMs, ...coldFacts } = cold
  assert.deepEqual(coldFacts, {
    ...{ purpose: 'prove', outcome: 'delivered', servedFrom: 'cold_launch' },
    forkId: `f${launched + 1}`,
    forkGrade: 'independent_boot',
    ...{ vitalityMs: 0, readmitMs: 0 }, // the scripted engine's clock stands still
  })
  assert.ok(Number(hitMs) >= 0 && Number(coldMs) >= 25, `${hitMs} / ${coldMs}`)
  const refused = rest.filter(d => d['outcome'] === 'refused')
  assert.ok(refused.length > 0, JSON.stringify(rest))
  for (const { waitMs, ...facts } of refused) {
    assert.equal(typeof waitMs, 'number')
    assert.deepEqual(facts, {
      ...{ purpose: 'prove', outcome: 'refused', reason: 'template_retargeting' },
    })
  }

  const waits = storage.client.prepare(WAITS_SQL).all(runId)
  assert.deepEqual(
    waits.map(w => [w['purpose'], w['checkouts'], w['hit_rate']]),
    [
      ['explore', 1, 1],
      ['prove', 1, 0],
    ],
  )
  assert.deepEqual([waits[0]?.['p50_ms'], waits[1]?.['p90_ms']], [hitMs, coldMs])
  assert.equal(waits[1]?.['total_wait_ms'], coldMs)
})

test('a checkout that asked while the standby still booted is no ready hit', async t => {
  const h = scriptedForkPool(t)
  void h.pool.prewarm(POOL_RUN, new AbortController().signal)
  await settle()
  const asked = h.fork()
  await h.bootAll()
  const out = await asked
  assert.ok(out.kind === 'forked')
  assert.equal(out.fork.servedFrom, 'booting_standby')
})

test('a store that refuses the event never fails the checkout', async t => {
  const { h, kernel, bumps, settled } = await lab(t, 'dead')
  await h.prewarm(1)
  const explored = await kernel.runExploreScript({ script: `${HOP}; return 1` })
  assert.equal(explored.ok, true, JSON.stringify(explored.error))
  assert.ok(bumps.includes('coding_prove.fork.explore_checked_out'))
  assert.ok(bumps.includes('fork_checkout.settled_event_unwritten'))
  assert.deepEqual(settled(), [])
})
