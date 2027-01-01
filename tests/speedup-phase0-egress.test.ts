/**
 * SPEEDUP-DYAD S1 behavioral guards (dyad.sh 21-host scan: Phase 0 took 350s):
 * 1. `mapOriginsWithConcurrency` fans Phase-0 per-origin work across DISTINCT origins in bounded lanes
 *    (default 6, `KOVO_PHASE0_ORIGIN_CONCURRENCY` clamped 1..12), starting in priority order and
 *    returning results in input order.
 * 2. Egress HTTP/1.1 dial honors `timeoutMs` during TCP connect (a blackholed SYN used to hang >80s).
 */
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { test } from 'node:test'
import {
  mapOriginsWithConcurrency,
  resolvePhase0OriginConcurrency,
} from '../src/server/discovery/providers/phase0-concurrency.ts'
import { egressFetch } from '../src/server/boundary/egress/gateway.ts'
import { resolveTargetLoadPolicy } from '../src/server/target-load-policy.ts'
import { withEnv as withScopedEnv } from './helpers/with-env.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms))

function withEnv(t: { after: (fn: () => void) => void }, key: string, value: string | undefined): void {
  const env = withScopedEnv({ [key]: value })
  t.after(() => env[Symbol.dispose]())
}

const SIX_ORIGINS = Array.from({ length: 6 }, (_, i) => `https://h${i}.speedup.example`)

test('mapOriginsWithConcurrency probes 6 delayed origins in parallel and keeps input order', async t => {
  withEnv(t, 'KOVO_PHASE0_ORIGIN_CONCURRENCY', undefined)
  const started: string[] = []
  const t0 = Date.now()
  const results = await mapOriginsWithConcurrency(SIX_ORIGINS, async (origin, index) => {
    started.push(origin)
    await sleep(100)
    return `${index}:${new URL(origin).hostname}`
  })
  const elapsed = Date.now() - t0
  checkPerfBudget({ file: import.meta.filename, name: 'maporiginswithconcurrency-probes-6-delayed-origins-in', ms: elapsed, budgetMs: 250 })
  assert.deepEqual(results, SIX_ORIGINS.map((o, i) => `${i}:${new URL(o).hostname}`))
  assert.deepEqual(started, SIX_ORIGINS, 'origins must START in priority (input) order')
})

test('mapOriginsWithConcurrency respects KOVO_PHASE0_ORIGIN_CONCURRENCY and stays bounded', async t => {
  withEnv(t, 'KOVO_PHASE0_ORIGIN_CONCURRENCY', '2')
  let inFlight = 0
  let peak = 0
  const t0 = Date.now()
  const results = await mapOriginsWithConcurrency(SIX_ORIGINS, async (_origin, index) => {
    inFlight += 1
    peak = Math.max(peak, inFlight)
    await sleep(40)
    inFlight -= 1
    return index
  })
  assert.equal(peak, 2)
  assert.ok(Date.now() - t0 >= 110, 'three waves of 40ms with two lanes')
  assert.deepEqual(results, [0, 1, 2, 3, 4, 5])

  let serialPeak = 0
  let serialInFlight = 0
  await mapOriginsWithConcurrency(SIX_ORIGINS, async () => {
    serialInFlight += 1
    serialPeak = Math.max(serialPeak, serialInFlight)
    await sleep(5)
    serialInFlight -= 1
  }, { concurrency: 1 })
  assert.equal(serialPeak, 1, 'explicit concurrency overrides env')
})

test('mapOriginsWithConcurrency stops claiming origins once shouldStop fires', async () => {
  let claimed = 0
  const results = await mapOriginsWithConcurrency(SIX_ORIGINS, async (_o, index) => {
    claimed += 1
    await sleep(5)
    return index
  }, { concurrency: 2, shouldStop: () => claimed >= 2 })
  assert.equal(claimed, 2)
  assert.deepEqual(results, [0, 1, undefined, undefined, undefined, undefined])
})

test('origin/browser lane resolvers clamp env and agree with the target-load policy snapshot', () => {
  assert.equal(resolvePhase0OriginConcurrency(undefined), 6)
  assert.equal(resolvePhase0OriginConcurrency(''), 6)
  assert.equal(resolvePhase0OriginConcurrency('garbage'), 6)
  assert.equal(resolvePhase0OriginConcurrency('0'), 6)
  assert.equal(resolvePhase0OriginConcurrency('3'), 3)
  assert.equal(resolvePhase0OriginConcurrency('99'), 12)
  assert.equal(resolveTargetLoadPolicy({ env: {} }).lanes.phase0BrowserConcurrency, 3)
  assert.equal(resolveTargetLoadPolicy({ env: { KOVO_PHASE0_BROWSER_CONCURRENCY: '99' } }).lanes.phase0BrowserConcurrency, 4)
  for (const raw of [undefined, '1', '5', '12', '40']) {
    const env = raw === undefined ? {} : { KOVO_PHASE0_ORIGIN_CONCURRENCY: raw }
    assert.equal(resolveTargetLoadPolicy({ env }).lanes.phase0OriginConcurrency, resolvePhase0OriginConcurrency(raw))
  }
})

/**
 * Hermetic blackhole: a loopback listener with backlog 0 whose accept queue is pre-filled and never
 * drained, so Linux silently drops further SYNs and `connect()` hangs (like an unreachable IP).
 */
function startBlackhole(): Promise<{ port: number; stop: () => void } | null> {
  if (process.platform !== 'linux') return Promise.resolve(null)
  if (spawnSync('python3', ['-c', 'pass']).status !== 0) return Promise.resolve(null)
  const script = [
    'import socket, sys, time',
    's = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(0)',
    'port = s.getsockname()[1]; fill = []',
    'for _ in range(3):',
    '    c = socket.socket(); c.setblocking(False)',
    '    try: c.connect(("127.0.0.1", port))',
    '    except BlockingIOError: pass',
    '    fill.append(c)',
    'time.sleep(0.3); print(port, flush=True); time.sleep(60)',
  ].join('\n')
  const child = spawn('python3', ['-c', script], { stdio: ['ignore', 'pipe', 'ignore'] })
  return new Promise(resolve => {
    let buf = ''
    child.stdout.on('data', (chunk: Buffer) => {
      buf += chunk.toString()
      const port = Number.parseInt(buf.trim(), 10)
      if (buf.includes('\n') && Number.isFinite(port)) resolve({ port, stop: () => child.kill('SIGKILL') })
    })
    child.once('exit', () => resolve(null))
  })
}

test('egressFetch aborts a blackholed TCP connect within its timeout budget', async t => {
  const hole = await startBlackhole()
  if (!hole) {
    t.skip('blackhole listener unavailable (needs linux + python3)')
    return
  }
  t.after(hole.stop)
  const t0 = Date.now()
  await assert.rejects(
    egressFetch(`http://127.0.0.1:${hole.port}/`, {}, { allowLocalLab: true, allowHttp: true, timeoutMs: 400 }),
    /timed out after 400ms/,
  )
  const elapsed = Date.now() - t0
  checkPerfBudget({ file: import.meta.filename, name: 'egressfetch-aborts-a-blackholed-tcp-connect', ms: elapsed, budgetMs: 2_500 })
})
