/**
 * Ejection-aware merge-train batch sizing (scripts/lib/merge-train-batch-size.mts, wired into merge-train-queue.mjs
 * `dequeueReadyBatch` / `applyBatchResults` and merge-batch.mjs `runQueuedBatch`):
 *  - the pass-rate bound maximises landed branches per gate run when a red batch ejects its owner and re-gates the
 *    rest once (p = 0.8 claims 4-6 from a backlog, not the all-pass bound 3);
 *  - a single red member the ejection resolved (the rest landed on one tip) keeps N instead of halving it;
 *  - the ceiling counts the configured gate pool, so a busy-but-online pool does not cap N at 2.
 * Hermetic temp queue files + clock; the pool probe is injected.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  batchOutcome,
  batchSizeForPassRate,
  ceilingSoloSlots,
  nextAdaptiveSize,
  sizeReadyBatch,
} from '../scripts/lib/merge-train-batch-size.mts'
import { computeConfiguredGatePoolCapacity } from '../scripts/lib/pool-gate-capacity.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)

const NOW = Date.parse('2026-12-18T08:00:00.000Z')
const MIN = 60_000
const iso = (msAgo: number) => new Date(NOW - msAgo).toISOString()
const hex = (i: number) => i.toString(16).padStart(40, '0')
const TIP = hex(0xabc)

type Claim = { branch: string; sha: string }

const ticket = (i: number) => ({
  branch: `agents/e-${String(i).padStart(2, '0')}`,
  sha: hex(i + 1),
  stream: `e-${i}`,
  priority: 'normal',
  state: 'queued',
  attempts: 0,
  enqueuedAt: iso(50 * MIN - i * 1000),
  updatedAt: iso(50 * MIN - i * 1000),
  status: null,
  failure: null,
  nonKernel: true,
})
const settled = (i: number, status: 'MERGED' | 'GATE_FAILED') => ({
  ...ticket(100 + i),
  state: status === 'MERGED' ? 'landed' : 'failed',
  status,
  attempts: 1,
  updatedAt: iso(5 * MIN),
})
/** First-try history at p = 0.8 in the rest lane. */
const p80 = [
  ...Array.from({ length: 8 }, (_, i) => settled(i, 'MERGED')),
  ...Array.from({ length: 2 }, (_, i) => settled(8 + i, 'GATE_FAILED')),
]
const backlog = (n: number) => Array.from({ length: n }, (_, i) => ticket(i))

function queueFile(t: TestContext, entries: object[], extra: Record<string, unknown> = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-eject-sizing-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  writeFileSync(
    file,
    `${JSON.stringify({ schema: q.QUEUE_SCHEMA, updatedAt: null, entries, ...extra })}\n`,
  )
  return file
}

function captured<T>(fn: () => T): { value: T; stderr: string } {
  const lines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    return { value: fn(), stderr: lines.join('') }
  } finally {
    process.stderr.write = write
  }
}

const claim = (file: string, soloSlots: number) =>
  captured(() => q.dequeueReadyBatch({ file, now: () => NOW, soloSlots }) as Claim[])
const recorded = (file: string) => JSON.parse(readFileSync(file, 'utf8')).batchSize

describe('ejection-aware batch size', () => {
  test('p = 0.8 under a backlog claims 4-6 (the all-pass bound p^N >= 1/2 stopped at 3)', t => {
    for (const slots of [2, 3, 4, 8]) {
      const file = queueFile(t, [...p80, ...backlog(24)])
      const { value, stderr } = claim(file, slots)
      assert.ok(value.length >= 4 && value.length <= 6, `slots=${slots}: claimed ${value.length}`)
      assert.match(
        stderr,
        /BATCH_SIZE lane=rest p=0\.80 samples=10 n=[4-6] adaptive=\d+ passRate=[4-6] queued=24 /,
      )
    }
    for (const p of [0.8, 0.85, 0.9]) {
      const n = batchSizeForPassRate(p, 12) ?? 0
      assert.ok(n >= 4 && n <= 6, `p=${p}: N=${n}`)
    }
  })

  test('a low pass rate still claims one ticket per gate', () => {
    assert.equal(batchSizeForPassRate(0.3, 16), 1)
    assert.equal(batchSizeForPassRate(0.1, 16), 1)
  })
})

describe('a single red member the ejection resolved keeps N', () => {
  const rows = (claims: Claim[], tipOf: (i: number) => string) =>
    claims.map((c, i) =>
      i === 0
        ? { branch: c.branch, status: 'GATE_FAILED', sha: c.sha }
        : { branch: c.branch, status: 'MERGED', sha: tipOf(i) },
    )

  test('owner ejected, the rest landed on one re-gated tip: outcome split cause=ejected, N unchanged', t => {
    const file = queueFile(t, backlog(24), { batchSize: 6 })
    const claims = claim(file, 4).value
    assert.equal(claims.length, 6)
    const out = captured(() =>
      q.applyBatchResults(
        claims,
        rows(claims, () => TIP),
        { file, mainSha: TIP },
      ),
    )
    assert.match(out.stderr, /BATCH_ADAPT outcome=split adaptive=6->6 lane=rest cause=ejected/)
    assert.equal(recorded(file), 6)
    assert.equal(claim(file, 4).value.length, 6, 'the next claim keeps N')
  })

  test('a single red member the rest did not land together for still halves N', t => {
    const file = queueFile(t, backlog(24), { batchSize: 6 })
    const claims = claim(file, 4).value
    const out = captured(() =>
      q.applyBatchResults(
        claims,
        rows(claims, i => hex(0x900 + i)),
        { file, mainSha: TIP },
      ),
    )
    assert.match(out.stderr, /BATCH_ADAPT outcome=split adaptive=6->3 lane=rest cause=single_red/)
    assert.equal(recorded(file), 3)
  })

  test('pure: ejected keeps N, every other split halves it', () => {
    const red = { status: 'GATE_FAILED', sha: hex(1) }
    const ejected = batchOutcome([
      red,
      { status: 'MERGED', sha: TIP },
      { status: 'MERGED', sha: TIP },
    ])
    assert.deepEqual(ejected, { kind: 'split', cause: 'ejected' })
    assert.equal(nextAdaptiveSize(6, ejected, 8), 6)
    assert.equal(nextAdaptiveSize(6, ejected, 4), 4, 'still clamped to the ceiling')
    const unlanded = batchOutcome([
      red,
      { status: 'MERGED', sha: TIP },
      { status: 'BLOCKED_KERNEL_REVIEW', sha: TIP },
    ])
    assert.deepEqual(unlanded, { kind: 'split', cause: 'single_red' })
    assert.equal(nextAdaptiveSize(6, unlanded, 8), 3)
  })
})

describe('the ceiling counts the configured gate pool', () => {
  const online = (name: string) => ({
    name,
    reachability: 'online' as const,
    nproc: 32,
    caps: new Set<never>(),
  })
  const node = (name: string) => ({
    name,
    local: false,
    interactive: false,
    brokerNode: false,
    disabled: false,
  })
  const gate = {
    cores: 8,
    requiresClaude: false,
    requiresDocker: false,
    requiresKvm: false,
    headlessOnly: false,
    headlessFloorCores: 4,
  }

  test('a busy-but-online 4-node pool sizes ceiling 8 even when the momentary probe sees 1 free slot', async () => {
    const names = ['w1', 'w2', 'w3', 'w4']
    const pool = computeConfiguredGatePoolCapacity({
      nodes: names.map(node),
      probes: names.map(online),
      gate,
    })
    assert.equal(pool.configuredSoloSlots, 4)
    const logs: string[] = []
    let momentaryCalls = 0
    const slots = await ceilingSoloSlots({
      configured: async () => pool,
      soloHosts: async () => {
        momentaryCalls += 1
        return ['w1'] // the only node with a free slot right now
      },
      localGate: 'disabled',
      log: l => logs.push(l),
    })
    assert.deepEqual([slots, momentaryCalls, logs], [4, 0, []])
    const size = sizeReadyBatch({ entries: [] }, slots, NOW, 'rest')
    assert.deepEqual([size.slots, size.ceiling, size.n], [4, 8, 8], 'not capped at 2')
  })

  test('probe unavailable, failing, or counting no gate slot keeps the momentary slots with one reason line', async () => {
    type Probe = Parameters<typeof ceilingSoloSlots>[0]['configured']
    const run = async (configured: Probe) => {
      const logs: string[] = []
      const slots = await ceilingSoloSlots({
        configured,
        soloHosts: async () => ['w1', 'w2'],
        localGate: 'disabled',
        log: l => logs.push(l),
      })
      return { slots, logs }
    }
    assert.deepEqual(await run(null), {
      slots: 2,
      logs: ['BATCH_CEILING_FALLBACK reason=probe_unavailable slots=2'],
    })
    assert.deepEqual(
      await run(async () => {
        throw new Error('registry\nunreadable')
      }),
      {
        slots: 2,
        logs: ['BATCH_CEILING_FALLBACK reason=probe_failed detail="registry unreadable" slots=2'],
      },
    )
    assert.deepEqual(await run(async () => ({ configuredSoloSlots: 0 })), {
      slots: 2,
      logs: ['BATCH_CEILING_FALLBACK reason=no_configured_gate_slots configured=0 slots=2'],
    })
  })
})
