/**
 * SCHEDULER-SURGICAL-FIXES (a): the sharded gate's floor pick skips a straggler candidate (>= 12 active ephemeral
 * containers or CPU PSI some avg10 >= 25%) only while >= 3 clean shards are already held, never on an unknown
 * reading (logged instead). Hermetic, < 5s: production placement (real selectShardFloorNode) over injected probe
 * rows + a stub ledger transaction, and one real child process. (The lone-ticket coalesce widening this file also
 * pinned was replaced by the smart coalesce window: tests/merge-train-smart-coalesce.test.ts.)
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { defaultShardedGateDeps, poolLibs } from '../scripts/lib/remote-sharded-gate.mts'

const GB = 1024 * 1024
const ROOT = fileURLToPath(new URL('..', import.meta.url))

/** A 32-core headless worker probe row with known container count and CPU PSI (clean by default). */
const worker = (name: string, load1: number, extra: Record<string, unknown> = {}) => ({
  name,
  host: `h-${name}`,
  online: true,
  local: false,
  interactive: false,
  nproc: 32,
  load1,
  memTotalKb: 64 * GB,
  memAvailKb: 40 * GB,
  diskFreeGb: 500,
  activeContainers: 2,
  activeEphemeralContainers: 2,
  pressure: { cpu: { avg10: 5, avg60: 5, peak: 5 } },
  ...extra,
})
type Row = ReturnType<typeof worker>
const IDLE = 4
const BUSY = 27

async function placeWithStderr(rows: readonly Row[]) {
  const real = await poolLibs()
  let n = 0
  const prod = defaultShardedGateDeps(async () => ({
    ...real,
    loadPoolConfig: () => [],
    probePool: async () => ({ nodes: [...rows] }),
    transactPlacement: ({ select }) => {
      const decision = select({ lastPlacedAt: {}, leases: [], inflightByNode: {} }) as {
        action: string
      }
      return { decision, lease: decision.action === 'place' ? { id: `L${++n}` } : null }
    },
    releasePlacementLease: () => true,
    startLeaseHeartbeat: () => () => {},
  }))
  const lines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    const placed = await prod.placeNodes('graph', 16, [])
    assert.ok(!('solo' in placed))
    return { names: placed.nodes.map(p => p.name), stderr: lines.join('') }
  } finally {
    process.stderr.write = write
  }
}

test('3 clean shards held: a busy candidate with 14 containers is skipped and logged', async () => {
  const hot = worker('kw4', BUSY, { activeContainers: 14, activeEphemeralContainers: 14 })
  const g = await placeWithStderr([
    worker('kw1', IDLE),
    worker('kw2', IDLE),
    worker('kw3', IDLE),
    hot,
  ])
  assert.deepEqual(g.names, ['kw1', 'kw2', 'kw3'])
  assert.match(g.stderr, /^SHARD_FLOOR_SKIP node=kw4 containers=14 cpu_psi=5 held=3$/m)
  assert.match(g.stderr, /floor pick: none \(straggler_floor\)/)
})

test('CPU PSI avg10 >= 25% alone also skips once 3 clean shards are held', async () => {
  const hot = worker('kw4', BUSY, { pressure: { cpu: { avg10: 31, avg60: 10, peak: 31 } } })
  const g = await placeWithStderr([
    worker('kw1', IDLE),
    worker('kw2', IDLE),
    worker('kw3', IDLE),
    hot,
  ])
  assert.deepEqual(g.names, ['kw1', 'kw2', 'kw3'])
  assert.match(g.stderr, /^SHARD_FLOOR_SKIP node=kw4 containers=2 cpu_psi=31 held=3$/m)
})

test('1 shard held: the same 14-container candidate still takes a shard (K stays >= 2)', async () => {
  const hot = worker('kw2', BUSY, { activeContainers: 14, activeEphemeralContainers: 14 })
  const g = await placeWithStderr([worker('kw1', IDLE), hot])
  assert.deepEqual(g.names, ['kw1', 'kw2'])
  assert.doesNotMatch(g.stderr, /SHARD_FLOOR_SKIP/)
})

test('a held straggler is not a clean shard: 2 clean + 1 hot held never arms the guard', async () => {
  const heldHot = worker('kw3', IDLE, { activeContainers: 20, activeEphemeralContainers: 20 })
  const hot = worker('kw4', BUSY, { activeContainers: 14, activeEphemeralContainers: 14 })
  const g = await placeWithStderr([worker('kw1', IDLE), worker('kw2', IDLE), heldHot, hot])
  assert.deepEqual(g.names, ['kw1', 'kw2', 'kw3', 'kw4'])
  assert.doesNotMatch(g.stderr, /SHARD_FLOOR_SKIP/)
})

test('unknown CPU PSI / container count: not skipped, logged as SHARD_FLOOR_UNKNOWN', async () => {
  const unknown = worker('kw4', BUSY, {
    pressure: null,
    activeContainers: undefined,
    activeEphemeralContainers: undefined,
  })
  const g = await placeWithStderr([
    worker('kw1', IDLE),
    worker('kw2', IDLE),
    worker('kw3', IDLE),
    unknown,
  ])
  assert.deepEqual(g.names, ['kw1', 'kw2', 'kw3', 'kw4'])
  assert.match(
    g.stderr,
    /^SHARD_FLOOR_UNKNOWN node=kw4 containers=unknown cpu_psi=unknown held=3$/m,
  )
  assert.doesNotMatch(g.stderr, /SHARD_FLOOR_SKIP/)
})

test('real process: the floor skip line reaches stderr of a child running production placement', () => {
  const src = `
    const { defaultShardedGateDeps, poolLibs } = await import(${JSON.stringify(
      pathToFileURL(`${ROOT}scripts/lib/remote-sharded-gate.mts`).href,
    )})
    const w = (name, load1, x = {}) => ({ name, host: 'h-' + name, online: true, local: false, interactive: false,
      nproc: 32, load1, memTotalKb: ${64 * GB}, memAvailKb: ${40 * GB}, diskFreeGb: 500, activeContainers: 2,
      activeEphemeralContainers: 2, pressure: { cpu: { avg10: 5, avg60: 5, peak: 5 } }, ...x })
    const rows = [w('kw1', 4), w('kw2', 4), w('kw3', 4), w('kw4', 27, { activeEphemeralContainers: 13 })]
    const real = await poolLibs()
    let n = 0
    const prod = defaultShardedGateDeps(async () => ({ ...real, loadPoolConfig: () => [],
      probePool: async () => ({ nodes: rows }),
      transactPlacement: ({ select }) => {
        const decision = select({ lastPlacedAt: {}, leases: [], inflightByNode: {} })
        return { decision, lease: decision.action === 'place' ? { id: 'L' + ++n } : null }
      },
      releasePlacementLease: () => true, startLeaseHeartbeat: () => () => {} }))
    const placed = await prod.placeNodes('graph', 16, [])
    console.log(placed.nodes.map(p => p.name).join(','))
  `
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 30_000,
  })
  assert.equal(r.status, 0, r.stderr)
  assert.equal(r.stdout.trim(), 'kw1,kw2,kw3')
  assert.match(r.stderr, /^SHARD_FLOOR_SKIP node=kw4 containers=13 cpu_psi=5 held=3$/m)
})
