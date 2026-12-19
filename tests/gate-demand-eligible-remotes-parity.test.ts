/**
 * One gate-demand eligibility rule (pool-headroom `gateDemandRemotes`): pool-scheduler `pickWithLeases` and the
 * sharded gate's placement (remote-sharded-gate `placeHeadlessNodes`) record merge-gate demand only over remotes that
 * are online AND admitted for the gate. Over every subset of one fixture pool (all eligible remotes saturated, so
 * every pick waits), the pick records demand iff the shared set is non-empty and the sharded placement iff its
 * headless part could reach SHARD_MIN_NODES; an online remote refusing admission (disk_low, or a registry `state`
 * other than `online`: `not_online:draining`) never counts.
 * Hermetic, < 5s: the real ledger (temp file), real `transactPlacement` / `selectNode` over stub probe rows.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  defaultShardedGateDeps,
  poolLibs,
  SHARD_MIN_NODES,
} from '../scripts/lib/remote-sharded-gate.mts'

type Node = { readonly name: string; readonly interactive: boolean }
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(ROOT, 'scripts', rel)).href)
const { gateDemandRemotes } = (await load('lib/pool-headroom.mjs')) as {
  gateDemandRemotes: <N extends Node>(nodes: readonly N[]) => N[]
}
const { pickWithLeases } = (await load('pool-scheduler.mjs')) as {
  pickWithLeases: (nodes: readonly Node[], o: object) => { decision: { action: string } }
}

const GB = 1024 * 1024
/**
 * A saturated (load 64 on 32 cores, 1 GiB available) probe row: admitted, but never placeable (CPU headroom and the
 * shard floor's billed RAM both refuse), so every pick waits.
 */
const row = (
  name: string,
  o: { online?: boolean; interactive?: boolean; diskAvailGb?: number; state?: string } = {},
) => ({
  name,
  host: `h-${name}`,
  online: o.online ?? true,
  local: false,
  interactive: o.interactive ?? false,
  nproc: 32,
  load1: 64,
  load5: 64,
  memTotalKb: 64 * GB,
  memAvailKb: GB,
  diskAvailGb: o.diskAvailGb ?? 500,
  ...(o.state ? { state: o.state } : {}),
})
const POOL = [
  row('ok-a'),
  row('ok-b'),
  row('ok-desk', { interactive: true }),
  row('disk-low', { diskAvailGb: 1 }),
  row('down', { online: false }),
  row('draining', { state: 'draining' }),
]
type Row = (typeof POOL)[number]
const subsets = (xs: readonly Row[]): Row[][] =>
  xs.reduce<Row[][]>((acc, x) => [...acc, ...acc.map(s => [...s, x])], [[]])

/** A temp ledger / journal / gate-health dir for this test (process env restored after). */
function tempLedger(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-gate-parity-'))
  const set = {
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_POOL_LEASES_OFF: '',
  }
  const prior = Object.fromEntries(Object.keys(set).map(k => [k, process.env[k]]))
  Object.assign(process.env, set)
  t.after(() => {
    for (const [k, v] of Object.entries(prior))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    rmSync(dir, { recursive: true, force: true })
  })
  return set.KOVO_POOL_LEASES_PATH
}

const demandOf = (ledger: string): unknown => {
  try {
    return (JSON.parse(readFileSync(ledger, 'utf8')) as { gateDemand?: unknown }).gateDemand ?? null
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

test('the shared eligible set: online and admitted remotes only (offline / disk_low / draining refused)', () => {
  assert.deepEqual(
    gateDemandRemotes(POOL).map(n => n.name),
    ['ok-a', 'ok-b', 'ok-desk'],
  )
})

test('pickWithLeases and the sharded placement record demand from the same eligible set on every subset', async t => {
  const ledger = tempLedger(t)
  const real = await poolLibs()
  let pool: Row[] = []
  const seen: string[][] = []
  const sharded = defaultShardedGateDeps(async () => ({
    ...real,
    loadPoolConfig: () => [],
    probePool: async () => ({ nodes: pool }),
    gateDemandRemotes: nodes => {
      seen.push(nodes.map(n => n.name))
      return real.gateDemandRemotes(nodes)
    },
  }))
  for (const s of subsets(POOL)) {
    const eligible = gateDemandRemotes(s)
    const names = s.map(n => n.name).join(',') || '(empty)'

    rmSync(ledger, { force: true })
    const { decision } = pickWithLeases(s, { job: 'merge-gate', leasePid: process.pid })
    assert.equal((decision as { action: string }).action, 'wait', names)
    assert.equal(demandOf(ledger) !== null, eligible.length > 0, `pick demand over ${names}`)

    rmSync(ledger, { force: true })
    pool = s
    seen.length = 0
    const placed = await sharded.placeNodes('graph', 64, [])
    assert.deepEqual(placed.nodes, [], names)
    assert.deepEqual(
      seen,
      [s.map(n => n.name)],
      `sharded placement consults the shared rule (${names})`,
    )
    const headless = eligible.filter(n => !n.interactive).length
    assert.equal(placed.demand, headless >= SHARD_MIN_NODES, `sharded demand over ${names}`)
    assert.equal(demandOf(ledger) !== null, placed.demand, `sharded ledger demand over ${names}`)
  }
})

test('proof case: an online remote refusing admission never completes a sharded gate demand', async t => {
  const ledger = tempLedger(t)
  const real = await poolLibs()
  const sharded = defaultShardedGateDeps(async () => ({
    ...real,
    loadPoolConfig: () => [],
    probePool: async () => ({ nodes: [row('ok-a'), row('disk-low', { diskAvailGb: 1 })] }),
  }))
  const placed = await sharded.placeNodes('graph', 64, [])
  assert.equal(
    placed.demand,
    false,
    'only one eligible headless remote: no shard could ever attach',
  )
  assert.equal(demandOf(ledger), null)
})
