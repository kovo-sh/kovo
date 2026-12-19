/**
 * One admission rule for registry lifecycle: a node whose `state` is not `online` (draining / terminated / preempted)
 * is refused by pool-headroom `admissionRefusal` (`not_online:<state>`), so EVERY placement path skips it: the
 * gate-demand set (`gateDemandRemotes`), the sharded-gate floor pick (`selectShardFloorNode`), pool-scheduler
 * `selectNode`, the sharded gate's `placeHeadlessNodes` (headroom pass, floor pass and the full-lane `solo` pick), and
 * the real `pool-scheduler.mjs pick` CLI over an ssh shim. The draining node is always the biggest, idlest one, so
 * only the lifecycle refusal keeps work off it. Hermetic, < 5s: temp ledger, stub probe rows, PATH-free ssh shim.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { defaultShardedGateDeps, poolLibs } from '../scripts/lib/remote-sharded-gate.mts'

type Refusal = { readonly node: string; readonly reason: string }
type Decision = {
  readonly action: string
  readonly node?: string
  readonly reason?: string
  readonly rejected?: readonly Refusal[]
}
type Row = ReturnType<typeof row>
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEDULER = join(ROOT, 'scripts', 'pool-scheduler.mjs')
const load = (rel: string) => import(pathToFileURL(join(ROOT, 'scripts', rel)).href)
const headroom = (await load('lib/pool-headroom.mjs')) as {
  admissionRefusal: (node: Row, prof: object) => string | null
  gateDemandRemotes: (nodes: readonly Row[]) => Row[]
  selectShardFloorNode: (nodes: readonly Row[]) => Decision
}
const { JOB_PROFILES } = (await load('lib/pool-profiles.mjs')) as {
  JOB_PROFILES: Record<string, object>
}
const { selectNode } = (await load('pool-scheduler.mjs')) as {
  selectNode: (nodes: readonly Row[], jobKind?: string) => Decision
}

const GB = 1024 * 1024
/** A probed headless remote; `big` = the idlest, roomiest node of the pool. */
const row = (name: string, o: { state?: string; big?: boolean } = {}) => ({
  name,
  host: `h-${name}`,
  online: true,
  local: false,
  interactive: false,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  load1: o.big ? 0 : 2,
  load5: o.big ? 0 : 2,
  nproc: o.big ? 192 : 32,
  memTotalKb: (o.big ? 1024 : 128) * GB,
  memAvailKb: (o.big ? 1000 : 120) * GB,
  diskAvailGb: 500,
  heavyProcs: { total: 0 },
  ...(o.state ? { state: o.state } : {}),
})
const ONLINE = row('w-online')
const DRAINING = row('w-drain', { state: 'draining', big: true })
const POOL = [DRAINING, ONLINE]
const MERGE_GATE = JOB_PROFILES['merge-gate']!

/** A temp ledger / journal / gate-health dir for this test (process env restored after). */
function tempState(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-admit-draining-'))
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
  return dir
}

test('admissionRefusal names every non-online lifecycle state; unset state is online', () => {
  for (const state of ['draining', 'terminated', 'preempted'])
    assert.equal(
      headroom.admissionRefusal(row('x', { state, big: true }), MERGE_GATE),
      `not_online:${state}`,
    )
  // The lifecycle refusal wins over the transient probe miss (permanent for this pick).
  assert.equal(
    headroom.admissionRefusal({ ...row('x', { state: 'draining' }), online: false }, MERGE_GATE),
    'not_online:draining',
  )
  assert.equal(headroom.admissionRefusal(row('x', { state: 'online' }), MERGE_GATE), null)
  assert.equal(headroom.admissionRefusal(row('x'), MERGE_GATE), null)
})

test('gateDemandRemotes, the shard floor pick and selectNode never select the draining node', () => {
  assert.deepEqual(
    headroom.gateDemandRemotes(POOL).map(n => n.name),
    ['w-online'],
  )

  const floor = headroom.selectShardFloorNode(POOL)
  assert.equal(floor.action, 'place')
  assert.equal(floor.node, 'w-online')
  assert.deepEqual(floor.rejected, [{ node: 'w-drain', reason: 'not_online:draining' }])
  const floorOnly = headroom.selectShardFloorNode([DRAINING])
  assert.equal(floorOnly.action, 'wait')
  assert.equal(floorOnly.reason, 'no_eligible_node')
  assert.deepEqual(floorOnly.rejected, [{ node: 'w-drain', reason: 'not_online:draining' }])

  for (const kind of ['merge-gate', 'coding-worker']) {
    const d = selectNode(POOL, kind)
    assert.equal(d.action, 'place', kind)
    assert.equal(d.node, 'w-online', kind)
    assert.ok(
      d.rejected?.some(r => r.node === 'w-drain' && r.reason === 'not_online:draining'),
      `${kind} names the refusal: ${JSON.stringify(d.rejected)}`,
    )
  }
  const parked = selectNode([DRAINING], 'merge-gate')
  assert.equal(parked.action, 'wait')
  assert.ok(parked.rejected?.some(r => r.reason === 'not_online:draining'))
})

test('sharded placement (graph headroom + floor passes, full-lane solo) never leases the draining node', async t => {
  tempState(t)
  const real = await poolLibs()
  const sharded = defaultShardedGateDeps(async () => ({
    ...real,
    loadPoolConfig: () => [],
    probePool: async () => ({ nodes: POOL }),
  }))
  const graph = await sharded.placeNodes('graph', 64, [])
  assert.deepEqual(
    graph.nodes.map(n => n.name),
    ['w-online'],
  )
  assert.deepEqual(graph.unplaced, [])
  for (const n of graph.nodes) real.releasePlacementLease(n.leaseId)

  // One online headless node beside a draining one: the full lane runs solo on the online node.
  const full = await sharded.placeNodes('full', 64, [])
  assert.ok('solo' in full, JSON.stringify(full))
  assert.deepEqual(full.solo, { node: 'w-online', host: 'h-w-online' })
  assert.deepEqual(full.nodes, [])

  // Only a draining node: nothing is placed and no gate demand is recorded.
  const onlyDrain = defaultShardedGateDeps(async () => ({
    ...real,
    loadPoolConfig: () => [],
    probePool: async () => ({ nodes: [DRAINING] }),
  }))
  const none = await onlyDrain.placeNodes('graph', 64, [])
  assert.deepEqual(none.nodes, [])
  assert.equal('solo' in none, false)
  assert.equal(none.demand, false)
})

test('real process: pool-scheduler pick refuses the draining registry node', t => {
  const dir = tempState(t)
  const ssh = join(dir, 'ssh-shim.sh')
  // Probe line (pool-scheduler parseRemoteProbe): load1 load5 nproc memTotalKb memAvailKb claude docker kvm. The
  // draining host reports the idlest, roomiest probe.
  writeFileSync(
    ssh,
    [
      '#!/bin/sh',
      'case "$*" in',
      `  *h-w-drain*) echo "0 0 192 ${1024 * GB} ${1000 * GB} 1 1 1" ;;`,
      `  *) echo "2 2 32 ${128 * GB} ${120 * GB} 1 1 1" ;;`,
      'esac',
      '',
    ].join('\n'),
  )
  chmodSync(ssh, 0o755)
  const registry = [
    { name: 'w-drain', host: 'h-w-drain', state: 'draining' },
    { name: 'w-online', host: 'h-w-online' },
  ]
  const r = spawnSync(
    process.execPath,
    [SCHEDULER, 'pick', '--job', 'coding-worker', '--json', '--no-lease'],
    {
      cwd: ROOT,
      encoding: 'utf8',
      timeout: 15_000,
      env: { ...process.env, KOVO_COMPUTE_POOL: JSON.stringify(registry), KOVO_SSH_BIN: ssh },
    },
  )
  assert.equal(r.status, 0, `stdout=${r.stdout}\nstderr=${r.stderr}`)
  const d = JSON.parse(r.stdout.trim().split('\n').at(-1)!) as Decision
  assert.equal(d.action, 'place')
  assert.equal(d.node, 'w-online')
  assert.ok(
    d.rejected?.some(x => x.node === 'w-drain' && x.reason === 'not_online:draining'),
    JSON.stringify(d.rejected),
  )
})
