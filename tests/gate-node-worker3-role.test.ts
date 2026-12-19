/**
 * GATE-NODE a: kovo-worker-3 carries the `merge_checks_first` node role (scripts/lib/pool-profiles.mjs). It admits
 * only the merge train's own class (`merge-gate`, `merge-train-check`), refuses coding workers, static checks and
 * pre-enqueue checks with `node_role_gate_only`, and is ranked first for merge-gate shards; further shards spill
 * across the remaining nodes through normal placement. Hermetic: injected node state + memory lease ledger, plus one
 * real pool-scheduler `pick` process per job kind against an ssh PATH shim (loopback, < 5s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (f: string) => pathToFileURL(join(REPO_ROOT, 'scripts', f)).href
const pool = await import(lib('pool-scheduler.mjs'))
const profiles = await import(lib('lib/pool-profiles.mjs'))

const GB = 1024 * 1024
const W = (i: number) => `kovo-worker-${i}`
const ROLE_REFUSAL = 'node_role_gate_only'
type AnyNode = Record<string, unknown>
type Rejection = { node: string; reason: string }

const node = (name: string, o: AnyNode = {}): AnyNode => ({
  name,
  local: false,
  interactive: false,
  host: name,
  online: true,
  load1: 0,
  load5: 0,
  nproc: 32,
  memTotalKb: 128 * GB,
  memAvailKb: 120 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  diskAvailGb: 500,
  activeContainers: 0,
  activeEphemeralContainers: 0,
  ...o,
})
/** w3 is the busiest node, so only its role (never its headroom) can make it the merge-gate first pick. */
const fleet = (): AnyNode[] => [
  node(W(1)),
  node(W(2), { load1: 2 }),
  node(W(3), { load1: 8, nproc: 32, memTotalKb: 60 * GB, memAvailKb: 50 * GB }),
]

const NON_MERGE_KINDS = [
  'coding-worker',
  'pre-enqueue-check',
  'worker-gate',
  'generic',
  'tsc',
] as const

describe('merge_checks_first role refuses every non-merge class on kovo-worker-3', () => {
  for (const kind of NON_MERGE_KINDS) {
    it(`${kind} never lands on kovo-worker-3 and reports ${ROLE_REFUSAL}`, () => {
      const d = pool.selectNode(fleet(), kind)
      assert.equal(d.action, 'place')
      assert.notEqual(d.node, W(3))
      assert.ok(
        (d.rejected as Rejection[]).some(r => r.node === W(3) && r.reason === ROLE_REFUSAL),
        JSON.stringify(d.rejected),
      )
    })
  }

  it('a pool of only kovo-worker-3 is a permanent refuse (never a poll-forever wait) for a coding worker', () => {
    const d = pool.selectNode([node(W(3))], 'coding-worker')
    assert.equal(d.action, 'refuse')
    assert.equal(d.reason, ROLE_REFUSAL)
    assert.deepEqual(
      (d.rejected as Rejection[]).map(r => [r.node, r.reason]),
      [[W(3), ROLE_REFUSAL]],
    )
  })

  it('partitionByNodeRole fails closed on an unknown workload class', () => {
    assert.throws(
      () => profiles.partitionByNodeRole([node(W(3))], 'bogus'),
      /unknown workload class/,
    )
  })
})

describe('merge checks rank kovo-worker-3 first and spill to the rest', () => {
  it('a merge-gate first pick is kovo-worker-3 even though w1 has more headroom', () => {
    const d = pool.selectNode(fleet(), 'merge-gate')
    assert.equal(d.action, 'place')
    assert.equal(d.node, W(3))
  })

  it('merge-train-check is admitted on and ranked first to kovo-worker-3', () => {
    const d = pool.selectNode(fleet(), 'merge-train-check')
    assert.equal(d.action, 'place')
    assert.equal(d.node, W(3))
  })

  it('multi-shard gates spill to other nodes once kovo-worker-3 is held', () => {
    const picked: string[] = []
    for (let i = 0; i < 3; i++) {
      const d = pool.selectNode(
        fleet().filter(n => !picked.includes(n.name as string)),
        'merge-gate',
      )
      assert.equal(d.action, 'place')
      picked.push(d.node)
    }
    assert.equal(picked[0], W(3))
    assert.deepEqual([...picked].sort(), [W(1), W(2), W(3)])
  })

  it('a merge gate spills off kovo-worker-3 when it does not admit the gate', () => {
    const d = pool.selectNode([node(W(1)), node(W(3), { online: false })], 'merge-gate')
    assert.equal(d.action, 'place')
    assert.equal(d.node, W(1))
  })
})

describe('real pool-scheduler pick processes (ssh PATH shim)', () => {
  const roots: string[] = []
  after(() => {
    for (const d of roots) rmSync(d, { recursive: true, force: true })
  })
  /** Probe line `l1 l5 nproc memTotal memAvail claude docker kvm heavy dk dc dr ds pc pm codex bench` (headless). */
  const probeLine = (load: number) =>
    `${load} ${load} 32 ${128 * GB} ${120 * GB} 1 1 0 0 ${500 * GB} 0 0 0 -1 -1 0 0`

  const pick = (job: string) => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-gate-role-')))
    roots.push(dir)
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const ssh = join(bin, 'ssh')
    const arms = [
      `${W(1)}) echo "${probeLine(0)}" ;;`,
      `${W(2)}) echo "${probeLine(2)}" ;;`,
      `${W(3)}) echo "${probeLine(8)}" ;;`,
    ]
    writeFileSync(
      ssh,
      `#!/bin/sh\ncase "$6" in\n${arms.map(a => `  ${a}\n`).join('')}  *) exit 255 ;;\nesac\n`,
    )
    chmodSync(ssh, 0o755)
    const env: Record<string, string> = {}
    for (const [k, v] of Object.entries(process.env))
      if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
    Object.assign(env, {
      KOVO_SSH_BIN: ssh,
      KOVO_STATE_DIR: dir,
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
      KOVO_COMPUTE_POOL: JSON.stringify([1, 2, 3].map(i => ({ name: W(i), host: W(i) }))),
      KOVO_POOL_LEASES_OFF: '',
    })
    const r = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs'),
        'pick',
        '--job',
        job,
        '--json',
        '--lease-pid',
        String(process.pid),
      ],
      { cwd: REPO_ROOT, env, encoding: 'utf8', timeout: 30_000 },
    )
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout.trim())
  }

  it('merge-gate picks kovo-worker-3; pre-enqueue-check is refused there with the role reason', () => {
    assert.equal(pick('merge-gate').node, W(3))
    const d = pick('pre-enqueue-check')
    assert.notEqual(d.node, W(3))
    assert.ok(
      (d.rejected as Rejection[]).some(r => r.node === W(3) && r.reason === ROLE_REFUSAL),
      JSON.stringify(d),
    )
  })
})
