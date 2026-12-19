/**
 * Gate CPU priority + sharded-gate floor: `kovo-gates.slice` carries CPUWeight 800 vs the workers slice's 100
 * on every node role, applied in the child `systemctl --user set-property --runtime` call every gate makes right
 * after the parent `kovo.slice` call (so both survive reboots), and a shard node is admitted down to
 * SHARD_GATE_MIN_HEADROOM (5%).
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (p: string) => pathToFileURL(join(REPO_ROOT, 'scripts', p)).href
const memcap = await import(lib('lib/worker-memcap.mjs'))
const headroom = await import(lib('lib/pool-headroom.mjs'))
const pool = await import(lib('pool-scheduler.mjs'))

type Call = string[]
const GB = 1024 * 1024
/** Host fixture: 128 GiB / 48 cores (every role keeps a positive budget after its reserve). */
const HOST = { totalMemBytes: 128 * 1024 ** 3, cpuCount: 48 }
const SET = ['systemctl', '--user', 'set-property', '--runtime']

describe('slice CPUWeight: gates 800, workers 100, kovo.slice then child set-property argv', () => {
  for (const role of ['local', 'headless']) {
    it(`${role}: proportional child weights and the kovo.slice + child runtime set-property calls`, () => {
      assert.equal(memcap.sliceCaps('gates', role, HOST).CPUWeight, 800)
      assert.equal(memcap.sliceCaps('workers', role, HOST).CPUWeight, 100)
      const { kovo } = memcap.proportionalSliceCaps(role, HOST)
      assert.equal(
        kovo.CPUWeight,
        100,
        'kovo.slice never idle: the 8:1 child split must bind on every role',
      )
      for (const [kind, weight] of [
        ['gates', 800],
        ['workers', 100],
      ] as const) {
        const caps = memcap.sliceCaps(kind, role, HOST)
        const calls: Call[] = []
        const events: string[] = []
        const r = memcap.applySliceCaps(kind, role, {
          run: (cmd: string, args: string[]) => (calls.push([cmd, ...args]), { status: 0 }),
          log: () => {},
          emit: (line: string) => events.push(line),
          host: HOST,
          readDelegation: () => ({ kind: 'delegated', path: 'fixture' }),
        })
        assert.equal(r.ok, true)
        assert.deepEqual(calls, [
          [
            ...SET,
            'kovo.slice',
            `MemoryMax=${kovo.MemoryMax}`,
            `MemoryHigh=${kovo.MemoryHigh}`,
            `CPUQuota=${kovo.CPUQuota}`,
            `CPUWeight=${kovo.CPUWeight}`,
          ],
          [
            ...SET,
            caps.slice,
            `MemoryMax=${caps.MemoryMax}`,
            `CPUQuota=${caps.CPUQuota}`,
            `CPUWeight=${weight}`,
          ],
        ])
        assert.equal(events.length, 1)
        assert.ok(
          events[0].startsWith('worker-memcap: memcap.proportional_kovo_slice_applied {'),
          events[0],
        )
      }
    })
  }

  it('fails closed (no set-property) when the user manager does not delegate cpu + memory', () => {
    const calls: Call[] = []
    const logs: string[] = []
    const r = memcap.applySliceCaps('gates', 'headless', {
      run: (cmd: string, args: string[]) => (calls.push([cmd, ...args]), { status: 0 }),
      log: (line: string) => logs.push(line),
      emit: () => {},
      host: HOST,
      readDelegation: () => ({ kind: 'missing', path: '/cg/subtree', missing: ['cpu'] }),
    })
    assert.deepEqual(
      [r.ok, r.reason, r.slice],
      [false, 'delegation-missing:cpu@/cg/subtree', 'kovo.slice'],
    )
    assert.deepEqual(calls, [])
    assert.equal(logs.length, 1)
  })

  it('gate-slice-argv (real CLI, systemd PATH shims) re-applies CPUWeight=800 on the gates slice', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-gate-weight-'))
    try {
      const bin = join(dir, 'bin')
      mkdirSync(bin)
      const log = join(dir, 'calls.log')
      for (const tool of ['systemd-run', 'systemctl']) {
        const shim = join(bin, tool)
        writeFileSync(shim, `#!/usr/bin/env bash\necho "${tool} $*" >> "${log}"\nexit 0\n`)
        chmodSync(shim, 0o755)
      }
      writeFileSync(
        join(dir, 'compute-pool.json'),
        JSON.stringify({
          nodes: [{ name: 'local', interactive: true }, { name: 'kovo-worker-1' }],
        }),
      )
      const uid = process.getuid?.() ?? 0
      const manager = join(dir, 'cg', 'user.slice', `user-${uid}.slice`, `user@${uid}.service`)
      mkdirSync(manager, { recursive: true })
      writeFileSync(join(manager, 'cgroup.subtree_control'), 'cpu memory pids\n')
      const env: Record<string, string> = {
        PATH: `${bin}:${process.env.PATH ?? ''}`,
        HOME: dir,
        KOVO_STATE_DIR: dir,
        KOVO_POOL_OFF: '1',
        KOVO_WORKER_MEM_CAP: '1',
        KOVO_POOL_NODE: 'kovo-worker-1',
        KOVO_CGROUP_ROOT: join(dir, 'cg'),
      }
      const r = spawnSync(
        process.execPath,
        [join(REPO_ROOT, 'scripts/lib/worker-memcap.mjs'), 'gate-slice-argv'],
        { env, encoding: 'utf8', timeout: 5000 },
      )
      // The CLI sizes from this same host (os.totalmem / availableParallelism); fixed shapes are pinned above.
      const plan = memcap.proportionalSliceCaps('headless')
      if (plan.kind === 'no_budget') {
        // Host below the headless reserve: the CLI refuses before any systemd call.
        assert.equal(r.status, 3, r.stdout + r.stderr)
        assert.match(r.stdout, /^no-slice-budget:no slice budget \(host-below-reserve:/)
        assert.equal(existsSync(log), false)
        return
      }
      assert.equal(plan.kind, 'proportional')
      assert.equal(r.status, 0, r.stdout + r.stderr)
      const setCalls = readFileSync(log, 'utf8')
        .split('\n')
        .filter(l => l.includes('set-property'))
      const { kovo, gates } = plan
      assert.deepEqual(setCalls, [
        `systemctl --user set-property --runtime kovo.slice MemoryMax=${kovo.MemoryMax} MemoryHigh=${kovo.MemoryHigh} ` +
          `CPUQuota=${kovo.CPUQuota} CPUWeight=100`,
        `systemctl --user set-property --runtime kovo-gates.slice MemoryMax=${gates.MemoryMax} ` +
          `CPUQuota=${gates.CPUQuota} CPUWeight=800`,
      ])
      assert.match(r.stderr, /memcap\.proportional_kovo_slice_applied/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('sharded-gate floor: SHARD_GATE_MIN_HEADROOM = 0.05', () => {
  /** 192-core headless node leaving `ratio` of its cores free: >= 4 free cores at 4% too, so only headroom decides. */
  const headlessAt = (name: string, ratio: number) => ({
    name,
    host: name,
    local: false,
    interactive: false,
    online: true,
    nproc: 192,
    load1: 192 * 0.85 * (1 - ratio),
    load5: 0,
    memTotalKb: 256 * GB,
    memAvailKb: 240 * GB,
    hasClaude: false,
    hasDocker: true,
    hasKvm: true,
    diskAvailGb: 200,
    activeContainers: 0,
    standingWarmContainers: 0,
    activeEphemeralContainers: 0,
    heavyProcs: { total: 0 },
  })
  const shardPick = (ratio: number) =>
    pool.selectNode(
      [headlessAt('kovo-worker-1', ratio)],
      'merge-gate',
      {},
      {
        minHeadroom: headroom.SHARD_GATE_MIN_HEADROOM,
      },
    )

  it('admits a shard node at 6% headroom', () => {
    assert.equal(headroom.SHARD_GATE_MIN_HEADROOM, 0.05)
    const d = shardPick(0.06)
    assert.equal(d.action, 'place', d.reason)
    assert.equal(d.node, 'kovo-worker-1')
  })

  it('rejects a shard node at 4% headroom', () => {
    assert.equal(shardPick(0.04).action, 'wait')
  })
})
