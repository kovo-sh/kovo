/**
 * Gate CPU priority + sharded-gate floor: `kovo-gates.slice` carries CPUWeight 400 vs the workers slice's 100
 * on every node role, applied in the single `systemctl --user set-property --runtime` call every gate makes
 * (so it survives reboots), and a shard node is admitted down to SHARD_GATE_MIN_HEADROOM (5%).
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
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

describe('slice CPUWeight: gates 400, workers 100, one set-property argv', () => {
  for (const role of ['local', 'headless']) {
    it(`${role}: SLICE_CAPS weights and the single runtime set-property call`, () => {
      assert.equal(memcap.sliceCaps('gates', role).CPUWeight, 400)
      assert.equal(memcap.sliceCaps('workers', role).CPUWeight, 100)
      for (const [kind, weight] of [
        ['gates', 400],
        ['workers', 100],
      ] as const) {
        const caps = memcap.sliceCaps(kind, role)
        const calls: Call[] = []
        const r = memcap.applySliceCaps(kind, role, {
          run: (cmd: string, args: string[]) => (calls.push([cmd, ...args]), { status: 0 }),
          log: () => {},
        })
        assert.equal(r.ok, true)
        assert.deepEqual(calls, [
          [
            'systemctl',
            '--user',
            'set-property',
            '--runtime',
            caps.slice,
            `MemoryMax=${caps.MemoryMax}`,
            `CPUQuota=${caps.CPUQuota}`,
            `CPUWeight=${weight}`,
          ],
        ])
      }
    })
  }

  it('gate-slice-argv (real CLI, systemd PATH shims) re-applies CPUWeight=400 on the gates slice', () => {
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
      const env: Record<string, string> = {
        PATH: `${bin}:${process.env.PATH ?? ''}`,
        HOME: dir,
        KOVO_STATE_DIR: dir,
        KOVO_POOL_OFF: '1',
        KOVO_WORKER_MEM_CAP: '1',
        KOVO_POOL_NODE: 'kovo-worker-1',
      }
      const r = spawnSync(
        process.execPath,
        [join(REPO_ROOT, 'scripts/lib/worker-memcap.mjs'), 'gate-slice-argv'],
        { env, encoding: 'utf8', timeout: 5000 },
      )
      assert.equal(r.status, 0, r.stdout + r.stderr)
      const setCalls = readFileSync(log, 'utf8')
        .split('\n')
        .filter(l => l.includes('set-property'))
      assert.deepEqual(setCalls, [
        'systemctl --user set-property --runtime kovo-gates.slice MemoryMax=48G CPUQuota=4800% CPUWeight=400',
      ])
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
