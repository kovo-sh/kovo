/**
 * pool-scheduler burst placement, end to end through the REAL `scripts/pool-scheduler.mjs pick` process. Only the
 * wire boundary is stubbed: an `ssh` shim (KOVO_SSH_BIN) answers each remote probe per host. The pool-leases ledger
 * and the events journal live in a temp KOVO_STATE_DIR.
 *
 *  - N simultaneous `pick --job coding-worker` processes serialize on the ledger lock and spread across the nodes
 *    (2/2/2 on equal nodes; never 6/0/0 even when one node starts a near-tie band ahead).
 *  - A node running an arena-race benchmark ranks below an idle sibling for coding-worker, but not for `tsc`.
 *  - Expired and dead-PID leases are pruned by the pick transaction and never count as in-flight load.
 *  - The benchmark census awk (remote probe) matches the local JS census.
 *  - Remote capability policy: a remote node never advertises `codex` (CODEX-LOCAL-ONLY) and `kvm` needs /dev/kvm R/W +
 *    qemu-system-x86_64 (the shipped sh fragment and the local JS probe agree).
 * KOVO_STATE_DIR is a temp dir for the whole file, so nothing here can write ~/.config/kovo/pool-events.jsonl.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  REMOTE_BENCH_PROC_AWK,
  countBenchmarkProcesses,
} from '../scripts/lib/pool-placement-spread.mts'
import { REMOTE_KVM_PROBE_SH, localKvmAvailable } from '../scripts/lib/pool-capabilities.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEDULER = join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs')
const GB_KB = 1024 * 1024
const NODES = ['box-a', 'box-b', 'box-c']

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const STATE_ROOT = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-pool-burst-state-')))
roots.push(STATE_ROOT)
process.env.KOVO_STATE_DIR = STATE_ROOT

type NodeSpec = { load: number; bench?: number; kvm?: 0 | 1; codex?: 0 | 1 }
/** Probe line `l1 l5 nproc memTotal memAvail claude docker kvm heavy dk dc dr ds pc pm codex bench` (32-core headless). */
const probeLine = ({ load, bench = 0, kvm = 0, codex = 0 }: NodeSpec) =>
  `${load} ${load} 32 ${64 * GB_KB} ${60 * GB_KB} 1 1 ${kvm} 0 ${500 * GB_KB} 0 0 0 -1 -1 ${codex} ${bench}`

function fixture(nodes: Record<string, NodeSpec>, leases: unknown[] = []) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-pool-burst-')))
  roots.push(dir)
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const cases = Object.entries(nodes)
    .map(([name, n]) => `  ${name}) echo "${probeLine(n)}" ;;`)
    .join('\n')
  const ssh = join(bin, 'ssh')
  const probeLog = join(dir, 'probe.sh')
  // argv: -o ConnectTimeout=N -o BatchMode=yes -- <host> <script>; the shipped probe script lands in probe.sh.
  writeFileSync(
    ssh,
    `#!/bin/sh\nprintf %s "$7" >${probeLog}\ncase "$6" in\n${cases}\n  *) exit 255 ;;\nesac\n`,
  )
  chmodSync(ssh, 0o755)
  const ledger = join(dir, 'pool-leases.json')
  writeFileSync(ledger, JSON.stringify({ version: 2, leases, lastPlacedAt: {} }))
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
  Object.assign(env, {
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: ledger,
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify(Object.keys(nodes).map(name => ({ name, host: name }))),
    KOVO_POOL_LEASES_OFF: '',
  })
  return { env, ledger, probeLog }
}

function runScheduler(
  args: string[],
  env: Record<string, string>,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise(res => {
    const child = spawn(process.execPath, [SCHEDULER, ...args], {
      cwd: REPO_ROOT,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    const killer = setTimeout(() => child.kill('SIGKILL'), 10_000)
    child.stdout.on('data', c => (stdout += c))
    child.stderr.on('data', c => (stderr += c))
    child.on('close', code => {
      clearTimeout(killer)
      res({ code, stdout, stderr })
    })
  })
}

async function burst(n: number, job: string, env: Record<string, string>) {
  const runs = await Promise.all(
    Array.from({ length: n }, () => runScheduler(['pick', '--job', job, '--json'], env)),
  )
  const counts: Record<string, number> = {}
  for (const r of runs) {
    assert.equal(r.code, 0, `pick exited ${r.code}: ${r.stderr}`)
    const d = JSON.parse(r.stdout.trim())
    assert.equal(d.action, 'place')
    assert.ok(d.leaseId, 'every placement records a pool-leases lease')
    counts[d.node] = (counts[d.node] ?? 0) + 1
  }
  return counts
}

describe(
  'pool-scheduler burst placement (real process, ssh-shim probes)',
  { concurrency: true },
  () => {
    it('6 simultaneous coding-worker picks over 3 equal nodes spread 2/2/2', async () => {
      const { env, ledger } = fixture({
        'box-a': { load: 4 },
        'box-b': { load: 4 },
        'box-c': { load: 4 },
      })
      const counts = await burst(6, 'coding-worker', env)
      assert.deepEqual(
        NODES.map(n => counts[n] ?? 0),
        [2, 2, 2],
      )
      assert.equal(JSON.parse(readFileSync(ledger, 'utf8')).leases.length, 6)
    })

    it('a burst never piles onto the node that starts more than a near-tie band ahead', async () => {
      // box-a: (27.2 - 2) / 27.2 = 93% CPU headroom; box-b/c: (27.2 - 6) / 27.2 = 78%. Without the lease spread
      // each I/O-bound Claude lease costs box-a only ~1.8%, so all 6 picks landed on box-a.
      const { env } = fixture({ 'box-a': { load: 2 }, 'box-b': { load: 6 }, 'box-c': { load: 6 } })
      const counts = await burst(6, 'coding-worker', env)
      for (const n of NODES)
        assert.ok((counts[n] ?? 0) >= 1, `${n} got no job: ${JSON.stringify(counts)}`)
      assert.ok((counts['box-a'] ?? 0) <= 3, `box-a stampeded: ${JSON.stringify(counts)}`)
    })

    it('an active arena-race node ranks below an idle sibling for coding-worker, not for tsc', async () => {
      const { env } = fixture({ 'box-a': { load: 2, bench: 1 }, 'box-b': { load: 4 } })
      const status = await runScheduler(['status', '--json'], env)
      assert.equal(status.code, 0, status.stderr)
      const nodes = JSON.parse(status.stdout).nodes
      assert.deepEqual(
        nodes.map((n: { benchmarkProcs: number }) => n.benchmarkProcs),
        [1, 0],
      )
      const coding = await runScheduler(
        ['pick', '--job', 'coding-worker', '--json', '--dry-run'],
        env,
      )
      assert.equal(JSON.parse(coding.stdout).node, 'box-b', coding.stderr)
      // The reported headroom stays the real (unpenalized) headroom of the chosen node.
      assert.ok(JSON.parse(coding.stdout).effectiveFreeRatio > 0.8)
      const tsc = await runScheduler(['pick', '--job', 'tsc', '--json', '--dry-run'], env)
      assert.equal(JSON.parse(tsc.stdout).node, 'box-a', tsc.stderr)
    })

    it('expired and dead-PID leases are pruned and never count as in-flight load', async () => {
      const dead = spawnSync(process.execPath, ['-e', '0'])
      assert.equal(dead.status, 0)
      const now = Date.now()
      const heavy = { node: 'box-a', jobKind: 'merge-gate', cores: 26, ramGb: 50, containers: 0 }
      const leases = [
        {
          ...heavy,
          id: 'pl-expired',
          pid: process.pid,
          startedAt: now - 60_000,
          renewedAt: now - 60_000,
          ttlMs: 1000,
          expiresAt: now - 59_000,
        },
        {
          ...heavy,
          id: 'pl-dead-pid',
          pid: dead.pid,
          startedAt: now,
          renewedAt: now,
          ttlMs: 600_000,
          expiresAt: now + 600_000,
        },
      ]
      const { env, ledger } = fixture({ 'box-a': { load: 2 }, 'box-b': { load: 6 } }, leases)
      const pick = await runScheduler(['pick', '--job', 'tsc', '--json'], env)
      assert.equal(pick.code, 0, pick.stderr)
      assert.equal(JSON.parse(pick.stdout).node, 'box-a', 'stale leases must not reserve box-a')
      const left = JSON.parse(readFileSync(ledger, 'utf8')).leases.map((l: { id: string }) => l.id)
      assert.deepEqual(left, [JSON.parse(pick.stdout).leaseId])
    })
  },
)

describe('benchmark process census', () => {
  const PS = [
    '1608914 S 923 timeout --kill-after=30 1260 node scripts/arena-race.ts --local',
    '1608914 Sl 923 node scripts/arena-race.ts --local --apps x', // same group as the timeout wrapper
    '2222 S 5 npx tsx scripts/experiment-smoke.ts --seed 3',
    '3333 Z 1 node scripts/arena-race.ts', // zombie
    '4444 S 1 sh -c node scripts/arena-race.ts', // inline payload: opaque
    '5555 S 1 node --test tests/arena-race.test.ts',
    '6666 S 1 vim scripts/arena-race.ts',
    '7777 S 1 env FOO=1 node --import tsx scripts/arena-race.mjs',
    '8888 S 1 sh -c KOVO_POOL_PROBE=1; node scripts/arena-race.ts',
  ].join('\n')

  it('counts benchmark groups by program operand; the remote awk matches the JS census', () => {
    assert.equal(countBenchmarkProcesses(PS), 3)
    const awk = spawnSync('awk', [REMOTE_BENCH_PROC_AWK], { input: PS, encoding: 'utf8' })
    assert.equal(awk.status, 0, awk.stderr)
    assert.equal(awk.stdout.trim(), '3')
  })
})

describe('remote capability policy (real process): codex local-only, kvm = /dev/kvm R/W + qemu', () => {
  it('a remote node never advertises codex; kvm follows the probe field; the shipped probe checks R/W + qemu', async () => {
    const { env, probeLog } = fixture({
      'box-a': { load: 2, kvm: 1, codex: 1 },
      'box-b': { load: 2, kvm: 0, codex: 0 },
    })
    const status = await runScheduler(['status', '--json'], env)
    assert.equal(status.code, 0, status.stderr)
    const nodes = JSON.parse(status.stdout).nodes as { hasKvm: boolean; hasCodex?: boolean }[]
    assert.deepEqual(
      nodes.map(n => [n.hasKvm, n.hasCodex === true]),
      [
        [true, false],
        [false, false],
      ],
    )
    const script = readFileSync(probeLog, 'utf8')
    assert.ok(
      script.includes(REMOTE_KVM_PROBE_SH),
      'the remote probe ships the kvm R/W + qemu fragment',
    )
    assert.doesNotMatch(script, /command -v codex/, 'no remote codex probe (CODEX-LOCAL-ONLY)')
    const codex = await runScheduler(
      ['pick', '--job', 'coding-worker', '--json', '--dry-run', '--require-cap', 'codex'],
      env,
    )
    assert.equal(codex.code, 3, codex.stderr)
    const d = JSON.parse(codex.stdout)
    assert.equal(d.reason, 'no_eligible_node')
    assert.deepEqual(
      d.rejected.map((r: { reason: string }) => r.reason),
      ['requires_codex', 'requires_codex'],
    )
    const kvm = await runScheduler(['pick', '--job', 'kvm-cert', '--json', '--dry-run'], env)
    assert.equal(kvm.code, 0, kvm.stderr)
    assert.equal(JSON.parse(kvm.stdout).node, 'box-a')
  })

  it('kvm needs BOTH /dev/kvm R/W and qemu-system-x86_64 on PATH; the sh fragment matches the JS probe', () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-kvm-probe-')))
    roots.push(dir)
    const withQemu = join(dir, 'qemu-bin')
    const empty = join(dir, 'empty-bin')
    mkdirSync(withQemu)
    mkdirSync(empty)
    writeFileSync(join(withQemu, 'qemu-system-x86_64'), '#!/bin/sh\n')
    chmodSync(join(withQemu, 'qemu-system-x86_64'), 0o755)
    const yes = () => true
    const no = () => false
    assert.equal(localKvmAvailable({ PATH: withQemu }, { rw: yes }), true)
    assert.equal(localKvmAvailable({ PATH: withQemu }, { rw: no }), false, 'root-only /dev/kvm')
    assert.equal(localKvmAvailable({ PATH: empty }, { rw: yes }), false, 'no qemu')
    for (const PATH of [withQemu, empty]) {
      const sh = spawnSync('/bin/sh', ['-c', `${REMOTE_KVM_PROBE_SH}; echo $k`], {
        env: { PATH },
        encoding: 'utf8',
      })
      assert.equal(sh.status, 0, sh.stderr)
      assert.equal(sh.stdout.trim(), localKvmAvailable({ PATH }) ? '1' : '0', `parity on ${PATH}`)
    }
  })

  it('the file-level KOVO_STATE_DIR keeps pool events out of ~/.config/kovo', () => {
    assert.equal(process.env.KOVO_STATE_DIR, STATE_ROOT)
    assert.ok(STATE_ROOT.startsWith(realpathSync(tmpdir())))
  })
})
