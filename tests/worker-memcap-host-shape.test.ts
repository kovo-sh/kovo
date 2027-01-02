/**
 * A pinned or misrouted caller never shrinks a node's whole `kovo.slice` (scripts/lib/worker-memcap.mjs).
 *
 * Root cause (kovo-worker-4, 2026-12-22 01:00:17Z, `kovo.slice` CPUQuota 2040% -> 120%): a worker gate ran
 * `worker-memcap.mjs gate-slice-argv`, which re-derived the parent caps from (a) `os.availableParallelism()`, which
 * honours the caller's CPU affinity AND its cgroup `cpu.max` (a gate inside a 2xx% quota reads a 24-CPU host as 2), and
 * (b) role `local` because the node's own registry (the DEFAULT_POOL fallback) does not list `kovo-worker-4`. Now the
 * host shape is the host's online CPUs and an unknown node fails closed, leaving every slice as it is.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { cpus, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MEMCAP = join(REPO_ROOT, 'scripts', 'lib', 'worker-memcap.mjs')
const memcap = await import(pathToFileURL(MEMCAP).href)

const GIB = 1024 ** 3
/** The incident host: 24 online CPUs, 91 GiB. */
const HOST_24 = { totalMemBytes: 91 * GIB, cpuCount: 24 }
const REGISTRY = [
  { name: 'local', interactive: true },
  { name: 'kovo-worker-1', host: 'kovo-worker-1', interactive: false },
]
const UNKNOWN_ENV = { KOVO_POOL_NODE: 'kovo-worker-4' }

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function recorder() {
  const calls: string[][] = []
  const run = (cmd: string, args: string[]) => {
    calls.push([cmd, ...args])
    return { status: 0, stdout: '', stderr: '' }
  }
  return { calls, run }
}
const setProps = (calls: string[][]) =>
  calls.filter(c => c[0] === 'systemctl' && c.includes('set-property'))

describe('worker-memcap host shape + role fail closed', () => {
  it('host shape is the online CPU count, never the caller-constrained availableParallelism', () => {
    assert.equal(memcap.readHostShape().cpuCount, cpus().length)
  })

  it('an unknown or unset node name is never the desktop role', () => {
    assert.equal(memcap.nodeRole(UNKNOWN_ENV, REGISTRY), 'unknown')
    assert.equal(memcap.nodeRole({}, REGISTRY), 'unknown')
    assert.equal(memcap.nodeRole({ KOVO_POOL_NODE: 'kovo-worker-1' }, REGISTRY), 'headless')
  })

  it('a misrouted gate on a 24-CPU host never lowers kovo.slice CPUQuota or MemoryMax', () => {
    const { calls, run } = recorder()
    const lines: string[] = []
    const r = memcap.resolveGateSlice({
      env: UNKNOWN_ENV,
      run,
      platform: 'linux',
      registry: REGISTRY,
      host: HOST_24,
      readFile: (p: string) => {
        if (p.endsWith('cgroup.subtree_control')) return 'cpu memory'
        throw Object.assign(new Error(`ENOENT ${p}`), { code: 'ENOENT' })
      },
    })
    assert.equal(r.ok, true)
    assert.equal(r.role, 'unknown')
    assert.deepEqual(r.argv, ['--slice=kovo-gates.slice'])
    assert.deepEqual(setProps(calls), [])
    const direct = memcap.applySliceCaps('gates', 'unknown', {
      run,
      host: HOST_24,
      log: (l: string) => lines.push(l),
    })
    assert.equal(direct.ok, false)
    assert.match(direct.reason, /^role-unknown:/)
    assert.match(lines.join('\n'), /slice_caps_failed .*"role":"unknown"/)
    assert.deepEqual(setProps(calls), [])
  })
})

describe('coding jobs get the cores their node has now', () => {
  /** What one session start writes to the workers slice when systemd reports `quota` for it. */
  function sessionStart(
    quota: string,
    env: Record<string, string> = { KOVO_POOL_NODE: 'kovo-worker-1' },
  ) {
    const { calls, run } = recorder()
    const config = memcap.resolveMemCapConfig({}, env, { registry: REGISTRY, host: HOST_24 })
    memcap.probeSystemdScope({
      config,
      platform: 'linux',
      readDelegation: () => memcap.readUserSliceDelegation({ readFile: () => 'cpu memory' }),
      run: (cmd: string, args: string[]) => {
        if (!args.includes('show')) return run(cmd, args)
        return {
          status: 0,
          stdout: `MemoryMax=68719476736\nCPUQuotaPerSecUSec=${quota}\n`,
          stderr: '',
        }
      },
    })
    const workers = setProps(calls).filter(c => c.includes('kovo-workers.slice'))
    return workers.flatMap(c => c.filter(a => /^(CPUQuota|MemoryMax)=/.test(a)))
  }

  it('replaces a quota from an older role or reserve, and one that was never set', () => {
    for (const quota of ['14.400000s', '1min 4s', '500ms', 'infinity'])
      assert.deepEqual(sessionStart(quota), ['CPUQuota=2039%'], quota)
  })

  it('writes nothing when the quota is right, unreadable, or the node is unknown', () => {
    for (const quota of ['20.390000s', '', 'soon']) assert.deepEqual(sessionStart(quota), [], quota)
    assert.deepEqual(sessionStart('14.400000s', UNKNOWN_ENV), [])
  })
})

/** Real `gate-slice-argv` process with fake `systemctl` / `systemd-run` on PATH logging every argv. */
function runGateSliceCli(node: string, { pin }: { pin: string | null }) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-memcap-shape-'))
  roots.push(root)
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const log = join(root, 'calls.log')
  for (const name of ['systemctl', 'systemd-run']) {
    const shim = join(bin, name)
    writeFileSync(shim, `#!/bin/sh\necho "${name} $*" >> "${log}"\nexit 0\n`)
    chmodSync(shim, 0o755)
  }
  const uid = process.getuid?.() ?? 0
  const manager = join(root, 'cgroup', 'user.slice', `user-${uid}.slice`, `user@${uid}.service`)
  mkdirSync(manager, { recursive: true })
  writeFileSync(join(manager, 'cgroup.subtree_control'), 'cpu memory\n')
  const env = hermeticHostEnv(root, {
    PATH: `${bin}:${process.env.PATH ?? ''}`,
    KOVO_POOL_NODE: node,
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: REGISTRY }),
    KOVO_CGROUP_ROOT: join(root, 'cgroup'),
  })
  const [cmd, args] = pin
    ? ['taskset', ['-c', pin, process.execPath, MEMCAP]]
    : [process.execPath, [MEMCAP]]
  const r = spawnSync(cmd, [...args, 'gate-slice-argv'], { env, encoding: 'utf8', timeout: 20_000 })
  let calls: string[] = []
  try {
    calls = readFileSync(log, 'utf8').trim().split('\n').filter(Boolean)
  } catch {
    calls = []
  }
  return { r, calls }
}

const hasTaskset = spawnSync('taskset', ['-c', '0', 'true']).status === 0

describe('gate-slice-argv CLI (real process, PATH shims)', () => {
  it('an unknown node name sets no slice property and still places the gate in kovo-gates.slice', () => {
    const { r, calls } = runGateSliceCli('kovo-worker-4', { pin: null })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), '--slice=kovo-gates.slice')
    assert.match(r.stderr, /slice_caps_failed .*role-unknown/)
    assert.deepEqual(
      calls.filter(c => c.includes('set-property')),
      [],
    )
  })

  it(
    'a caller pinned to 2 CPUs sizes kovo.slice from every online CPU',
    { skip: !hasTaskset || cpus().length <= 2 },
    () => {
      const { r, calls } = runGateSliceCli('kovo-worker-1', { pin: '0-1' })
      assert.equal(r.status, 0, r.stderr)
      const kovo = calls.find(c => c.includes('set-property --runtime kovo.slice '))
      assert.ok(kovo, calls.join('\n'))
      const quota = Math.floor(cpus().length * (1 - 0.15) * 100)
      assert.match(kovo, new RegExp(` CPUQuota=${quota}% `))
    },
  )
})
