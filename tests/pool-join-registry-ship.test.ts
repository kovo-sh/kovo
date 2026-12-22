/**
 * Every headless pool node holds ITS OWN registry entry (`{ "nodes": [entry] }`, mode 0600) at the node's
 * `~/.config/kovo/compute-pool.json`, so `nodeRole()` there resolves `headless` (6 GiB reserve, 85% CPU) instead of
 * failing closed as `unknown` (a node the DEFAULT_POOL fallback does not list, e.g. `test-worker-9`).
 *
 * Real processes over a loopback boundary: an `ssh` shim (`KOVO_SSH_BIN`) runs each remote script with bash under a
 * separate fake remote `$HOME`, exactly as the node's login shell would. No network, no Docker.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { after, describe, it } from 'node:test'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
// Script modules load by URL, as tests/worker-memcap-host-shape.test.ts does: the scripts run as real processes below.
const { loadPoolConfig } = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-registry.mts')).href
)
const memcap = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'worker-memcap.mjs')).href
)
const { RESERVES } = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-profiles.mjs')).href
)
const POOL_JOIN = join(REPO_ROOT, 'scripts', 'pool-join.sh')
const POOL_SYNC = join(REPO_ROOT, 'scripts', 'kovo-pool-sync.mjs')
const NODE_REGISTRY_CLI = join(REPO_ROOT, 'scripts', 'lib', 'pool-node-registry.mts')
const NODE = 'test-worker-9'
const GIB = 1024 ** 3

const root = mkdtempSync(join(tmpdir(), 'kovo-registry-ship-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** ssh shim: options up to `--`, then the host, then the remote command (run by bash under REMOTE_HOME). */
const SSH_SHIM = `#!/usr/bin/env bash
while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done
shift; shift # -- host
[[ $# -eq 0 ]] && exit 0 # ControlMaster -O exit
printf '%s\\n' "$*" >>"$SSH_LOG"
exec env HOME="$REMOTE_HOME" PATH="$STUB_BIN:$PATH" bash -c "$*"
`

function sandbox(label: string) {
  const dir = join(root, label)
  const bin = join(dir, 'bin')
  const stubBin = join(dir, 'stub-bin')
  const remoteHome = join(dir, 'remote-home')
  for (const d of [bin, stubBin, remoteHome]) mkdirSync(d, { recursive: true })
  writeFileSync(join(bin, 'ssh'), SSH_SHIM)
  writeFileSync(join(stubBin, 'docker'), '#!/bin/sh\nexit 1\n') // the fake node has no docker daemon
  for (const f of [join(bin, 'ssh'), join(stubBin, 'docker')]) chmodSync(f, 0o755)
  const env = hermeticHostEnv(dir, {
    KOVO_SSH_BIN: join(bin, 'ssh'),
    REMOTE_HOME: remoteHome,
    STUB_BIN: stubBin,
    SSH_LOG: join(dir, 'ssh.log'),
  })
  const remoteRegistry = join(remoteHome, '.config', 'kovo', 'compute-pool.json')
  return { dir, env, remoteHome, remoteRegistry }
}

function run(cmd: string, args: string[], env: Record<string, string>, input?: string) {
  const r = spawnSync(cmd, args, { cwd: REPO_ROOT, env, input, encoding: 'utf8', timeout: 60_000 })
  return { code: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' }
}

function assertOwnHeadlessRegistry(remoteRegistry: string, remoteHome: string) {
  assert.equal(statSync(remoteRegistry).mode & 0o777, 0o600)
  const doc = JSON.parse(readFileSync(remoteRegistry, 'utf8'))
  assert.deepEqual(
    doc.nodes.map((n: { name: string }) => n.name),
    [NODE],
    'only the node itself, never siblings or `local`',
  )
  assert.equal(doc.nodes[0].interactive, false)
  // On the node: the live registry read nodeRole() falls back to, from that node's own $HOME.
  const env = { HOME: remoteHome, KOVO_POOL_NODE: NODE }
  const registry = loadPoolConfig({ env })
  assert.equal(memcap.nodeRole(env, registry), 'headless')
  const caps = memcap.proportionalSliceCaps('headless', { totalMemBytes: 64 * GIB, cpuCount: 20 })
  assert.equal(caps.kind, 'proportional')
  assert.equal(caps.budgetBytes, (64 - RESERVES.headless.ramGb) * GIB, '6 GiB headless RAM reserve')
  assert.equal(RESERVES.headless.ramGb, 6)
  assert.equal(caps.cpuQuotaPercent, 20 * 85, '85% CPU quota')
}

describe('pool-join ships the node its own single-entry registry', () => {
  it('dry-run plans the single-entry doc; the live step writes it 0600 and nodeRole -> headless', () => {
    const sb = sandbox('join')
    const poolConfig = join(sb.dir, 'coordinator', 'compute-pool.json')
    mkdirSync(join(sb.dir, 'coordinator'), { recursive: true })
    const coordinator = {
      nodes: [
        { name: 'local', interactive: true },
        { name: 'test-worker-8', host: 'test-worker-8', interactive: false },
      ],
    }
    writeFileSync(poolConfig, `${JSON.stringify(coordinator)}\n`)
    const plan = run(
      'bash',
      [
        POOL_JOIN,
        NODE,
        '--dry-run',
        '--pool-config',
        poolConfig,
        '--foundry-dir',
        join(sb.dir, 'none'),
      ],
      sb.env,
    )
    assert.equal(plan.code, 0, plan.stderr)
    assert.match(plan.stdout, /ship test-worker-9:~\/\.config\/kovo\/compute-pool\.json/)
    const line = plan.stdout.split('\n').find(l => l.startsWith('pool-join: NODE_REGISTRY plan '))
    assert.ok(line, plan.stdout)
    assert.match(line, / path=~\/\.config\/kovo\/compute-pool\.json mode=0600 /)
    const doc = JSON.parse(/ doc=(\{.*\}) [0-9a-f]{64}$/.exec(line)![1]!)
    assert.deepEqual(doc, {
      nodes: [{ name: NODE, host: NODE, interactive: false, layout: doc.nodes[0].layout }],
    })
    assert.equal(
      readFileSync(poolConfig, 'utf8'),
      `${JSON.stringify(coordinator)}\n`,
      'dry-run writes nothing',
    )
    assert.throws(() => statSync(sb.remoteRegistry), /ENOENT/, 'dry-run never touches the node')

    // Step 6 live: the register JSON from the ENTRY line -> the CLI's remote step -> ssh, as remote_step sends it.
    const regJson = plan.stdout
      .split('\n')
      .find(l => l.startsWith('pool-join: ENTRY '))!
      .slice(17)
    const script = run(process.execPath, [NODE_REGISTRY_CLI, 'script', regJson], sb.env)
    assert.equal(script.code, 0, script.stderr)
    const quoted = `'${script.stdout.replace(/'/g, "'\\''")}'`
    const ship = run(
      sb.env.KOVO_SSH_BIN!,
      ['-o', 'BatchMode=yes', '--', NODE, `bash -c ${quoted}`],
      sb.env,
    )
    assert.equal(ship.code, 0, ship.stderr)
    assert.match(ship.stdout, /^NODE_REGISTRY=[0-9a-f]{64} 600$/m)
    assertOwnHeadlessRegistry(sb.remoteRegistry, sb.remoteHome)

    // pool-join.sh wires exactly this step after the coordinator upsert.
    const src = readFileSync(POOL_JOIN, 'utf8')
    const step6 = src.slice(src.indexOf('\n# 6. register\n'), src.indexOf('\n# 7. warm-farm'))
    assert.match(step6, /own_registry script/)
    assert.match(step6, /remote_step registry-ship "\$OWN_REGISTRY_SH"/)
  })
})

describe('kovo-pool-sync keeps each registered node on its own entry', () => {
  it('ships only test-worker-9 its entry (0600), then reports converged; never sibling nodes', () => {
    const sb = sandbox('sync')
    const repo = join(sb.dir, 'guardian')
    mkdirSync(repo)
    for (const args of [
      ['init', '-q', '-b', 'main'],
      ['commit', '-q', '--allow-empty', '-m', 'seed'],
    ])
      assert.equal(run('git', ['-C', repo, ...args], sb.env).code, 0)
    const registry = {
      nodes: [
        { name: 'local', interactive: true },
        { name: 'test-worker-8', host: 'test-worker-8', interactive: false },
        { name: NODE, host: NODE, interactive: false },
      ],
    }
    const env = { ...sb.env, KOVO_SYNC_REPO: repo, KOVO_COMPUTE_POOL: JSON.stringify(registry) }
    const sync = run(process.execPath, [POOL_SYNC, '--nodes', NODE, '--json'], env)
    const res = JSON.parse(sync.stdout)
    assert.equal(res.nodes.length, 1, sync.stderr)
    assert.deepEqual(res.nodes[0].nodeRegistry, { state: 'synced', detail: 'missing' })
    assertOwnHeadlessRegistry(sb.remoteRegistry, sb.remoteHome)
    assert.doesNotMatch(readFileSync(sb.remoteRegistry, 'utf8'), /test-worker-8|"local"/)

    const check = run(process.execPath, [POOL_SYNC, '--nodes', NODE, '--json', '--check'], env)
    assert.deepEqual(JSON.parse(check.stdout).nodes[0].nodeRegistry, { state: 'ok', detail: null })
  })

  it('a node absent from the registry gets no registry file (skip), never a guessed entry', () => {
    const sb = sandbox('sync-unregistered')
    const repo = join(sb.dir, 'guardian')
    mkdirSync(repo)
    for (const args of [
      ['init', '-q', '-b', 'main'],
      ['commit', '-q', '--allow-empty', '-m', 'seed'],
    ])
      assert.equal(run('git', ['-C', repo, ...args], sb.env).code, 0)
    const registry = {
      nodes: [{ name: 'test-worker-8', host: 'test-worker-8', interactive: false }],
    }
    const env = { ...sb.env, KOVO_SYNC_REPO: repo, KOVO_COMPUTE_POOL: JSON.stringify(registry) }
    const sync = run(process.execPath, [POOL_SYNC, '--nodes', NODE, '--json'], env)
    assert.deepEqual(JSON.parse(sync.stdout).nodes[0].nodeRegistry, {
      state: 'skip',
      detail: 'not_provisioned',
    })
    assert.throws(() => statSync(sb.remoteRegistry), /ENOENT/)
  })
})
