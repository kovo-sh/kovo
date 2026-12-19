/**
 * Runtime smoke placement gate (`INFRA-GUARD: a`): fleet placement (`reserveSlot`) admits a container-runtime node
 * only with a valid passing one-container smoke recorded for its current registry `sandboxRuntime` + worker image.
 * Covers the ledger (record / read / invalidate, corrupt -> fail closed), `runtimeSmokeRefusals` (unverified /
 * failed / stale), `reserveSlot` end to end (all refused -> `refuse`; mixed fleet -> only the verified node), and
 * `kovo-runtime-smoke.mts --record` / `--invalidate` as a real process behind an `ssh` PATH shim (no daemon).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { SandboxRuntime } from '../scripts/lib/pool-registry.mts'
import type { RuntimeSmokeResult } from '../scripts/lib/runtime-container-smoke.mts'
import {
  invalidateRuntimeSmoke,
  readRuntimeSmokeRecords,
  recordRuntimeSmokeResult,
  runtimeSmokeRecordsPath,
  runtimeSmokeRefusals,
  smokeWorkerImage,
} from '../scripts/lib/runtime-smoke-gate.mts'

type Mod = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ROOT = mkdtempSync(join(tmpdir(), 'kovo-runtime-smoke-gate-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
let seq = 0
const fresh = (): string => {
  const d = join(ROOT, `case-${++seq}`)
  spawnSync('mkdir', ['-p', d])
  return d
}
const place: Mod = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/warm-farm-placement.mjs')).href
)

const IMAGE = 'kovo-worker:v4'
const ROOTLESS = 'podman_rootless_delegated' as const
const pass: RuntimeSmokeResult = { ok: true, runtime: 'podman', image: IMAGE, elapsedMs: 900 }
const registry: { name: string; sandboxRuntime: SandboxRuntime }[] = [
  { name: 'node-a', sandboxRuntime: ROOTLESS },
  { name: 'node-b', sandboxRuntime: ROOTLESS },
]
const record = (path: string, node: string, result: RuntimeSmokeResult = pass) =>
  recordRuntimeSmokeResult({ node, sandboxRuntime: ROOTLESS, result, recordedAt: 1 }, path)
const refusals = (path: string, reg = registry, image = IMAGE) =>
  runtimeSmokeRefusals(['node-a'], reg, readRuntimeSmokeRecords(path), image)

describe('runtime smoke ledger + refusals', () => {
  test('a node with no smoke record is refused runtime_smoke_unverified with remediation', () => {
    const path = join(fresh(), 'runtime-smoke-records.json')
    const [r] = refusals(path)
    assert.equal(r?.reason, 'runtime_smoke_unverified')
    assert.equal(r?.sandboxRuntime, ROOTLESS)
    assert.ok(r?.remediation.includes('kovo-runtime-smoke.mts --host node-a --record'))
  })

  test('a failed smoke record is refused runtime_smoke_failed (its reason surfaced)', () => {
    const path = join(fresh(), 'runtime-smoke-records.json')
    record(path, 'node-a', { ...pass, ok: false, reason: 'WORKER_IMAGE_MISSING: x' })
    const [r] = refusals(path)
    assert.equal(r?.reason, 'runtime_smoke_failed')
    assert.equal(r?.detail, 'WORKER_IMAGE_MISSING: x')
  })

  test('a matching passing record (runtime + image) admits the node; the write is atomic', () => {
    const dir = fresh()
    const path = join(dir, 'runtime-smoke-records.json')
    record(path, 'node-a')
    assert.deepEqual(refusals(path), [])
    assert.deepEqual(
      readdirSync(dir).filter(f => f.endsWith('.tmp')),
      [],
      'no temp file left behind',
    )
  })

  test('a changed sandboxRuntime, worker image, or engine makes the record stale', () => {
    const path = join(fresh(), 'runtime-smoke-records.json')
    record(path, 'node-a')
    const rootful = [{ name: 'node-a', sandboxRuntime: 'docker_rootful' as const }]
    assert.equal(refusals(path, rootful)[0]?.reason, 'runtime_smoke_stale')
    assert.equal(refusals(path, registry, 'kovo-worker:v5')[0]?.reason, 'runtime_smoke_stale')
    record(path, 'node-a', { ...pass, runtime: 'docker' })
    assert.equal(refusals(path)[0]?.reason, 'runtime_smoke_stale')
  })

  test('invalidateRuntimeSmoke (dead-shell settlement) refuses until a fresh smoke is recorded', () => {
    const path = join(fresh(), 'runtime-smoke-records.json')
    record(path, 'node-a')
    assert.equal(invalidateRuntimeSmoke('node-a', 'infra_dead_shell', path, 5), true)
    const [r] = refusals(path)
    assert.equal(r?.reason, 'runtime_smoke_stale')
    assert.match(r?.detail ?? '', /infra_dead_shell/)
    assert.equal(invalidateRuntimeSmoke('node-x', 'sandbox_unavailable', path), false)
    record(path, 'node-a')
    assert.deepEqual(refusals(path), [])
  })

  test('a corrupt or unreadable ledger fails closed for every node; writers refuse to clobber it', () => {
    const dir = fresh()
    const path = join(dir, 'runtime-smoke-records.json')
    writeFileSync(path, '{not json')
    const ledger = readRuntimeSmokeRecords(path)
    assert.equal(ledger.kind, 'unreadable')
    const all = runtimeSmokeRefusals(['node-a', 'node-b'], registry, ledger, IMAGE)
    assert.deepEqual(
      all.map(r => r.reason),
      ['runtime_smoke_unverified', 'runtime_smoke_unverified'],
    )
    assert.throws(() => record(path, 'node-a'), /not JSON/)
    writeFileSync(
      path,
      JSON.stringify({ schema: 'runtime-smoke-records/v1', nodes: { 'node-a': {} } }),
    )
    assert.equal(readRuntimeSmokeRecords(path).kind, 'unreadable')
    assert.equal(readRuntimeSmokeRecords(dir).kind, 'unreadable', 'a directory is unreadable')
  })
})

const probed = (name: string) => ({
  name,
  host: name,
  online: true,
  load1: 0,
  load5: 0,
  nproc: 32,
  memTotalKb: 256 * 1024 * 1024,
  memAvailKb: 240 * 1024 * 1024,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: null,
  diskAvailGb: 500,
  activeContainers: 0,
})

function fleet() {
  const dir = fresh()
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_STATE_DIR: dir, KOVO_POOL_EVENTS_OFF: '1' }
  delete env.KOVO_WORKER_IMAGE
  const spec = {
    nodes: ['node-a', 'node-b'],
    jobKind: 'warm-farm',
    ramGb: 8,
    state: { nodes: [probed('node-a'), probed('node-b')] },
    topology: { schema: 'warm-farm-topology/v1', nodes: {} },
    registry,
    leaseOpts: { path: join(dir, 'pool-leases.json'), env },
  }
  return { path: runtimeSmokeRecordsPath(env), spec, image: smokeWorkerImage(env) }
}

describe('reserveSlot runtime smoke gate (end to end)', () => {
  test('every candidate lacking a passing smoke -> refuse (acquisition stops polling)', async () => {
    const { path, spec } = fleet()
    record(path, 'node-b', { ...pass, ok: false, reason: 'CONTAINER_RUN_FAILED: x' })
    const { decision, lease } = place.reserveSlot(spec)
    assert.equal(decision.action, 'refuse')
    assert.equal(lease, null)
    assert.deepEqual(
      decision.rejected.map((r: Mod) => [r.node, r.reason]),
      [
        ['node-a', 'runtime_smoke_unverified'],
        ['node-b', 'runtime_smoke_failed'],
      ],
    )
    assert.ok(decision.rejected.every((r: Mod) => r.remediation.includes('--record')))
    const slot = await place.acquireSlot({ ...spec, probe: async () => spec.state, waitMs: 60_000 })
    assert.equal(slot.node, null, 'refuse never polls to the deadline')
  })

  test('a mixed fleet admits only the smoke-verified node', () => {
    const { path, spec, image } = fleet()
    record(path, 'node-b', { ...pass, image })
    const { decision } = place.reserveSlot(spec)
    assert.equal(decision.action, 'place')
    assert.equal(decision.node, 'node-b')
    assert.deepEqual(
      decision.rejected.filter((r: Mod) => r.node === 'node-a').map((r: Mod) => r.reason),
      ['runtime_smoke_unverified'],
    )
  })
})

/** `ssh <opts> <node> <cmd>` shim: prints the fake node's smoke verdict ($FAKE_SMOKE_VERDICT), exits $FAKE_SMOKE_RC. */
const SSH_SHIM = `#!/usr/bin/env bash
printf '%s\\n' "$FAKE_SMOKE_VERDICT"
exit "\${FAKE_SMOKE_RC:-0}"
`

function cli(args: string[], extra: Record<string, string> = {}) {
  const bin = fresh()
  writeFileSync(join(bin, 'ssh'), SSH_SHIM)
  chmodSync(join(bin, 'ssh'), 0o755)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: [bin, dirname(process.execPath), process.env.PATH ?? ''].join(delimiter),
    KOVO_STATE_DIR: bin,
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [{ name: 'node-a', host: 'node-a.lan', sandboxRuntime: ROOTLESS }],
    }),
    ...extra,
  }
  delete env.KOVO_WORKER_IMAGE
  return spawnSync(process.execPath, [join(REPO_ROOT, 'scripts/kovo-runtime-smoke.mts'), ...args], {
    cwd: REPO_ROOT,
    env,
    encoding: 'utf8',
    timeout: 10_000,
  })
}

describe('kovo-runtime-smoke --record / --invalidate (real process)', () => {
  test('--record stores a pass under the registry node behind the ssh host; JSON + exit unchanged', () => {
    const path = join(fresh(), 'runtime-smoke-records.json')
    const verdict = JSON.stringify(pass)
    const args = ['--host', 'node-a.lan', '--record', '--smoke-records', path, '--json']
    const r = cli(args, { FAKE_SMOKE_VERDICT: verdict })
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(JSON.parse(r.stdout.trim()), pass)
    assert.match(r.stderr, /RECORDED node=node-a ok=true/)
    const ledger = readRuntimeSmokeRecords(path)
    assert.equal(ledger.kind, 'ok')
    assert.equal(ledger.kind === 'ok' && ledger.records['node-a']?.sandboxRuntime, ROOTLESS)
    assert.deepEqual(refusals(path), [])
    assert.deepEqual(
      readdirSync(dirname(path)).filter(f => f.endsWith('.tmp')),
      [],
    )

    const inv = cli([
      '--invalidate',
      'sandbox_dead_shell_mid_run',
      '--node',
      'node-a',
      '--smoke-records',
      path,
    ])
    assert.equal(inv.status, 0, inv.stderr)
    assert.match(inv.stderr, /INVALIDATED node=node-a reason=sandbox_dead_shell_mid_run/)
    assert.equal(refusals(path)[0]?.reason, 'runtime_smoke_stale')
  })

  test('--record stores a failed smoke too (exit 1); a failed remote run records a failure', () => {
    const path = join(fresh(), 'runtime-smoke-records.json')
    const failed = JSON.stringify({ ...pass, ok: false, reason: 'WORKER_IMAGE_MISSING: gone' })
    const args = ['--host', 'node-a', '--record', '--smoke-records', path, '--json']
    const r = cli(args, { FAKE_SMOKE_VERDICT: failed, FAKE_SMOKE_RC: '1' })
    assert.equal(r.status, 1, r.stderr)
    assert.equal(refusals(path)[0]?.reason, 'runtime_smoke_failed')
    const dead = cli(args, { FAKE_SMOKE_VERDICT: 'garbage', FAKE_SMOKE_RC: '255' })
    assert.equal(dead.status, 1)
    assert.match(refusals(path)[0]?.detail ?? '', /^REMOTE_SMOKE_UNAVAILABLE/)
  })

  test('--node without --record, and --invalidate without --node, are usage errors', () => {
    assert.equal(cli(['--node', 'node-a']).status, 2)
    const r = cli(['--invalidate', 'infra_dead_shell'])
    assert.equal(r.status, 2)
    assert.match(r.stderr, /--invalidate requires --node/)
    assert.equal(cli(['--invalidate', 'bogus', '--node', 'node-a']).status, 2)
    assert.equal(existsSync(join(ROOT, 'case-1', 'runtime-smoke-records.json')), false)
  })
})
