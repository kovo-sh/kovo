/**
 * reap-stale-leases: fail-closed dead-worker registry reaper. Pure plan cases inject `isLocalPidAlive`;
 * the real-process cases spawn the CLI against a temp registry (own PID = alive, PID above pid_max = ESRCH).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  DEFAULT_REMOTE_STALE_MS,
  planStaleLeaseReap,
  reapStaleLeases,
} from '../scripts/lib/registry-reaper.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts/reap-stale-leases.mts')
const NOW = Date.parse('2026-12-12T12:00:00Z')
const HOST = 'coordinator-a'
const LIVE_PID = 4242
const DEAD_PID = 4343
const alive = (pid: number): boolean => pid === LIVE_PID
/** Above Linux pid_max (2^22): `kill(pid, 0)` is guaranteed ESRCH. */
const NEVER_PID = 2_147_483_646

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tempRegistry(doc: unknown): string {
  const root = mkdtempSync(join(tmpdir(), 'reap-stale-leases-'))
  roots.push(root)
  const path = join(root, 'worker-registry.json')
  writeFileSync(path, typeof doc === 'string' ? doc : `${JSON.stringify(doc, null, 2)}\n`, {
    mode: 0o644,
  })
  return path
}
const iso = (ms: number): string => new Date(ms).toISOString()
const row = (fields: Record<string, unknown>) => ({
  stream: 's',
  status: 'running',
  startedAt: iso(NOW - 60_000),
  updatedAt: iso(NOW - 60_000),
  ...fields,
})
const plan = (workers: Record<string, unknown>, extra: Record<string, unknown> = {}) =>
  planStaleLeaseReap({
    registry: { version: 1, ...extra, workers },
    isLocalPidAlive: alive,
    nowMs: NOW,
    remoteStaleMs: DEFAULT_REMOTE_STALE_MS,
    localHost: HOST,
  })
const reasonOf = (p: ReturnType<typeof plan>, key: string) =>
  p.decisions.find(d => d.key === key)?.reason

describe('planStaleLeaseReap', () => {
  it('preserves a live local PID even with a terminal status or an ancient timestamp', () => {
    const p = plan({
      live: row({ pid: LIVE_PID }),
      liveDone: row({
        pid: LIVE_PID,
        status: 'done',
        updatedAt: iso(NOW - 30 * DEFAULT_REMOTE_STALE_MS),
      }),
      liveSameHost: row({ pid: LIVE_PID, host: HOST }),
    })
    assert.deepEqual(p.reaped, [])
    assert.deepEqual(p.kept, ['live', 'liveDone', 'liveSameHost'])
    assert.equal(reasonOf(p, 'liveDone'), 'local_pid_alive')
  })

  it('reaps a dead local PID regardless of status or a fresh timestamp', () => {
    const p = plan({
      crashed: row({ pid: DEAD_PID, updatedAt: iso(NOW) }),
      live: row({ pid: LIVE_PID }),
    })
    assert.deepEqual(p.reaped, ['crashed'])
    assert.equal(reasonOf(p, 'crashed'), 'local_pid_dead')
    assert.deepEqual(Object.keys(p.next.workers), ['live'])
  })

  it('preserves a fresh non-terminal remote row and never probes its PID locally', () => {
    const probed: number[] = []
    const p = planStaleLeaseReap({
      registry: {
        workers: { remote: row({ pid: DEAD_PID, host: 'pool-b', updatedAt: iso(NOW - 1000) }) },
      },
      isLocalPidAlive: pid => (probed.push(pid), false),
      nowMs: NOW,
      remoteStaleMs: DEFAULT_REMOTE_STALE_MS,
      localHost: HOST,
    })
    assert.deepEqual(p.kept, ['remote'])
    assert.equal(reasonOf(p, 'remote'), 'remote_heartbeat_fresh')
    assert.deepEqual(probed, [])
  })

  it('reaps a stale remote row, but a recent heartbeatAt keeps an old-updatedAt row alive', () => {
    const old = iso(NOW - DEFAULT_REMOTE_STALE_MS - 1)
    const p = plan({
      stale: row({ host: 'pool-b', pid: 1, startedAt: old, updatedAt: old }),
      beating: row({
        host: 'pool-b',
        pid: 1,
        startedAt: old,
        updatedAt: old,
        heartbeatAt: iso(NOW - 5000),
      }),
      edge: row({
        host: 'pool-b',
        startedAt: iso(NOW - DEFAULT_REMOTE_STALE_MS),
        updatedAt: iso(NOW - DEFAULT_REMOTE_STALE_MS),
      }),
    })
    assert.deepEqual(p.reaped, ['stale'])
    assert.equal(reasonOf(p, 'stale'), 'remote_heartbeat_stale')
    assert.equal(reasonOf(p, 'beating'), 'remote_heartbeat_fresh')
    assert.equal(reasonOf(p, 'edge'), 'remote_heartbeat_fresh')
  })

  it('reaps terminal remote / PID-less rows and keeps unjudgeable or malformed rows (fail closed)', () => {
    const p = plan({
      merged: row({ host: 'pool-b', status: 'merged', updatedAt: iso(NOW) }),
      staleExit: row({ status: 'exited (stale pid)' }),
      noClock: { stream: 'x', status: 'running', host: 'pool-b' },
      garbage: 'not-a-row',
    })
    assert.deepEqual(p.reaped, ['merged', 'staleExit'])
    assert.equal(reasonOf(p, 'noClock'), 'unverifiable_heartbeat')
    assert.equal(reasonOf(p, 'garbage'), 'malformed_entry')
    assert.equal(p.next.workers.garbage, 'not-a-row')
  })

  it('throws on a registry without a workers map instead of planning a wipe', () => {
    assert.throws(() => plan(undefined as never), { code: 'EREGISTRYSHAPE' })
    assert.throws(
      () =>
        planStaleLeaseReap({
          registry: [],
          isLocalPidAlive: alive,
          nowMs: NOW,
          remoteStaleMs: DEFAULT_REMOTE_STALE_MS,
          localHost: HOST,
        }),
      { code: 'EREGISTRYSHAPE' },
    )
  })
})

describe('reapStaleLeases', () => {
  it('dry run never writes; apply rewrites atomically at mode 0600 preserving schema and live rows', () => {
    const doc = {
      version: 1,
      note: 'kept',
      workers: { live: row({ pid: LIVE_PID, extra: { n: 1 } }), dead: row({ pid: DEAD_PID }) },
    }
    const path = tempRegistry(doc)
    const before = readFileSync(path, 'utf8')
    const dry = reapStaleLeases({
      registryPath: path,
      apply: false,
      isLocalPidAlive: alive,
      nowMs: NOW,
    })
    assert.deepEqual(dry.reaped, ['dead'])
    assert.equal(dry.applied, false)
    assert.equal(readFileSync(path, 'utf8'), before)

    const res = reapStaleLeases({
      registryPath: path,
      apply: true,
      isLocalPidAlive: alive,
      nowMs: NOW,
    })
    assert.equal(res.applied, true)
    assert.equal(statSync(path).mode & 0o777, 0o600)
    const after = JSON.parse(readFileSync(path, 'utf8'))
    assert.deepEqual(after, { version: 1, note: 'kept', workers: { live: doc.workers.live } })
    assert.ok(!existsSync(`${path}.lock`), 'lock released')
    const leftovers = readdirTmp(dirname(path))
    assert.deepEqual(leftovers, [])
  })

  it('apply with nothing stale leaves the file untouched; a missing registry is a no-op', () => {
    const path = tempRegistry({ version: 1, workers: { live: row({ pid: LIVE_PID }) } })
    const before = readFileSync(path, 'utf8')
    const res = reapStaleLeases({
      registryPath: path,
      apply: true,
      isLocalPidAlive: alive,
      nowMs: NOW,
    })
    assert.equal(res.applied, false)
    assert.equal(readFileSync(path, 'utf8'), before)
    const missing = join(dirname(path), 'absent.json')
    const none = reapStaleLeases({
      registryPath: missing,
      apply: true,
      isLocalPidAlive: alive,
      nowMs: NOW,
    })
    assert.equal(none.registryFound, false)
    assert.ok(!existsSync(missing))
  })
})

function readdirTmp(dir: string): string[] {
  return readdirSync(dir).filter(f => f.endsWith('.tmp'))
}

function runCli(args: string[]) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    timeout: 5000,
    env: { ...process.env, KOVO_STATE_DIR: join(tmpdir(), 'reap-stale-leases-unused-state') },
  })
}

describe('reap-stale-leases CLI (real process)', () => {
  it('dry-run --json reports without writing, --apply reaps the dead PID and keeps the live one', () => {
    const fresh = iso(Date.now())
    const path = tempRegistry({
      version: 1,
      workers: {
        live: row({ pid: process.pid, updatedAt: fresh }),
        dead: row({ pid: NEVER_PID, updatedAt: fresh }),
        remoteFresh: row({ host: 'pool-elsewhere', updatedAt: fresh }),
      },
    })
    const before = readFileSync(path, 'utf8')
    const dry = runCli(['--dry-run', '--json', '--registry', path])
    assert.equal(dry.status, 0, dry.stderr)
    const out = JSON.parse(dry.stdout)
    assert.deepEqual(out.reaped, ['dead'])
    assert.deepEqual(out.kept, ['live', 'remoteFresh'])
    assert.equal(out.applied, false)
    assert.equal(readFileSync(path, 'utf8'), before)

    const applied = runCli(['--apply', '--registry', path])
    assert.equal(applied.status, 0, applied.stderr)
    assert.ok(applied.stdout.includes('reap dead reason=local_pid_dead'), applied.stdout)
    assert.deepEqual(Object.keys(JSON.parse(readFileSync(path, 'utf8')).workers), [
      'live',
      'remoteFresh',
    ])
    assert.equal(statSync(path).mode & 0o777, 0o600)
  })

  it('resolves the default registry under KOVO_STATE_DIR (never the host state root)', () => {
    const path = tempRegistry({ version: 1, workers: { dead: row({ pid: NEVER_PID }) } })
    const res = spawnSync(process.execPath, [CLI, '--json'], {
      encoding: 'utf8',
      timeout: 5000,
      env: { ...process.env, KOVO_STATE_DIR: dirname(path) },
    })
    assert.equal(res.status, 0, res.stderr)
    const out = JSON.parse(res.stdout)
    assert.equal(out.registryPath, path)
    assert.deepEqual(out.reaped, ['dead'])
  })

  it('fails closed (exit 1, file untouched) on a malformed registry; bad usage exits 2', () => {
    const path = tempRegistry('{"workers": [')
    const res = runCli(['--apply', '--registry', path])
    assert.equal(res.status, 1)
    assert.ok(res.stderr.includes('EREGISTRYJSON'), res.stderr)
    assert.equal(readFileSync(path, 'utf8'), '{"workers": [')
    assert.equal(runCli(['--apply', '--dry-run']).status, 2)
    assert.equal(runCli(['--bogus']).status, 2)
  })
})
