import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import test from 'node:test'

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'fleet-saturation-check.mts')
const LANDED_ENTRIES = 12_000 // ~3 MB of fleet-snapshot --json stdout: past Node's 1 MiB execFile default

test('a multi-MB fleet snapshot (long merge-train history) parses without a maxBuffer failure', t => {
  const dir = mkdtempSync(join(tmpdir(), 'fleet-saturation-maxbuffer-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const json = (file: string, value: unknown) => {
    mkdirSync(join(dir, file, '..'), { recursive: true })
    writeFileSync(join(dir, file), JSON.stringify(value))
  }
  // Every registry node is offline (the ssh shim exits 255): the scheduler read stays loopback-only.
  writeFileSync(join(dir, 'ssh'), '#!/bin/sh\nexit 255\n', { mode: 0o700 })
  json('compute-pool.json', [{ name: 'kovo-worker-1', reserveCoresRatio: 0, reserveRamGb: 0 }])
  json('pool-leases.json', { version: 2, leases: [] })
  json('merge-train-queue.json', {
    schema: 'kovo.merge-train-queue/v1',
    entries: Array.from({ length: LANDED_ENTRIES }, (_, i) => ({
      state: 'landed',
      branch: `agents/fixture-history-stream-${i}`,
      sha: i.toString(16).padStart(40, '0'),
      status: 'landed on main after a full merged-tree gate',
      enqueuedAt: '2026-12-13T00:00:00Z',
      updatedAt: '2026-12-13T00:00:00Z',
    })),
  })
  json('recall-funnel-latest.json', { generatedAt: new Date().toISOString() })
  writeFileSync(join(dir, 'coord-backlog.jsonl'), '')

  const env = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => !key.startsWith('KOVO_')),
  )
  const snapshot = spawnSync(
    process.execPath,
    [join(import.meta.dirname, '..', 'scripts', 'fleet-snapshot.mts'), '--json'],
    { encoding: 'utf8', maxBuffer: 64 << 20, env: { ...env, KOVO_STATE_DIR: dir } },
  )
  assert.ok(snapshot.stdout.length > 2 << 20, `snapshot stdout only ${snapshot.stdout.length} B`)

  const result = spawnSync(process.execPath, [SCRIPT, '--json'], {
    encoding: 'utf8',
    timeout: 4500,
    env: {
      ...env,
      PATH: [dir, env.PATH].join(delimiter),
      KOVO_STATE_DIR: dir,
      KOVO_GATE_STATE_DIR: dir,
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_POOL_EVENTS_OFF: '1',
    },
  })
  assert.ifError(result.error)
  assert.doesNotMatch(result.stderr, /maxBuffer/)
  assert.equal(result.status, 0, result.stderr)
  assert.equal(JSON.parse(result.stdout).workConservation.kind, 'conserving')
})
