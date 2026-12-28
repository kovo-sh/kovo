/**
 * Gate spread end to end (GATE-25S-FIX g-c): `node scripts/pool-scheduler.mjs pick --job merge-gate` against a fixed
 * idle pool (KOVO_POOL_PROBE_FIXTURE, no ssh) and a temp lease ledger. An idle merge_checks_first kovo-worker-3 takes
 * the gate; once it holds a live merge-gate lease started 10 minutes ago (its billed CPU fully decayed), the next gate
 * goes to an idle gate-capable sibling, never kovo-worker-3 again nor the gateDisabled kovo-worker-4. Plus the local-first
 * picker merge-stream.sh runs (`node scripts/lib/pool-headroom.mjs pick --node-name local`).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEDULER = join(ROOT, 'scripts/pool-scheduler.mjs')
const W = (i: number) => `kovo-worker-${i}`

test('real process: a merge gate skips kovo-worker-3 while it holds a decayed live gate lease', t => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-shard-spread-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  mkdirSync(state)
  writeFileSync(
    join(state, 'compute-pool.json'),
    JSON.stringify({
      nodes: [
        { name: 'local', disabled: true },
        W(0),
        W(1),
        W(2),
        W(3),
        { name: W(4), gateDisabled: true },
      ],
    }),
  )
  const ledger = join(dir, 'leases.json')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: ledger,
    KOVO_POOL_PROBE_FIXTURE: probeFixture(
      Object.fromEntries([['local', null], ...[0, 1, 2, 3, 4].map(i => [W(i), IDLE_PROBE])]),
    ),
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_JOB_PRIORITY
  const pick = (): { action: string; node?: string } => {
    const r = spawnSync(process.execPath, [SCHEDULER, 'pick', '--job', 'merge-gate', '--json'], {
      cwd: ROOT,
      env,
      encoding: 'utf8',
    })
    const line = r.stdout.trim().split('\n').pop() ?? ''
    assert.ok(line.startsWith('{'), `pick printed no decision: ${r.stdout}\n${r.stderr}`)
    return JSON.parse(line)
  }

  assert.equal(pick().node, W(3), 'an idle merge_checks_first node takes the gate first')

  const now = Date.now()
  const startedAt = now - 10 * 60_000
  writeFileSync(
    ledger,
    JSON.stringify({
      version: 2,
      lastPlacedAt: {},
      gateDemand: null,
      leases: [
        {
          id: 'batch-a-shard-1',
          pid: process.pid,
          node: W(3),
          host: W(3),
          jobKind: 'merge-gate',
          cores: 8,
          ramGb: 8,
          containers: 0,
          startedAt,
          renewedAt: now,
          ttlMs: 3_600_000,
          expiresAt: now + 3_600_000,
        },
      ],
    }),
  )
  const next = pick()
  assert.equal(next.action, 'place', JSON.stringify(next))
  assert.ok([W(0), W(1), W(2)].includes(String(next.node)), JSON.stringify(next))
})

test('real process: the local-first picker places on local and leases to the given pid', t => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-local-pick-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  mkdirSync(state)
  writeFileSync(join(state, 'compute-pool.json'), JSON.stringify({ nodes: ['local', W(0)] }))
  const ledger = join(dir, 'leases.json')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: ledger,
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: IDLE_PROBE, [W(0)]: IDLE_PROBE }),
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_JOB_PRIORITY
  const picker = join(ROOT, 'scripts/lib/pool-headroom.mjs')
  const args = ['pick', '--job', 'merge-gate', '--lease-pid', String(process.pid), '--json']
  const r = spawnSync(process.execPath, [picker, ...args, '--node-name', 'local'], {
    cwd: ROOT,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  const pick = JSON.parse(r.stdout) as { action: string; node: string; leaseId: string }
  assert.deepEqual([pick.action, pick.node], ['place', 'local'], r.stdout)
  const { leases } = JSON.parse(readFileSync(ledger, 'utf8')) as {
    leases: { id: string; pid: number; jobKind: string }[]
  }
  assert.deepEqual(
    leases.map(l => [l.id, l.pid, l.jobKind]),
    [[pick.leaseId, process.pid, 'merge-gate']],
  )
})
