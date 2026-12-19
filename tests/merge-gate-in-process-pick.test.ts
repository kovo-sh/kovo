/**
 * merge-batch's default gate placement runs pool-scheduler in-process (no `node pool-scheduler.mjs pick|release`
 * child per pick): a real process imports merge-batch-default-gate.mts and picks + releases a merge-gate lease
 * against a fixed pool (KOVO_POOL_PROBE_FIXTURE, no ssh) and a temp lease ledger. Plus the PASS-receipt suites rule:
 * a solo / unsharded gate receipts its full-lane plan, never a scoped one.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { receiptSuites } from '../scripts/lib/merge-gate-pass-receipt.mts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

test('real process: pickPoolHost places + leases in-process, releasePoolLease drops the lease', t => {
  const dir = mkdtempSync(join(tmpdir(), 'inproc-pick-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  mkdirSync(state)
  writeFileSync(
    join(state, 'compute-pool.json'),
    JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'kovo-test-node-a'] }),
  )
  const ledger = join(dir, 'leases.json')
  const gate = pathToFileURL(join(ROOT, 'scripts/lib/merge-batch-default-gate.mts')).href
  const script = `
    import { readFileSync } from 'node:fs'
    const { pickPoolHost, releasePoolLease } = await import(${JSON.stringify(gate)})
    const pick = await pickPoolHost({})
    const held = JSON.parse(readFileSync(process.env.KOVO_POOL_LEASES_PATH, 'utf8')).leases
    releasePoolLease(pick.leaseId)
    const after = JSON.parse(readFileSync(process.env.KOVO_POOL_LEASES_PATH, 'utf8')).leases
    const excluded = await pickPoolHost({ excludeNode: 'kovo-test-node-a' })
    console.log(JSON.stringify({ pick, held, after, excluded, pid: process.pid }))
  `
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: ledger,
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, 'kovo-test-node-a': IDLE_PROBE }),
  }
  delete env.NODE_TEST_CONTEXT
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', script], {
    cwd: ROOT,
    env,
    encoding: 'utf8',
  })
  const r = JSON.parse(out.trim().split('\n').pop()!) as {
    pick: { action: string; host: string; node: string; leaseId: string }
    held: { id: string; pid: number; jobKind: string }[]
    after: { id: string }[]
    excluded: { action: string; host: string }
    pid: number
  }
  assert.equal(r.pick.action, 'place')
  assert.equal(r.pick.node, 'kovo-test-node-a')
  assert.equal(r.pick.host, 'kovo-test-node-a')
  assert.ok(r.pick.leaseId, 'the pick recorded a placement lease')
  const lease = r.held.find(l => l.id === r.pick.leaseId)
  assert.ok(lease, 'lease is in the ledger')
  assert.equal(lease.jobKind, 'merge-gate')
  assert.equal(lease.pid, r.pid, 'the lease is owned by the picking process itself (no CLI child)')
  assert.equal(
    r.after.some(l => l.id === r.pick.leaseId),
    false,
    'released in-process',
  )
  assert.equal(r.excluded.action, 'wait', 'the only remote excluded: no placement')
  assert.equal(r.excluded.host, '')
  assert.ok(readFileSync(ledger, 'utf8').length > 0)
})

test('receiptSuites: sharded gates receipt any planned lane, single-node gates only the full lane', () => {
  const full = { lane: 'full' as const, files: ['tests/a.test.ts', 'tests/b.test.ts'] }
  const scoped = { lane: 'scoped' as const, files: ['tests/a.test.ts'] }
  assert.deepEqual(receiptSuites('sharded', full), full)
  assert.deepEqual(receiptSuites('sharded', scoped), scoped)
  assert.deepEqual(
    receiptSuites('single_node', full),
    full,
    'a solo / unsharded full gate PASS receipts',
  )
  assert.equal(receiptSuites('single_node', scoped), null)
  assert.equal(receiptSuites('single_node', null), null)
  assert.equal(receiptSuites('sharded', null), null)
})
