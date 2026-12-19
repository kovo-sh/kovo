/**
 * Every gate role that runs `pool-scheduler remote-gate` (merge-batch, pre-enqueue shards, post-job) records its passing
 * verdicts as `gate_pass` rows next to its host-faulting no-verdict `gate_infra` rows (lib/gate-worker-health.mts
 * `recordGateHostOutcome`), so the circuit breaker sees a balanced pass/infra history: a stray ssh blip among a
 * pre-enqueue host's passing shards no longer trips it. Thresholds are unchanged: a real streak still trips.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  computeBreaker,
  readHealthRows,
  recordGateHostOutcome,
} from '../scripts/lib/gate-worker-health.mts'

const NOW = Date.parse('2026-12-01T12:00:00Z')
const PASS = { ok: true, fallbackLocal: false, reason: 'pass' }
const BLIP = { ok: false, fallbackLocal: true, reason: 'ssh_unreachable' }
const FAILED = { ok: false, fallbackLocal: false, reason: 'gate_failed' }
const SPAWN = { ok: false, fallbackLocal: true, reason: 'gate_infra_spawn' }

function ledger(t: { after(fn: () => void): void }) {
  const dir = mkdtempSync(join(tmpdir(), 'gate-breaker-balance-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env = { KOVO_GATE_STATE_DIR: dir }
  const record = (res: typeof PASS, minutesAgo: number) =>
    recordGateHostOutcome(res, 'kovo-test-a', {
      env,
      say: () => {},
      now: NOW - minutesAgo * 60_000,
    })
  const breaker = () =>
    computeBreaker(
      readHealthRows(dir, () => {}),
      NOW,
    ).find(b => b.node === 'kovo-test-a')
  return { record, breaker }
}

test('a pre-enqueue host whose passing shards are recorded never trips on scattered ssh blips', t => {
  const { record, breaker } = ledger(t)
  // Three 3-shard pre-enqueue gates over the window, each with one ssh blip among its passing shards.
  for (const start of [25, 15, 5]) {
    assert.equal(record(PASS, start), true, 'a passing verdict writes a gate_pass row')
    assert.equal(record(BLIP, start - 1), true)
    assert.equal(record(PASS, start - 2), true)
  }
  const b = breaker()
  assert.equal(b?.failures, 3)
  assert.equal(b?.events, 9)
  assert.equal(b?.tripped, false, JSON.stringify(b))
})

test('the same blips without recorded passes trip (the imbalance the pass rows remove); a real streak still trips', t => {
  const unbalanced = ledger(t)
  for (const m of [24, 14, 4]) unbalanced.record(BLIP, m)
  assert.equal(unbalanced.breaker()?.tripped, true)
  const streak = ledger(t)
  streak.record(PASS, 10)
  for (const m of [3, 2, 1]) streak.record(BLIP, m)
  assert.equal(streak.breaker()?.consecutive, 3)
  assert.equal(streak.breaker()?.tripped, true)
})

test('a failing verdict and a non-host no-verdict write no row', t => {
  const { record, breaker } = ledger(t)
  assert.equal(record(FAILED, 2), false)
  assert.equal(record(SPAWN, 1), false)
  assert.equal(breaker(), undefined)
})
