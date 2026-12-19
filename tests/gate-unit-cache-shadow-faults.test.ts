/**
 * QA bug-hunt b91d56d4b (P1 + P2): gate-unit shadow telemetry never turns a gate red.
 *  - `CoordinatorStore.admit` (run inside pool-scheduler's remote-gate stderr listener) never throws: a store write
 *    fault or a malformed dispatch-ledger file is one `GATE_UNIT_SHADOW_FAULT kind=admit detail=…` line and a
 *    `shadow_fault` result; the remote transport counts it as a rejected pull and carries on.
 *  - `openGateUnitSession(...).summary()` skips torn / foreign `shadow-runs.jsonl` lines (one counted
 *    `GATE_UNIT_SHADOW_HISTORY_SKIPPED` line), reads only the registered tail (`history_truncated_bytes=<n>`), and an
 *    I/O fault is one `GATE_UNIT_SHADOW_FAULT kind=summary_history` line, never a throw.
 * Loopback: temp coordinator / store dirs only; no child processes.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'

import { GATE_UNIT_SHADOW_HISTORY_TAIL_BYTES } from '../src/server/core/budgets/run-safety-budgets-merge-gate.ts'
import {
  gateUnitCustodyDir,
  gateUnitStoreRoot,
  openCoordinatorStore,
} from '../scripts/lib/gate-unit-cache-store.mts'
import { openGateUnitSession } from '../scripts/lib/gate-unit-cache.mts'
import { openRemoteGateUnit, REMOTE_GATE_UNIT_MARKER } from '../scripts/lib/remote-gate-memo.mts'
import { commitCheckout, pulledBody } from './helpers/gate-unit-store-fixture.ts'

const scratch = mkdtempSync(join(tmpdir(), 'gate-unit-faults-'))
after(() => rmSync(scratch, { recursive: true, force: true }))
const repo = join(scratch, 'repo')
const { sha } = commitCheckout(repo)
const INDEX = 'b'.repeat(64)

let n = 0
const envFor = () => {
  const dir = join(scratch, `c-${n++}`)
  return {
    KOVO_GATE_UNIT_CACHE: 'enforce',
    KOVO_DATA_DIR: join(dir, 'data'),
    KOVO_CACHE_DIR: join(dir, 'cache'),
  }
}
const body = (runId: string) => pulledBody(repo, sha, { kind: 'dispatched', runId, role: 'merge' })
const nonceOf = (seedLines: readonly string[]) =>
  seedLines.find(l => l.startsWith('GATE_UNIT_NONCE='))!.slice("GATE_UNIT_NONCE='".length, -1)

test('admit: an injected store write fault is one GATE_UNIT_SHADOW_FAULT line, never a throw', () => {
  const env = envFor()
  const lines: string[] = []
  const unit = openRemoteGateUnit({
    role: 'merge',
    runId: 'run-w',
    repoDir: repo,
    targetSha: sha,
    env,
    log: l => lines.push(l),
  })
  assert.ok(unit, lines.join('\n'))
  // The index dir is a regular file: mkdir under the store root fails (ENOTDIR / EEXIST).
  mkdirSync(gateUnitStoreRoot(env), { recursive: true })
  writeFileSync(join(gateUnitStoreRoot(env), INDEX), 'not a dir')
  const framed = Buffer.from(body('run-w')).toString('base64')
  assert.equal(unit.take(`${REMOTE_GATE_UNIT_MARKER}${nonceOf(unit.seedLines)}:${framed}`), true)
  assert.match(unit.settle(0), /pulled=0 rejected=\[shadow_fault\]$/)
  assert.equal(lines.length, 1, lines.join('\n'))
  assert.match(lines[0]!, /^GATE_UNIT_SHADOW_FAULT kind=admit detail="[^"]+"$/)
})

test('admit: a malformed dispatch-ledger file and a malformed pulled line never throw', () => {
  const env = envFor()
  const lines: string[] = []
  const store = openCoordinatorStore({ env, repoDir: repo, log: l => lines.push(l) })
  store.recordDispatch('run-l', 'merge')
  writeFileSync(join(gateUnitCustodyDir(env), 'dispatch', 'run-l.json'), '{"role":')
  assert.equal(store.admit(body('run-l'), sha), 'shadow_fault')
  assert.match(lines.at(-1)!, /^GATE_UNIT_SHADOW_FAULT kind=admit detail="[^"]*JSON[^"]*"$/)
  assert.equal(store.admit('{"v":', sha), 'unreadable')
  // Negative control: a well-formed ledger still installs.
  store.recordDispatch('run-ok', 'merge')
  assert.equal(store.admit(body('run-ok'), sha), 'installed')
})

const session = (env: Record<string, string>, log: (l: string) => void) => {
  const s = openGateUnitSession({
    lane: 'lane-a',
    root: repo,
    jobs: 1,
    env: { ...env, KOVO_GATE_UNIT_CACHE: 'shadow' },
    log,
  })
  assert.ok(s)
  return s
}
const history = (env: Record<string, string>) => join(gateUnitStoreRoot(env), 'shadow-runs.jsonl')

test('summary: torn and foreign history lines are skipped with one counted warning', () => {
  const env = envFor()
  const lines: string[] = []
  const s = session(env, l => lines.push(l))
  writeFileSync(
    history(env),
    [
      JSON.stringify({ lane: 'lane-a', deltaS: 2, at: 'x' }),
      '{"lane":"lane-a","del',
      '42',
      JSON.stringify({ lane: 'lane-b', deltaS: 9, at: 'x' }),
      '',
    ].join('\n'),
  )
  const line = s.summary()
  assert.match(line, /^GATE_UNIT_SHADOW_SUMMARY lane=lane-a .* runs=2$/)
  assert.deepEqual(
    lines.filter(l => l.startsWith('GATE_UNIT_SHADOW_HISTORY')),
    [`GATE_UNIT_SHADOW_HISTORY_SKIPPED lines=2 file=${history(env)}`],
  )
})

test('summary: a history I/O fault is one GATE_UNIT_SHADOW_FAULT line and a summary with no history', () => {
  const env = envFor()
  const lines: string[] = []
  const s = session(env, l => lines.push(l))
  mkdirSync(history(env)) // a directory: the append fails with EISDIR
  const line = s.summary()
  assert.match(line, /^GATE_UNIT_SHADOW_SUMMARY lane=lane-a .* runs=0$/)
  assert.match(lines.at(-1)!, /^GATE_UNIT_SHADOW_FAULT kind=summary_history detail="[^"]+"$/)
})

test('summary: only the registered tail of the history is read, with truncation telemetry', () => {
  const env = envFor()
  const lines: string[] = []
  const s = session(env, l => lines.push(l))
  const row = `${JSON.stringify({ lane: 'lane-a', deltaS: 1, at: '2026-12-19T00:00:00.000Z' })}\n`
  const rows = Math.ceil(GATE_UNIT_SHADOW_HISTORY_TAIL_BYTES / row.length) + 10
  writeFileSync(history(env), row.repeat(rows))
  const line = s.summary()
  const runs = Number(/ runs=(\d+)/.exec(line)?.[1])
  assert.ok(runs > 0 && runs < rows + 1, line)
  assert.match(line, / history_truncated_bytes=\d+$/)
  assert.deepEqual(
    lines.filter(
      l => l.startsWith('GATE_UNIT_SHADOW_HISTORY') || l.startsWith('GATE_UNIT_SHADOW_FAULT'),
    ),
    [],
    'the partial first line of the tail is dropped, never counted as torn',
  )
})

test('session open: an unwritable store is one GATE_UNIT_SHADOW_FAULT line and no session, never a throw', () => {
  const env = envFor()
  mkdirSync(env.KOVO_CACHE_DIR, { recursive: true })
  writeFileSync(gateUnitStoreRoot(env), 'not a dir') // mkdir of the store root fails (EEXIST / ENOTDIR)
  const lines: string[] = []
  const s = openGateUnitSession({
    lane: 'lane-a',
    root: repo,
    jobs: 1,
    env: { ...env, KOVO_GATE_UNIT_CACHE: 'shadow' },
    log: l => lines.push(l),
  })
  assert.equal(s, null)
  assert.match(lines.at(-1)!, /^GATE_UNIT_SHADOW_FAULT kind=session_open detail="[^"]+"$/)
})

test('pmr-bbfe034cd8db: a faulted coordinator store root never throws from the stderr hook or settle', () => {
  const env = envFor()
  const lines: string[] = []
  const unit = openRemoteGateUnit({
    role: 'merge',
    runId: 'run-root',
    repoDir: repo,
    targetSha: sha,
    env,
    log: l => lines.push(l),
  })
  assert.ok(unit, lines.join('\n'))
  // The whole store root becomes a regular file (stand-in for ENOSPC / EACCES under $KOVO_CACHE_DIR):
  // every mkdir / write / readdir under it faults.
  rmSync(gateUnitStoreRoot(env), { recursive: true, force: true })
  mkdirSync(dirname(gateUnitStoreRoot(env)), { recursive: true })
  writeFileSync(gateUnitStoreRoot(env), 'not a dir')
  const framed = Buffer.from(body('run-root')).toString('base64')
  const line = `${REMOTE_GATE_UNIT_MARKER}${nonceOf(unit.seedLines)}:${framed}`
  // The synchronous child.stderr 'data' path (pool-scheduler onStderrLine -> take) does no store I/O.
  assert.doesNotThrow(() => assert.equal(unit.take(line), true))
  assert.equal(lines.length, 0, 'take() buffers only; admission waits for settle')
  let summary = ''
  assert.doesNotThrow(() => (summary = unit.settle(0)))
  assert.match(summary, /pulled=0 rejected=\[shadow_fault\]$/)
  assert.ok(
    lines.some(l => /^GATE_UNIT_SHADOW_FAULT kind=admit detail="[^"]+"$/.test(l)),
    lines.join('\n'),
  )
  assert.ok(!lines.some(l => l.includes('GATE_UNIT_SHADOW_FAULT kind=settle')), lines.join('\n'))
})
