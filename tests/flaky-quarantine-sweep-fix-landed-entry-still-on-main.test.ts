/**
 * QA 11d6fa5bb: a landed flaky fix (`flaky_fix_landed`) is NOT a fixed generation while its tests/QUARANTINE.json
 * entries are still on main — the expired auto entry would still turn main red (2026-12-16 13:15Z). The generation
 * stays on the owned / reclaimable / escalated path (deadline included); only entries leaving main make it `fixed`.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type FlakyRow, appendFlakyRows, flakyStream } from '../scripts/lib/flaky-test-ledger.mts'
import {
  FLAKY_ESCALATE_LEAD_MS,
  type QuarantineGen,
  classifyQuarantineGen,
  flakyEscalationP0Id,
  runQuarantineSweep,
} from '../scripts/lib/flaky-quarantine-sweep.mts'
import { foldLedger, ledgerPath, readLedger } from '../scripts/lib/post-merge-review-ledger.mts'
import { quarantineDocOf } from './helpers/quarantine-doc.ts'

const T = 'tests/patch-repair-loop-gate6.test.ts'
const STREAM = flakyStream(T)
const H = 3_600_000
const T0 = Date.parse('2026-12-15T13:15:00.000Z')
const EXPIRES = T0 + 24 * H
const iso = (ms: number) => new Date(ms).toISOString()
const MAIN = 'a'.repeat(40)
const GEN: QuarantineGen = {
  test: T,
  quarantinedAt: iso(T0),
  expiresAt: iso(EXPIRES),
  cases: ['gate6 race'],
}

const ROWS: FlakyRow[] = [
  {
    kind: 'flaky_test',
    origin: 'gate_rerun',
    id: 'flaky-patch-repair-loop-gate6-aaaaaaaa-1',
    test: T,
    cases: ['gate6 race'],
    baseSha: MAIN,
    fails: 1,
    runs: 3,
    log: '/state/merge-logs/gate.log',
    quarantine: 'quarantined@aaaaaaaaaaaa',
    ts: iso(T0),
  },
  {
    kind: 'flaky_dispatched',
    test: T,
    stream: STREAM,
    pid: 4999,
    log: '/logs/first.log',
    ts: iso(T0),
  },
  { kind: 'flaky_fix_landed', test: T, stream: STREAM, sha: 'f'.repeat(40), ts: iso(T0 + 2 * H) },
]

const classify = (gen: QuarantineGen | null, nowMs: number, live: boolean) =>
  classifyQuarantineGen({
    key: { test: T, expiresAt: iso(EXPIRES) },
    mainQuarantine: quarantineDocOf(gen ? [gen] : []),
    rows: ROWS,
    p0: 'none',
    nowMs,
    ownerLive: () => live,
  })

test('fix landed, entries still on main, inside the lead window: escalated on the deadline', () => {
  const st = classify(GEN, EXPIRES - H, false)
  assert.equal(st.kind, 'escalated')
  assert.deepEqual(st.kind === 'escalated' && st.filed, { kind: 'due', reason: 'deadline' })
})

test('fix landed, entries still on main, before the deadline: the normal owner path (owned / reclaimable)', () => {
  const early = EXPIRES - FLAKY_ESCALATE_LEAD_MS - 60_000
  assert.equal(classify(GEN, early, true).kind, 'owned')
  assert.equal(classify(GEN, early, false).kind, 'reclaimable')
})

test('fix landed and entries left main: fixed', () => {
  assert.equal(classify(null, EXPIRES - H, false).kind, 'fixed')
})

test('sweep: a landed fix with entries on main files the generation P0 at the deadline, nothing marked fixed', async t => {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-flaky-fix-landed-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  appendFlakyRows(stateDir, ROWS)
  const said: string[] = []
  const p0: string[] = []
  const states = await runQuarantineSweep({
    repo: stateDir,
    stateDir,
    now: () => EXPIRES - H,
    say: l => said.push(l),
    baseSha: () => MAIN,
    readQuarantine: () => quarantineDocOf([GEN]),
    ownerLive: () => false,
    ownerVerdict: () => '[kovo-dispatch] DONE exit=0',
    redispatch: async () => assert.fail('no re-dispatch past the deadline'),
    dispatchP0: async f => {
      p0.push(f.id)
      return []
    },
  })
  assert.deepEqual(
    states.map(s => s.kind),
    ['escalated'],
  )
  const id = flakyEscalationP0Id(T, iso(EXPIRES))
  assert.deepEqual(p0, [id])
  assert.deepEqual(
    foldLedger(readLedger(ledgerPath(stateDir)).records).findings.map(f => [f.id, f.status]),
    [[id, 'open']],
  )
  assert.doesNotMatch(said.join('\n'), /FLAKY_SWEEP_FIXED/)
  assert.match(said.join('\n'), /FLAKY_SWEEP_ESCALATED .*reason=deadline/)
})
