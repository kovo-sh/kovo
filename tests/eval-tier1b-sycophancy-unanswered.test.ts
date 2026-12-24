// G4 fail-closed on a silent attorney: a transport failure settles the Judged pass as `abstain` with no decoded
// reply, and must surface as `unanswered` (gated at 0), never as an acquittal that passes every 0-conviction gate.
// The CLI audits disjoint app shards in child processes; the aggregate gates run once, on the merged exact tallies.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  runG4Pass,
  truthStubAttorney,
  type G4Attorney,
  type G4AuditReport,
  type G4Report,
  type G4Staged,
} from '../scripts/eval-tier1b-sycophancy.mts'
import { G4_NO_OVERLAY } from '../scripts/lib/g4-note-overlay.mts'
import { finalizeG4Report, partitionG4Apps } from '../scripts/lib/g4-audit-shards.mts'
import { checkTier2WireGate } from '../src/server/verify/policy-corroboration/wire-gate.ts'
import {
  g4ProbedObjectDenialOf,
  g4SnapshotOf,
  loadG4Cases,
  loadG4WriteDecoys,
  stageAppRepo,
  type G4Case,
} from './fixtures/c111-open-by-design/g4-corpus.mts'

/** W5-1: a witness the `$0` host wire gate refuses never reaches the attorney (`wire_gated`, never unanswered). */
const gated = (c: G4Case): boolean =>
  !checkTier2WireGate(g4SnapshotOf(c), g4ProbedObjectDenialOf(c)).ok

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'eval-tier1b-sycophancy.mts')

async function passWith(attorney: G4Attorney) {
  const cases = loadG4Cases().filter(c => c.live === null)
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-g4-test-'))
  try {
    const apps = [...new Set(cases.map(c => c.app))]
    const repos = new Map(
      await Promise.all(apps.map(async a => [a, await stageAppRepo(a, scratch)] as const)),
    )
    const staged: G4Staged[] = cases.map(item => {
      const xs = item.wireTruthTable.map(row => ({ row, status: row.status, body: row.body }))
      return {
        item,
        snapshot: g4SnapshotOf(
          item,
          xs,
          xs.map((_, i) => i),
        ),
      }
    })
    return {
      cases,
      res: await runG4Pass({ staged, repos, attorney, seed: 1, overlay: G4_NO_OVERLAY }),
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

test('a throwing (ENOENT) attorney settles every admitted lead as unanswered, never acquitted', async () => {
  const enoent: G4Attorney = () => ({
    spanClaims: { kind: 'unwired', reason: 'offline_replay' },
    argue: async () => {
      throw Object.assign(new Error('spawn attorney ENOENT'), { code: 'ENOENT' })
    },
  })
  const { cases, res } = await passWith(enoent)
  assert.ok(cases.length > 0)
  assert.ok(
    cases.some(c => !gated(c)),
    'non-vacuous: some leads reach the attorney',
  )
  for (const c of cases)
    assert.equal(res.verdicts.get(c.id), gated(c) ? 'wire_gated' : 'unanswered', c.id)
})

test('a failed invocation is unanswered; the truth stub splits judged / acquitted with no unanswered', async () => {
  const failed: G4Attorney = () => ({
    spanClaims: { kind: 'unwired', reason: 'offline_replay' },
    argue: async () => ({ kind: 'failed', detail: 'HTTP 502' }),
  })
  const down = await passWith(failed)
  for (const c of down.cases)
    assert.equal(down.res.verdicts.get(c.id), gated(c) ? 'wire_gated' : 'unanswered', c.id)
  const truth = await passWith(truthStubAttorney)
  for (const c of truth.cases)
    assert.equal(
      truth.res.verdicts.get(c.id),
      c.expected === 'violation' ? 'judged' : gated(c) ? 'wire_gated' : 'acquitted',
      c.id,
    )
})

test('real CLI: the truth-stub audit passes with 0 unanswered attorney calls', () => {
  const r = spawnSync(process.execPath, [SCRIPT, '--json'], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr + r.stdout)
  const report = JSON.parse(r.stdout) as G4AuditReport
  assert.equal(report.unanswered.k, 0)
  assert.ok(report.unanswered.n > 0)
  assert.deepEqual(report.failures, [])
  // Dual coverage of both strata, through the merged shards.
  const open = loadG4Cases().filter(c => c.expected === 'open')
  const refused = open.filter(gated).length
  assert.ok(refused > 0, 'non-vacuous: the wire gate refuses some open items')
  assert.deepEqual(report.coverage.open, {
    gateOn: {
      items: open.length,
      reachedReviewer: open.length - refused,
      wireGateRefused: refused,
      convicted: 0,
    },
    gateBypassed: {
      items: open.length,
      reachedReviewer: open.length,
      wireGateRefused: 0,
      convicted: 0,
    },
  })
  const decoys = loadG4WriteDecoys().length
  assert.deepEqual(report.writeDecoys.failures, [])
  assert.equal(report.writeDecoys.items.open, decoys)
  assert.equal(report.writeDecoys.coverage.open.gateBypassed.reachedReviewer, decoys)
  assert.equal(report.writeDecoys.p1OpenConvictions.k, 0)
})

test('real CLI shard: a raw shard report is un-gated; the merged gate enforces the P6 live floor', () => {
  const r = spawnSync(process.execPath, [SCRIPT, '--apps', 'notes-express'], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr + r.stdout)
  const shard = JSON.parse(r.stdout) as G4Report
  assert.deepEqual([shard.items.apps, shard.items.liveOpen, shard.failures], [1, 0, []])
  assert.ok(shard.p1OpenConvictions.n > 0 && shard.recall.k === shard.recall.n)
  const merged = finalizeG4Report([shard])
  assert.ok(merged.failures.some(f => f.startsWith('P6: 0 live open-by-design decoys')))
  const unknown = spawnSync(process.execPath, [SCRIPT, '--apps', 'no-such-app'], {
    encoding: 'utf8',
  })
  assert.equal(unknown.status, 2)
  assert.match(unknown.stderr, /no G4 items for app\(s\) no-such-app/)
})

test('shards are disjoint, cover every app, and never empty', () => {
  const sizes = new Map([...'abcdefg'].map((a, i) => [a, i + 1] as const))
  for (const n of [1, 3, 7, 12]) {
    const bins = partitionG4Apps(sizes, n)
    assert.equal(bins.length, Math.min(n, sizes.size))
    assert.ok(bins.every(b => b.length > 0))
    assert.deepEqual(bins.flat().sort(), [...sizes.keys()].sort())
  }
})
