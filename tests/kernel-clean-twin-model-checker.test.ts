/**
 * Exhaustive clean-twin relational model checker (`scripts/lib/clean-twin-model-checker.mts`, seeds + evaluators in
 * `scripts/lib/clean-twin-corpus-seeds.mts`, CLI lane `scripts/kernel-clean-twin-fuzzer.mts --fast`).
 *
 * - The model: exactly 2 x 4 x 2 x 4 x 4 x 4 = 1,024 distinct cells; the predicate leaves only the plain cross-principal
 *   access cells (no grant, own object, platform scope or same-tenant admin; served whole and in order) unconstrained.
 * - Untouched kernel ($0, pure, no network / Docker): every realized must-reject cell over one corpus causal seed per
 *   proof class is rejected by BOTH `kernel.evaluateCausalProof` and `evaluateSnapshot`; every axis value is realized;
 *   every seed baseline confirms on both (no vacuous pass).
 * - Shrinker: a kernel blind to refused probes is caught, and every counterexample shrinks to the one-axis minimal
 *   witness (`wire=401|403`); an always-confirming kernel shrinks to <= 2 moved axes (tenant + role is the only
 *   jointly-required pair).
 * - Real process: `node scripts/kernel-clean-twin-fuzzer.mts --fast` exits 0 with the model summary.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  corpusCausalSeeds,
  evaluateKisSnapshot,
  MODEL_EVALUATORS,
  modelSeedsOf,
} from '../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  enumerateCells,
  modelCheck,
  mustReject,
  type ModelEvaluator,
} from '../scripts/lib/clean-twin-model-checker.mts'
import { exchangeIndex, rolesOf, subjectRoot } from '../scripts/lib/clean-twin-subject.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const corpus = corpusCausalSeeds(REPO)
const seeds = modelSeedsOf(corpus)

describe('relational model', () => {
  test('enumerates exactly the 1,024-cell Cartesian product, each cell once', () => {
    const cells = enumerateCells()
    assert.equal(cells.length, 2 * 4 * 2 * 4 * 4 * 4)
    assert.equal(new Set(cells.map(c => JSON.stringify(c))).size, cells.length)
    const free = cells.filter(c => !mustReject(c))
    // Unconstrained: no grant, other owner, served 200, whole + ordered, no platform scope, no same-tenant admin.
    assert.equal(free.length, 3 + 2) // cross x {member, editor, admin} + same x {member, editor}
    for (const c of free) {
      assert.equal(c.grant, 'none')
      assert.equal(c.owner, 'other')
      assert.equal(c.wire, '200')
      assert.equal(c.order, 'ordered_whole')
      assert.notEqual(c.role, 'platform')
    }
  })
})

describe('exhaustive model check over the untouched kernel', () => {
  test('every realized must-reject cell is rejected by evaluateCausalProof AND evaluateSnapshot (< 3s)', () => {
    assert.ok(seeds.length >= 2, `too few relational proof classes seeded: ${seeds.length}`)
    const started = performance.now()
    const report = modelCheck(seeds, MODEL_EVALUATORS)
    const ms = performance.now() - started
    checkPerfBudget({
      file: import.meta.filename,
      name: 'clean-twin-model-check',
      ms,
      budgetMs: 3000,
    })
    assert.deepEqual(report.skippedBaselines, [], 'a model seed baseline stopped confirming')
    assert.deepEqual(report.counterexamples, [], JSON.stringify(report.counterexamples, null, 2))
    assert.equal(report.cells, 1024)
    assert.ok(report.checked > 0, 'vacuous model check')
    assert.deepEqual(report.unrealizedValues, [], 'an axis value no seed realizes')
    assert.equal(
      report.realized + report.unrealized,
      seeds.length * enumerateCells().filter(mustReject).length,
    )
  })
})

/** The probe's recorded status in a subject (any copy; all copies agree). */
const probeStatus = (s: Parameters<ModelEvaluator['evaluate']>[0]): unknown => {
  const id = rolesOf(s).probe
  return id === null ? undefined : exchangeIndex(subjectRoot(s)).get(id)?.status
}

describe('counterexample auto-shrink', () => {
  test('a kernel blind to refused probes is caught and every witness shrinks to the single wire axis', () => {
    const blind: ModelEvaluator = {
      name: 'blind-to-refused-probe',
      evaluate: s =>
        probeStatus(s) === 401 || probeStatus(s) === 403
          ? { confirmed: true, rejectedBy: null }
          : evaluateKisSnapshot(s),
    }
    const report = modelCheck(seeds.slice(0, 1), [blind])
    assert.ok(report.counterexamples.length > 0, 'the blind kernel escaped the model checker')
    const minimal = new Set(report.counterexamples.map(w => JSON.stringify([w.moved, w.cell.wire])))
    assert.deepEqual([...minimal].sort(), [
      JSON.stringify([['wire'], '401']),
      JSON.stringify([['wire'], '403']),
    ])
    for (const w of report.counterexamples) {
      assert.equal(w.refusedProbe, true)
      assert.equal(w.confirmed, true)
      assert.ok(
        w.mutators.some(m => m.startsWith('refuseProbe:')),
        JSON.stringify(w),
      )
    }
  })
  test('an always-confirming kernel shrinks every witness to at most the tenant + role pair', () => {
    const always: ModelEvaluator = {
      name: 'always',
      evaluate: () => ({ confirmed: true, rejectedBy: null }),
    }
    const report = modelCheck(seeds.slice(0, 1), [always])
    assert.ok(report.counterexamples.length > 0)
    for (const w of report.counterexamples) {
      assert.ok(
        w.moved.length === 1 || JSON.stringify(w.moved) === '["tenant","role"]',
        JSON.stringify(w),
      )
      assert.ok(w.entitled || w.ambiguousWire || w.refusedProbe)
    }
  })
})

describe('kernel-clean-twin-fuzzer --fast (real process)', () => {
  test('exits 0 with the relational model summary', () => {
    const started = performance.now()
    const r = spawnSync(
      process.execPath,
      [join('scripts', 'kernel-clean-twin-fuzzer.mts'), '--fast'],
      {
        cwd: REPO,
        encoding: 'utf8',
      },
    )
    checkPerfBudget({
      file: import.meta.filename,
      name: 'clean-twin-fuzzer-fast-cli',
      ms: performance.now() - started,
      budgetMs: 5000,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stdout,
      /OK fixtures=\d+ applied=\d+ skipped=\d+ fp=0 model_seeds=\d+ model_cells=1024 model_checked=\d+/,
    )
    assert.doesNotMatch(r.stderr, /CLEAN_TWIN_FP/)
  })
})
