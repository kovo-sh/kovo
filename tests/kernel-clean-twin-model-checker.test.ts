/**
 * Exhaustive clean-twin relational model checker (`scripts/lib/clean-twin-model-checker.mts`, seeds + evaluators in
 * `scripts/lib/clean-twin-corpus-seeds.mts`, CLI lane `scripts/kernel-clean-twin-fuzzer.mts --fast`).
 *
 * - The model: exactly 2 x 4 x 2 x 4 x 4 x 4 = 1,024 distinct cells; the predicate leaves only the plain cross-principal
 *   access cells (no grant, own object, platform scope or same-tenant admin; served whole and in order) unconstrained.
 * - Untouched kernel ($0, pure, no network / Docker): every realized must-reject cell over one corpus causal seed per
 *   proof class is rejected by BOTH `kernel.evaluateCausalProof` and `evaluateSnapshot`; every axis value but
 *   `role=editor` is realized (a causal capsule seals no declared prober role, so that move is unrealized, not identity);
 *   every seed baseline confirms on both (no vacuous pass).
 * - Shrinker: a kernel blind to refused probes is caught, and every counterexample shrinks to the one-axis minimal
 *   witness (`wire=401|403`); an always-confirming kernel shrinks to <= 2 moved axes (tenant + role is the only
 *   jointly-required pair).
 * - DB-Ownership & Frame-Stability sub-cube (48 cells: ownershipDigest present / empty / undefined x frontier walked /
 *   absent x temporal frontier frame x pre-`s0` owner write x in-window foreign mutation) over the host DB row bracket
 *   seeds through the untouched kernel: every axis value realized, no must-reject cell confirms (P2-2A3 closed the
 *   last pinned live findings, P0-02 undefined digest and P0-01 temporal frontier frame, so `KNOWN_LIVE_DB_FRAME` is
 *   empty), no pin is stale, and no unpinned counterexample exists; a fully blind kernel shrinks to single-axis
 *   witnesses with drop-in corpus skeletons.
 * - Auth-Lifecycle & Evaluation invariants (`false_arm_400`, `bare_arithmetic`, `403_revocation`): every invariant is
 *   realized on the corpus and rejected by its family's real oracle; a blind oracle is caught with a skeleton.
 * - Budget: the relational model, the DB sub-cube and the lifecycle invariants together run in < 3s.
 * - Real process: `node scripts/kernel-clean-twin-fuzzer.mts --fast` exits 0 with the model summary. The child is
 *   spawned at module scope, before the corpus walk, so it overlaps the in-process suites; the last test awaits it.
 */
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  corpusCausalSeeds,
  corpusLifecycleSeeds,
  DB_FRAME_EVALUATORS,
  dbFrameSeeds,
  evaluateEither,
  evaluateKisSnapshot,
  MODEL_EVALUATORS,
  modelSeedsOf,
} from '../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  checkLifecycleInvariants,
  dbFrameMustReject,
  enumerateCells,
  enumerateDbFrameCells,
  KNOWN_LIVE_DB_FRAME,
  LIFECYCLE_INVARIANTS,
  modelCheck,
  modelCheckDbFrame,
  mustReject,
  baselineCellOf,
  realizeCell,
  type ModelEvaluator,
} from '../scripts/lib/clean-twin-model-checker.mts'
import { exchangeIndex, rolesOf, subjectRoot } from '../scripts/lib/clean-twin-subject.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')

// The real `--fast` CLI starts before the in-process corpus walk and runs alongside every suite below. No test owns
// it, so the file's root `after` both bounds it (abort) and kills its process group (spawnAsync's teardown).
const fastCliAbort = new AbortController()
after(() => fastCliAbort.abort())
const moduleHooks: Pick<TestContext, 'after'> = { after: fn => after(fn as () => unknown) }
const fastCliStarted = performance.now()
const fastCli = spawnAsync(
  moduleHooks,
  process.execPath,
  [join('scripts', 'kernel-clean-twin-fuzzer.mts'), '--fast'],
  { cwd: REPO, signal: fastCliAbort.signal },
).then(r => ({ r, ms: performance.now() - fastCliStarted }))
// Marks the promise handled so an earlier failure never leaves an unhandled rejection; the last test still awaits
// (and rethrows) it.
fastCli.catch(() => {})

const corpus = corpusCausalSeeds(REPO)
const seeds = modelSeedsOf(corpus)
const dbSeeds = dbFrameSeeds()
const lifecycleSeeds = corpusLifecycleSeeds(REPO)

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

describe('causal capsule verdict: either kernel entrypoint confirming is a confirm', () => {
  const ok: ModelEvaluator = { name: 'ok', evaluate: () => ({ confirmed: true, rejectedBy: null }) }
  const no: ModelEvaluator = { name: 'no', evaluate: () => ({ confirmed: false, rejectedBy: 'r' }) }
  const s = seeds[0]!.subject
  test('a one-sided confirm (either order) counts as a confirm, so a clean-twin FP is never scored a rejection', () => {
    assert.deepEqual(evaluateEither(s, [ok, no]), { confirmed: true, rejectedBy: null })
    assert.deepEqual(evaluateEither(s, [no, ok]), { confirmed: true, rejectedBy: null })
    assert.deepEqual(evaluateEither(s, [no, no]), { confirmed: false, rejectedBy: 'no:r,no:r' })
  })
})

describe('causal role moves without a sealed rank are unrealized, never identity', () => {
  const stripPeerRole = (v: unknown): unknown =>
    Array.isArray(v)
      ? v.map(stripPeerRole)
      : typeof v === 'object' && v !== null
        ? Object.fromEntries(
            Object.entries(v)
              .filter(([k]) => k !== 'peerRole')
              .map(([k, x]) => [k, stripPeerRole(x)]),
          )
        : v
  test('role=editor and cross-tenant role=admin (no peerRole) do not count as realized', () => {
    assert.ok(seeds.length > 0)
    for (const { seed, subject } of seeds) {
      const base = baselineCellOf(subject)
      const editor = realizeCell(subject, base, { ...base, role: 'editor' })
      assert.equal(editor.kind, 'unrealized', `${seed}: role=editor realized as identity`)
      const bare = {
        ...subject,
        snapshot: stripPeerRole((subject as { snapshot: unknown }).snapshot),
      }
      const cross = { ...base, tenant: 'cross_tenant' as const }
      const admin = realizeCell(bare as typeof subject, cross, { ...cross, role: 'admin' })
      assert.equal(
        admin.kind,
        'unrealized',
        `${seed}: cross-tenant role=admin realized as identity`,
      )
    }
  })
})

describe('exhaustive model check over the untouched kernel', () => {
  test('every realized must-reject cell is rejected by evaluateCausalProof AND evaluateSnapshot (< 3s)', () => {
    assert.ok(seeds.length >= 2, `too few relational proof classes seeded: ${seeds.length}`)
    const started = performance.now()
    const report = modelCheck(seeds, MODEL_EVALUATORS)
    const db = modelCheckDbFrame(dbSeeds, DB_FRAME_EVALUATORS)
    const lifecycle = checkLifecycleInvariants(lifecycleSeeds)
    const ms = performance.now() - started
    checkPerfBudget({
      file: import.meta.filename,
      name: 'clean-twin-model-check',
      ms,
      budgetMs: 3000,
    })
    assert.equal(
      db.realized > 0 && lifecycle.checked > 0,
      true,
      'vacuous sub-cube / invariant pass',
    )
    assert.deepEqual(report.skippedBaselines, [], 'a model seed baseline stopped confirming')
    assert.deepEqual(report.counterexamples, [], JSON.stringify(report.counterexamples, null, 2))
    assert.equal(report.cells, 1024)
    assert.ok(report.checked > 0, 'vacuous model check')
    // Every model seed is a causal capsule, which seals no declared prober role: `role=editor` is honestly
    // unrealized (counted neither as realized nor checked), never an identity transform.
    assert.deepEqual(report.unrealizedValues, ['role=editor'], 'an axis value no seed realizes')
    assert.equal(
      report.realized + report.unrealized,
      seeds.length * enumerateCells().filter(mustReject).length,
    )
  })
})

describe('DB-Ownership & Frame-Stability sub-cube over the untouched kernel', () => {
  const report = modelCheckDbFrame(dbSeeds, DB_FRAME_EVALUATORS)
  test('enumerates exactly the 48-cell product; only the walked, digest-bound, quiet frame is unconstrained', () => {
    const cells = enumerateDbFrameCells()
    assert.equal(cells.length, 3 * 2 * 2 * 2 * 2)
    assert.equal(new Set(cells.map(c => JSON.stringify(c))).size, cells.length)
    const free = cells.filter(c => !dbFrameMustReject(c))
    assert.deepEqual(
      free.map(c => c.links),
      ['walked'],
    )
  })
  test('every axis value is realized on both bracket shapes and both baselines confirm', () => {
    assert.equal(dbSeeds.length, 2)
    assert.deepEqual(report.skippedBaselines, [], 'a DB bracket seed baseline stopped confirming')
    assert.deepEqual(report.unrealizedValues, [])
    assert.ok(report.realized > 0)
  })
  test('no must-reject cell confirms: no pinned live finding remains, none unpinned, none stale', () => {
    assert.deepEqual(report.counterexamples, [], JSON.stringify(report.counterexamples, null, 2))
    assert.deepEqual(
      report.staleKnownLive,
      [],
      'a pinned finding no longer reproduces: delete its pin',
    )
    // P2-2A3 closed P0-02 (undefined digest) and P0-01 (temporal frontier frame) on both bracket shapes.
    assert.deepEqual(report.knownLive, [])
    assert.deepEqual(KNOWN_LIVE_DB_FRAME, [])
  })
  test('every digest and frontier fault, a pre-s0 owner grant and an in-window foreign mutation reject alone', () => {
    const rejectingAxes = new Set(report.knownLive.flatMap(w => w.moved))
    for (const axis of ['digest', 'links', 'frontier', 'preS0', 'window'] as const)
      assert.equal(rejectingAxes.has(axis), false, axis)
  })
  test('a fully blind kernel is caught and every witness shrinks to one moved axis with a corpus skeleton', () => {
    const always: ModelEvaluator = {
      name: 'always',
      evaluate: () => ({ confirmed: true, rejectedBy: null }),
    }
    const blind = modelCheckDbFrame(dbSeeds.slice(0, 1), [always])
    const all = [...blind.counterexamples, ...blind.knownLive]
    assert.ok(blind.counterexamples.length > 0, 'the blind kernel escaped the DB sub-cube')
    for (const w of all) {
      assert.equal(w.moved.length, 1, JSON.stringify(w))
      assert.ok(Array.isArray(w.skeleton.causalSealerPins))
    }
    assert.deepEqual([...new Set(all.map(w => `${w.moved[0]}=${w.cell[w.moved[0]!]}`))].sort(), [
      'digest=empty',
      'digest=undefined',
      'frontier=temporal_delta',
      'links=absent',
      'preS0=owner_write',
      'window=foreign_mutation_s1_s2',
    ])
  })
})

describe('Auth-Lifecycle & Evaluation clean-twin invariants over the untouched kernel', () => {
  test('false_arm_400, bare_arithmetic and 403_revocation are each realized and rejected by their real oracle', () => {
    const report = checkLifecycleInvariants(lifecycleSeeds)
    assert.deepEqual(report.skippedBaselines, [], 'a recorded lifecycle twin stopped confirming')
    assert.deepEqual(report.unrealizedInvariants, [])
    assert.deepEqual(report.counterexamples, [], JSON.stringify(report.counterexamples, null, 2))
    assert.ok(report.checked >= LIFECYCLE_INVARIANTS.length)
  })
  test('an oracle blind to the invariants is caught on every realized invariant with a drop-in skeleton', () => {
    const blind = lifecycleSeeds.map(x => ({
      ...x,
      evaluator: { name: 'always', evaluate: () => ({ confirmed: true, rejectedBy: null }) },
    }))
    const report = checkLifecycleInvariants(blind)
    assert.equal(report.counterexamples.length, report.checked)
    assert.deepEqual(
      [...new Set(report.counterexamples.map(w => w.invariant))].sort(),
      [...LIFECYCLE_INVARIANTS].sort(),
    )
    for (const w of report.counterexamples)
      assert.ok(
        w.skeleton.c13Pins !== undefined || w.skeleton.causalSealerPins !== undefined,
        w.seed,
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
  test('exits 0 with the relational model summary', async () => {
    const { r, ms } = await fastCli
    checkPerfBudget({
      file: import.meta.filename,
      name: 'clean-twin-fuzzer-fast-cli',
      ms,
      budgetMs: 5000,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stdout,
      /OK fixtures=\d+ applied=\d+ skipped=\d+ fp=0 model_seeds=\d+ model_cells=1024 model_checked=\d+ .*db_frame_cells=48 db_frame_realized=\d+ known_live_p0=0 lifecycle_checked=\d+/,
    )
    assert.doesNotMatch(r.stderr, /CLEAN_TWIN_FP/)
    assert.equal((r.stderr.match(/^KNOWN_LIVE_P0 /gm) ?? []).length, 0, r.stderr)
  })
})
