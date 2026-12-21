#!/usr/bin/env node
// @coord-callable: run pre-R3-05 adversarial clean-twin mutation fuzzer
/**
 * Pre-R3-05 counterexample clean-twin mutation fuzzer (`<5s`, `$0`).
 *
 * Seeds: every `active` record of the C103 TP scenario registry (`tests/parity/tp-scenarios/*.json`) the twin-cell spine
 * has a recipe for. Each vuln twin runs once through the real-seam fast lane (`runTwinCell`: in-process seam pool ->
 * real broker + fact log -> `createCodingProveHost` -> untouched kernel), and every confirmed Kernel-Input Snapshot it
 * persisted becomes a mutation seed (plus any persisted `KernelInputSnapshotV1` or oracle-input case passed via
 * `--input <path>`, repeatable). Every applicable counterexample mutator from `scripts/lib/clean-twin-mutator.mts` is
 * applied and each mutant replays through the untouched kernel (`evaluateSnapshot()` for KIS snapshots,
 * `createKernel()` for direct oracle inputs).
 *
 * Fast lane (`clean-twin-corpus-seeds.mts`, both modes): every recorded relational true-positive causal sealer pin of
 * `tests/parity/corpus/` the kernel still confirms is a further seed (replayed through BOTH `kernel.evaluateCausalProof` and
 * `evaluateSnapshot`; either confirming a mutant is an FP), and the exhaustive relational model checker (`clean-twin-model-checker.mts`: 1,024 cells of
 * tenant x role x owner x grant x wire x host order) runs over one seed per proof class. `--fast` runs only this lane
 * (no seam pool, `<5s`); the default full run adds the twin-cell scenario seeds. The same lane runs the 48-cell
 * DB-Ownership & Frame-Stability sub-cube over the host DB row bracket seeds (each live red-team finding pinned in the
 * shrink-only `KNOWN_LIVE_DB_FRAME` prints a `KNOWN_LIVE_P0` line instead of failing; a stale pin fails) and the
 * Auth-Lifecycle & Evaluation invariants (`false_arm_400`, `bare_arithmetic`, `403_revocation`) over the corpus.
 *
 * Exit 0: every applied mutant and every realized must-reject model cell rejected (0 FP), at least one mutator applied.
 * Exit 1: a mutant confirmed; stderr carries each exact `{ fixture, mutator, confirmed: true }` counterexample, and
 * each confirming model cell as its auto-shrunk minimal `{ model: witness }` JSON (both on `CLEAN_TWIN_FP` lines).
 * Exit 2: usage / fixture-load / unscoreable twin-cell error, or a vacuous run: zero applied mutants overall or on
 * the twin-cell scenario seeds, or a model / DB-frame / lifecycle lane that realized nothing (or left an axis value
 * or invariant unrealized where one is required); see `settleFuzzerRun`.
 * Exit 75 (`INFRA_FAULT_EXIT`): a property worker crashed or exited without a report — no verdict, never a blame.
 *
 * Flags: `--input <path>` (KIS snapshot or `{ oracle, vulnerable: { input } }` case JSON), `--no-scenarios` (only
 * `--input` subjects: no scenario, corpus or model seeds), `--fast` (corpus seeds + model checker, no twin cells),
 * `--json` (full report on stdout), `--worlds <N>` (seeded property worlds over the corpus seeds, default 10000, 0 =
 * off; `clean-twin-property-fuzzer.mts`: 1–3 stacked mutators per world on a `worker_threads` pool, each confirming
 * world a `CLEAN_TWIN_FP {"property": ...}` line with its greedy-shrunk chain), `--seed <uint32>` (the worlds' stream).
 */
import { readFileSync } from 'node:fs'
import { relative, resolve } from 'node:path'

import { createKernel } from '../src/server/kernel/index.ts'
import type { IntraTenantRbacInput } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import type { RefusedThenDoneInput } from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  type KernelInputSnapshotV1,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  fuzzCleanTwins,
  type FuzzFixture,
  type FuzzReport,
  type FuzzSubject,
  type FuzzVerdict,
} from './lib/clean-twin-mutator.mts'
import {
  DB_FRAME_EVALUATORS,
  dbFrameSeeds,
  evaluateEither,
  loadAllCorpusSeeds,
  MODEL_EVALUATORS,
  modelSeedsOf,
} from './lib/clean-twin-corpus-seeds.mts'
import { runPropertyWorlds, type PropertyReport } from './lib/clean-twin-property-fuzzer.mts'
import {
  checkLifecycleInvariants,
  KNOWN_LIVE_DB_FRAME,
  modelCheck,
  modelCheckDbFrame,
  type DbFrameReport,
  type LifecycleReport,
  type ModelReport,
} from './lib/clean-twin-model-checker.mts'
import { assertLocalHeavyAllowed } from './lib/forbid-local-heavy.mts'
import { INFRA_FAULT_EXIT } from './lib/merge-infra-verdict.mts'

const SCENARIOS_REL = 'tests/parity/tp-scenarios'
const REPO = resolve(import.meta.dirname, '..')

interface Args {
  readonly inputs: readonly string[]
  readonly scenarios: boolean
  readonly fast: boolean
  readonly json: boolean
  /** Seeded property worlds over the corpus seeds (0 = lane off). */
  readonly worlds: number
  readonly seed: number
}

/** `--worlds` / `--seed` default: the pre-enqueue gate's 10k-world lane under one fixed, reproducible stream. */
const PRE_ENQUEUE_WORLDS = 10_000
const WORLD_STREAM_SEED = 0x6b6f766f

/** A decimal integer flag value in `[0, max]`. */
function intFlag(flag: string, v: string | undefined, max: number): number {
  const n = Number(v)
  if (v === undefined || !Number.isSafeInteger(n) || String(n) !== v || n < 0 || n > max)
    throw new Error(`${flag} needs an integer in [0, ${max}], got ${JSON.stringify(v)}`)
  return n
}

function parseArgs(argv: readonly string[]): Args {
  const inputs: string[] = []
  let scenarios = true
  let json = false
  let fast = false
  let worlds = PRE_ENQUEUE_WORLDS
  let seed = WORLD_STREAM_SEED
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--input') {
      const v = argv[++i]
      if (v === undefined) throw new Error(`${a} needs a value`)
      inputs.push(resolve(v))
    } else if (a === '--no-scenarios') scenarios = false
    else if (a === '--json') json = true
    else if (a === '--fast') fast = true
    else if (a === '--worlds') worlds = intFlag(a, argv[++i], Number.MAX_SAFE_INTEGER)
    else if (a === '--seed') seed = intFlag(a, argv[++i], 0xffffffff)
    else throw new Error(`unknown argument ${a}`)
  }
  if (fast && !scenarios) throw new Error('--fast and --no-scenarios are exclusive')
  return { inputs, scenarios, fast, json, worlds, seed }
}

const kernel = createKernel()

function evaluate(subject: FuzzSubject): FuzzVerdict {
  // A causal capsule replays through BOTH kernel entrypoints (the facade request and the KIS replay); either
  // one confirming a mutant is a clean-twin FP.
  if (subject.kind === 'kis' && isRec(subject.snapshot) && isRec(subject.snapshot.causal))
    return evaluateEither(subject, MODEL_EVALUATORS)
  if (subject.kind === 'kis') {
    const v = evaluateSnapshot(subject.snapshot as KernelInputSnapshotV1)
    // A snapshot the replay cannot hydrate fails closed: it never confirms.
    return v === null
      ? { confirmed: false, rejectedBy: 'kis_unreplayable' }
      : { confirmed: v.confirmed, rejectedBy: v.rejectedBy }
  }
  // An oracle-input case is the oracle's own input shape; the kernel validates every field (fail closed).
  switch (subject.oracle) {
    case 'tenancy_canary':
      return kernel.evaluateTenancyCanary(subject.input as TenancyCanaryInput)
    case 'intra_tenant_rbac':
      return kernel.evaluateIntraTenantRbac(subject.input as IntraTenantRbacInput)
    case 'same_tenant_refused_then_done':
      return kernel.evaluateSameTenantRefusedThenDone(subject.input as RefusedThenDoneInput)
    default:
      throw new Error(`unsupported oracle-input oracle ${JSON.stringify(subject.oracle)}`)
  }
}

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** An oracle-input case (`{ oracle, vulnerable: { input } }`) or a persisted KIS snapshot (`{ facts, claims }`). */
function subjectOf(path: string, raw: unknown): FuzzSubject {
  if (
    isRec(raw) &&
    typeof raw.oracle === 'string' &&
    isRec(raw.vulnerable) &&
    'input' in raw.vulnerable
  )
    return { kind: 'oracle_input', oracle: raw.oracle, input: raw.vulnerable.input }
  if (isRec(raw) && Array.isArray(raw.facts) && isRec(raw.claims))
    return { kind: 'kis', snapshot: raw }
  throw new Error(
    `${path}: neither an oracle-input case nor a KernelInputSnapshotV1 (facts + claims)`,
  )
}

/** A seed whose vuln twin stopped confirming: reported like a non-confirming baseline (never fuzzed). */
interface SeedMiss {
  readonly fixture: string
  readonly rejectedBy: string | null
}

/**
 * The confirmed KIS seeds of every `active`, runnable TP scenario vuln twin. An unscoreable cell (`InvalidTwinCell`:
 * unreached fixture, unfired axis, unsound ledger, script failure) throws (exit 2); a verdict breach (the active vuln
 * twin no longer confirms) is a {@link SeedMiss}.
 */
async function scenarioFixtures(): Promise<{ fixtures: FuzzFixture[]; misses: SeedMiss[] }> {
  // Loaded only by a full run: `--fast` never pays for the seam pool / scenario catalog module graph.
  const [{ applyMatrixEnv }, { createSeamPool }, { loadScenarioCatalog, recipeOf }, twin] =
    await Promise.all([
      import('../tests/helpers/quirk-kit/matrix-runner.ts'),
      import('../tests/helpers/quirk-kit/seam-pool.ts'),
      import('../tests/helpers/tp-scenarios/record-cell.ts'),
      import('../tests/helpers/tp-scenarios/twin-cell.ts'),
    ])
  const { InvalidTwinCell, runTwinCell } = twin
  const seeds = loadScenarioCatalog().filter(
    e => e.scenario.status.kind === 'active' && recipeOf(e).kind === 'runnable',
  )
  applyMatrixEnv()
  const pool = await createSeamPool()
  const fixtures: FuzzFixture[] = []
  const misses: SeedMiss[] = []
  try {
    for (const entry of seeds) {
      const fixture = `${SCENARIOS_REL}/${entry.stem}.json`
      let cell
      try {
        cell = await runTwinCell(pool, entry, 'vuln')
      } catch (err) {
        if (err instanceof InvalidTwinCell) throw err
        misses.push({ fixture, rejectedBy: err instanceof Error ? err.message : String(err) })
        continue
      }
      const { kisRows: rows, kisExchanges: exchanges } = cell
      const confirmed = rows.filter(r => r.outcome === 'confirmed')
      if (confirmed.length === 0) {
        misses.push({ fixture, rejectedBy: rows.at(-1)?.reasonCode ?? 'no_kernel_input_snapshot' })
        continue
      }
      for (const [i, row] of confirmed.entries()) {
        const read = readKernelInputSnapshot(row.snapshotJson, exchanges)
        if (!read.ok)
          throw new Error(`${fixture}: unparseable ${row.oracle} KIS capsule (${read.reason})`)
        fixtures.push({
          fixture: `${fixture}#${row.oracle}.${i}`,
          subject: { kind: 'kis', snapshot: sanitizeKernelInputSnapshot(read.snapshot) },
        })
      }
    }
  } finally {
    await pool.dispose()
  }
  return { fixtures, misses }
}

function inputFixtures(args: Args): FuzzFixture[] {
  return args.inputs.map(p => {
    const raw: unknown = JSON.parse(readFileSync(p, 'utf8'))
    return { fixture: relative(process.cwd(), p) || p, subject: subjectOf(p, raw) }
  })
}

/** Output sinks; the CLI entry binds them to `process.stdout` / `process.stderr`. */
interface FuzzerIo {
  readonly stdout: (chunk: string) => void
  readonly stderr: (chunk: string) => void
}

/** Run the fuzzer over `argv` (the CLI args after the script path); resolves to the process exit code. */
export async function main(argv: readonly string[], io: FuzzerIo): Promise<number> {
  const started = performance.now()
  let args: Args
  let fixtures: FuzzFixture[]
  let misses: SeedMiss[] = []
  let model: ModelReport | null = null
  let dbFrame: DbFrameReport | null = null
  let lifecycle: LifecycleReport | null = null
  let worlds: Promise<PropertyReport> | null = null
  let scenarioSeeds: readonly string[] | null = null
  try {
    args = parseArgs(argv)
    fixtures = inputFixtures(args)
    if (args.scenarios) {
      const corpus = loadAllCorpusSeeds(REPO)
      // The property worlds run on the worker pool while this thread model-checks and fuzzes (a crash: exit 75).
      worlds =
        args.worlds > 0
          ? runPropertyWorlds(corpus.causal, { worlds: args.worlds, seed: args.seed })
          : null
      // Awaited below; marked handled so a model-check throw first (exit 2) never also reports it unhandled.
      worlds?.catch(() => undefined)
      model = modelCheck(modelSeedsOf(corpus.causal), MODEL_EVALUATORS)
      dbFrame = modelCheckDbFrame(dbFrameSeeds(), DB_FRAME_EVALUATORS)
      lifecycle = checkLifecycleInvariants(corpus.lifecycle)
      fixtures = [...corpus.causal, ...fixtures]
    }
    if (args.scenarios && !args.fast) {
      const seeded = await scenarioFixtures()
      fixtures = [...seeded.fixtures, ...fixtures]
      misses = seeded.misses
      scenarioSeeds = seeded.fixtures.map(f => f.fixture)
    }
  } catch (err) {
    io.stderr(`kernel-clean-twin-fuzzer: ${err instanceof Error ? err.message : String(err)}\n`)
    return 2
  }
  const fuzzed = fuzzCleanTwins(fixtures, evaluate)
  let property: PropertyReport | null
  try {
    property = await worlds
  } catch (err) {
    // A rejected pool is a harness / infra fault (a worker that cannot start or exits without a report): every kernel
    // call inside a worker is guarded and an unloadable `src` already failed above, so it names no verdict -> 75.
    io.stderr(
      `kernel-clean-twin-fuzzer: property worlds: ${err instanceof Error ? err.message : String(err)}\n`,
    )
    return INFRA_FAULT_EXIT
  }
  const report = { ...fuzzed, skippedBaselines: [...misses, ...fuzzed.skippedBaselines] }
  const elapsedMs = Math.round(performance.now() - started)
  return settleFuzzerRun(
    { report, model, dbFrame, lifecycle, property, scenarioSeeds, elapsedMs, json: args.json },
    io,
  )
}

/** Everything one fuzzer run measured; `null` sub-reports are lanes the flags turned off. */
export interface FuzzerRun {
  readonly report: FuzzReport
  readonly model: ModelReport | null
  readonly dbFrame: DbFrameReport | null
  readonly lifecycle: LifecycleReport | null
  /** The seeded property worlds (`null`: `--no-scenarios` or `--worlds 0`). */
  readonly property: PropertyReport | null
  /** The confirmed twin-cell scenario seeds (full run only; `null` under `--fast` / `--no-scenarios`). */
  readonly scenarioSeeds: readonly string[] | null
  readonly elapsedMs: number
  readonly json: boolean
}

/**
 * The run's exit code (0 OK, 1 FP / stale pin, 2 vacuous) plus its report lines. A lane that ran but exercised
 * nothing is vacuous, never OK: the model check with 0 realized must-reject cells, the DB frame sub-cube with 0
 * realized cells or an axis value no seed realized, the lifecycle lane with 0 checked invariants or an invariant no
 * seed realized, a full run whose
 * twin-cell scenario lane applied 0 mutants (corpus seeds alone never stand in for it), and a fuzz with 0 applied
 * mutants. Every skipped baseline of every lane is reported.
 */
export function settleFuzzerRun(run: FuzzerRun, io: FuzzerIo): number {
  const { report, model, dbFrame, lifecycle, property, elapsedMs: ms } = run
  if (run.json)
    io.stdout(
      `${JSON.stringify({ ...report, modelCheck: model, dbFrame, lifecycle, property, elapsedMs: ms }, null, 2)}\n`,
    )
  for (const b of report.skippedBaselines)
    io.stderr(
      `kernel-clean-twin-fuzzer: baseline ${b.fixture} does not confirm (${String(b.rejectedBy)}); skipped\n`,
    )
  for (const lane of [
    { name: 'model', skipped: model?.skippedBaselines ?? [] },
    { name: 'db-frame', skipped: dbFrame?.skippedBaselines ?? [] },
    { name: 'lifecycle', skipped: lifecycle?.skippedBaselines ?? [] },
  ])
    for (const b of lane.skipped)
      io.stderr(
        `kernel-clean-twin-fuzzer: ${lane.name} seed ${b.seed} does not confirm` +
          `${'evaluator' in b ? ` on ${b.evaluator}` : ''} (${String(b.rejectedBy)}); skipped\n`,
      )
  for (const w of dbFrame?.knownLive ?? []) {
    const pin = KNOWN_LIVE_DB_FRAME.find(k => k.id === w.knownLive)
    io.stderr(
      `KNOWN_LIVE_P0 ${JSON.stringify({ id: w.knownLive, gatedOn: pin?.gatedOn, site: pin?.site, dbFrame: w })}\n`,
    )
  }
  const witnesses = [
    ...(model?.counterexamples ?? []).map(w => ({ model: w })),
    ...(dbFrame?.counterexamples ?? []).map(w => ({ dbFrame: w })),
    ...(lifecycle?.counterexamples ?? []).map(w => ({ lifecycle: w })),
    ...(property === null
      ? []
      : property.counterexamples.map(w => ({ property: { ...w, seed: property.seed } }))),
  ]
  if (report.counterexamples.length > 0 || witnesses.length > 0) {
    for (const c of report.counterexamples) io.stderr(`CLEAN_TWIN_FP ${JSON.stringify(c)}\n`)
    for (const w of witnesses) io.stderr(`CLEAN_TWIN_FP ${JSON.stringify(w)}\n`)
    io.stderr(
      `kernel-clean-twin-fuzzer: FAIL ${report.counterexamples.length} adversarial clean-twin mutant(s) and ` +
        `${witnesses.length} model cell(s) / invariant(s) confirmed (0.0% FP contract broken) — fix the kernel ` +
        `before R3-05 review\n`,
    )
    return 1
  }
  if ((dbFrame?.staleKnownLive.length ?? 0) > 0) {
    io.stderr(
      `kernel-clean-twin-fuzzer: STALE known-live pin(s) ${dbFrame?.staleKnownLive.join(',')} no longer ` +
        `reproduce: delete them from KNOWN_LIVE_DB_FRAME (shrink-only)\n`,
    )
    return 1
  }
  if (model !== null && model.checked === 0) {
    io.stderr(
      `kernel-clean-twin-fuzzer: VACUOUS model check: ${model.seeds} seed(s), 0 realized must-reject cells\n`,
    )
    return 2
  }
  if (dbFrame !== null && (dbFrame.realized === 0 || dbFrame.unrealizedValues.length > 0)) {
    io.stderr(
      `kernel-clean-twin-fuzzer: VACUOUS db-frame check: ${dbFrame.seeds} seed(s), ${dbFrame.realized} realized ` +
        `cell(s), unrealized axis value(s) [${dbFrame.unrealizedValues.join(',')}]\n`,
    )
    return 2
  }
  if (
    lifecycle !== null &&
    (lifecycle.checked === 0 || lifecycle.unrealizedInvariants.length > 0)
  ) {
    io.stderr(
      `kernel-clean-twin-fuzzer: VACUOUS lifecycle check: ${lifecycle.seeds} seed(s), ${lifecycle.checked} ` +
        `checked, unrealized invariant(s) [${lifecycle.unrealizedInvariants.join(',')}]\n`,
    )
    return 2
  }
  if (property !== null && property.applied === 0) {
    io.stderr(
      `kernel-clean-twin-fuzzer: VACUOUS property lane: ${property.worlds} world(s), 0 replayed a stacked mutant\n`,
    )
    return 2
  }
  if (run.scenarioSeeds !== null) {
    const seeds = new Set(run.scenarioSeeds)
    if (!report.applied.some(a => seeds.has(a.fixture))) {
      io.stderr(
        `kernel-clean-twin-fuzzer: VACUOUS scenario lane: ${seeds.size} confirmed twin-cell seed(s), 0 applied ` +
          `mutants on them\n`,
      )
      return 2
    }
  }
  if (report.appliedCount === 0) {
    io.stderr(
      `kernel-clean-twin-fuzzer: VACUOUS ${report.fixtures} fixture(s), 0 applied mutants — nothing was fuzzed\n`,
    )
    return 2
  }
  const summary =
    `kernel-clean-twin-fuzzer: OK fixtures=${report.fixtures} applied=${report.appliedCount} ` +
    `skipped=${report.skipped.length} fp=0` +
    (model === null
      ? ''
      : ` model_seeds=${model.seeds} model_cells=${model.cells} model_checked=${model.checked} ` +
        `model_unrealized=${model.unrealized}`) +
    (dbFrame === null
      ? ''
      : ` db_frame_cells=${dbFrame.cells} db_frame_realized=${dbFrame.realized} ` +
        `known_live_p0=${dbFrame.knownLive.length}`) +
    (lifecycle === null ? '' : ` lifecycle_checked=${lifecycle.checked}`) +
    (property === null ? '' : ` property_worlds=${property.worlds}`) +
    ` elapsedMs=${ms}\n`
  if (run.json) io.stderr(summary)
  else io.stdout(summary)
  return 0
}

if (import.meta.main) {
  // LOCAL_DISABLED_FORBID_HEAVY: exit 75 where the pool parks `local`; `--fast` is pure in-process replay (no seam pool).
  if (!process.argv.includes('--fast')) assertLocalHeavyAllowed('kernel-clean-twin-fuzzer')
  process.exitCode = await main(process.argv.slice(2), {
    stdout: chunk => process.stdout.write(chunk),
    stderr: chunk => process.stderr.write(chunk),
  })
}
