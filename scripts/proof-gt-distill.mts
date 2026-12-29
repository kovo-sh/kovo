#!/usr/bin/env node
// @coord-callable: distill Proof-GT cassettes into TP scenarios, or export off-git recall repros
/**
 * C103-W1-E (M6 / seam edge E8): off-git Proof-GT -> closed-vocabulary TP scenario distiller.
 *
 * Reads recorded real-OSS Proof-GT cassettes (`$HOME/.cache/kovo/proof-gt-cassettes/latest.jsonl.gz` by default),
 * replays each snapshot through the untouched kernel (`replayCassette`), projects every provable (non-decoy) case onto
 * the closed `TpScenario` vocabulary (`projectKisToScenario`), realizes each distinct projection on the registry
 * substrate serving the same flaw shape, and verifies real-seam bucket-parity fidelity through the twin-cell fast lane
 * (`runTwinCell`): the vuln twin must match the cassette bucket (confirmed <-> `active`; a `tdd_target` vuln twin must
 * stay unconfirmed, with the kernel's own reject code when the bucket is a kernel reject bucket) and every clean twin
 * must be a non-vacuous kernel rejection (0 FP). Only on `--write` is each fidelity-passing scenario written as
 * canonical `<registry>/<bodyHash16>.json`.
 *
 * Twin gate: a kernel-confirmed case becomes an `active` scenario only when `pairAccounting` credits it (every recorded
 * clean twin replayed and explicitly rejected, 0 confirming decoys); any other confirmation is `twin_gated_skipped`.
 *
 * `--export-repros <off-git dir>` instead bundles every kernel-rejected case with its clean-twin decoys for
 * `scripts/proof-gt-replay.mts` (`lib/proof-gt-repro-export.mts`); it exits 1 on any confirming decoy
 * and when no decoy was replayed (0 FP unproven).
 *
 * Public stdout is aggregate-only: `scripts/lib/public-summary.mts` over the replay records plus one `distill` line
 * keyed by closed axis / outcome names. Per-case diagnostics (case ids, app slugs, hosts, routes) only ever reach an
 * off-git `--private-report` file (mode 0600).
 *
 * CLI: node scripts/proof-gt-distill.mts [--cassettes <path>] [--registry <dir>] [--write]
 *        [--format json|md|stdout] [--private-report <off-git path>]
 *      node scripts/proof-gt-distill.mts --export-repros <off-git dir> [--cassettes <path>] [--format json|stdout]
 */
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  DISTILL_RBAC_SUBSTRATES,
  MIGRATED_RBAC_SUBSTRATES,
  RBAC_SUBSTRATES,
} from '../tests/helpers/quirk-kit/substrates/rbac.ts'
import {
  DISTILL_RECORD_SUBSTRATES,
  MIGRATED_RECORD_SUBSTRATES,
  RECORD_SUBSTRATES,
} from '../tests/helpers/quirk-kit/substrates/records.ts'
import { PROOF_GT_AUTHZ_BUCKET_SUBSTRATES } from '../tests/helpers/quirk-kit/substrates/proof-gt-buckets.ts'
import { OOB_BROWSER_ACCESS_SUBSTRATES } from '../tests/helpers/quirk-kit/substrates/oob-browser.ts'
import { scenariosOf, type Substrate } from '../tests/helpers/quirk-kit/substrates/contract.ts'
import { createSeamPool, type SeamPool } from '../tests/helpers/quirk-kit/seam-pool.ts'
import { recipeOf, type ScenarioEntry } from '../tests/helpers/tp-scenarios/record-cell.ts'
import { InvalidTwinCell, runTwinCell } from '../tests/helpers/tp-scenarios/twin-cell.ts'
import { writeFileAtomic } from './lib/atomic-write.mts'
import { type ShapeAxis, type ShapeProjection, projectKisToScenario } from './lib/kis-shape.mts'
import {
  type ProofGtCassetteV1,
  type ProofGtReplayVerdict,
  readProofGtCassettes,
  replayCassette,
} from './lib/proof-gt-cassette.mts'
import { pairAccounting, type PairRow } from './lib/proof-gt-pair-accounting.mts'
import {
  exportRecallRepros,
  renderReproExport,
  ReproExportError,
} from './lib/proof-gt-repro-export.mts'
import {
  type CaseRecord,
  privateReport,
  publicSummary,
  writePrivateReport,
} from './lib/public-summary.mts'
import {
  bodyHash16,
  decodeTpScenarioBytes,
  PROOF_GT_REJECT_BUCKETS,
  serializeCanonical,
  type TpScenario,
} from './lib/tp-scenario.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DEFAULT_REGISTRY = join(REPO_ROOT, 'tests', 'parity', 'tp-scenarios')
/** A distiller error whose message is a fixed string (safe to print). */
class DistillError extends Error {
  override name = 'DistillError'
}

const defaultCassettes = (): string =>
  join(homedir(), '.cache', 'kovo', 'proof-gt-cassettes', 'latest.jsonl.gz')

/** Access substrates a distilled scenario may be realized on (catalog order; first runnable match wins). */
const ACCESS_SUBSTRATES: readonly Substrate[] = [
  ...RECORD_SUBSTRATES,
  ...MIGRATED_RECORD_SUBSTRATES,
  ...RBAC_SUBSTRATES,
  ...MIGRATED_RBAC_SUBSTRATES,
  ...OOB_BROWSER_ACCESS_SUBSTRATES,
  ...PROOF_GT_AUTHZ_BUCKET_SUBSTRATES,
  ...DISTILL_RECORD_SUBSTRATES,
  ...DISTILL_RBAC_SUBSTRATES,
]

// ---- realization + fidelity -----------------------------------------------------------------------------------------

/** Closed per-scenario distill outcomes (public counters; never carry a case value). */
export type FidelityOutcome =
  | 'fidelity_pass'
  | 'no_substrate'
  | 'no_recipe'
  | 'invalid_cell'
  | 'vuln_bucket_mismatch'
  | 'clean_breach'

export type Realization =
  | { readonly kind: 'realized'; readonly entry: ScenarioEntry }
  | { readonly kind: 'unrealized'; readonly outcome: 'no_substrate' | 'no_recipe' }

/**
 * Realize a projection on the first registry substrate serving the same flaw shape (family, defect, codec, roles) with
 * the projection's wire levels, PK shape, and status; the substrate keeps its own clean deltas (the twins its app can
 * actually restore).
 */
export function realizeScenario(projected: TpScenario): Realization {
  const shaped = ACCESS_SUBSTRATES.filter(
    s =>
      s.family === projected.family &&
      s.defect === projected.defect &&
      s.codec === projected.substrate &&
      s.roles === projected.roles,
  )
  if (shaped.length === 0) return { kind: 'unrealized', outcome: 'no_substrate' }
  for (const base of shaped) {
    const substrate: Substrate = {
      ...base,
      wire: [projected.wire],
      pk: [projected.pk],
      status: projected.status,
    }
    const [scenario] = scenariosOf(substrate)
    if (scenario === undefined) continue
    const entry: ScenarioEntry = {
      stem: bodyHash16(scenario),
      scenario,
      source: { model: 'access', substrate },
    }
    if (recipeOf(entry).kind === 'runnable') return { kind: 'realized', entry }
  }
  return { kind: 'unrealized', outcome: 'no_recipe' }
}

const KERNEL_BUCKETS: ReadonlySet<string> = new Set(PROOF_GT_REJECT_BUCKETS)

/** Real-seam bucket parity: vuln twin matches the scenario status, every clean twin rejects (0 FP). */
export async function verifyFidelity(
  pool: SeamPool,
  entry: ScenarioEntry,
): Promise<FidelityOutcome> {
  const status = entry.scenario.status
  try {
    const vuln = await runTwinCell(pool, entry, 'vuln')
    const matches =
      status.kind === 'active'
        ? vuln.prove.confirmed
        : !vuln.prove.confirmed &&
          (!KERNEL_BUCKETS.has(status.bucket) || vuln.prove.reasonCode === status.bucket)
    if (!matches) return 'vuln_bucket_mismatch'
  } catch (err) {
    if (err instanceof InvalidTwinCell) return 'invalid_cell'
    if (err instanceof Error && status.kind === 'active') return 'vuln_bucket_mismatch'
    throw err
  }
  try {
    const clean = await runTwinCell(pool, entry, 'clean')
    if (clean.prove.confirmed) return 'clean_breach'
  } catch (err) {
    if (err instanceof InvalidTwinCell) return 'invalid_cell'
    if (err instanceof Error) return 'clean_breach'
    throw err
  }
  return 'fidelity_pass'
}

// ---- distill run ----------------------------------------------------------------------------------------------------

export interface DistillTally {
  readonly projected: number
  /** Confirmed cases `pairAccounting` does not credit (no clean twin, or one that did not reject): never promoted. */
  readonly twinGated: number
  readonly mapped: number
  readonly unmapped: ReadonlyMap<ShapeAxis, number>
  readonly scenarios: number
  readonly outcomes: ReadonlyMap<FidelityOutcome, number>
  readonly written: number
  readonly alreadyPresent: number
  /** Fidelity-passing scenarios absent from the registry, by status kind (counted with or without `--write`). */
  readonly newlyDistillable: ReadonlyMap<TpScenario['status']['kind'], number>
}

export interface DistillResult {
  readonly records: readonly CaseRecord[]
  readonly tally: DistillTally
}

const bump = <K,>(m: Map<K, number>, k: K): void => {
  m.set(k, (m.get(k) ?? 0) + 1)
}

function outcomeOf(v: ProofGtReplayVerdict): CaseRecord['outcome'] {
  switch (v.kind) {
    case 'confirmed':
      return { kind: 'confirmed' }
    case 'rejected':
      return { kind: 'rejected', reasonCode: v.rejectReason, error: null }
    case 'unreplayable':
      return { kind: 'open', error: null }
    default:
      return assertNever(v)
  }
}

function assertNever(x: never): never {
  throw new Error(`proof-gt-distill: unhandled variant ${typeof x}`)
}

function caseRecord(c: ProofGtCassetteV1, v: ProofGtReplayVerdict, startedAt: number): CaseRecord {
  return {
    caseId: c.caseId,
    appSlug: c.app,
    host: '',
    route: '',
    oracleFamily: c.oracleId,
    arm: c.isDecoy ? 'decoy' : 'provable',
    outcome: outcomeOf(v),
    durationMs: Math.max(0, Date.now() - startedAt),
    seed: 0,
  }
}

/** `path`'s bytes, or null when it does not exist. */
function readBytesOrNull(path: string): Uint8Array | null {
  try {
    return readFileSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/**
 * Publish one fidelity-passing scenario as `<registry>/<stem>.json` (power-cut recovery G11). An existing file is
 * `already_present` only when it decodes through the codec as exactly this stem: a zero-byte or torn file a power cut
 * left behind is re-distilled, never counted complete forever. `write` publishes atomically (temp + rename), so a
 * crash mid-write never leaves a torn record; without it the scenario is only `distillable`.
 */
export function publishScenario(
  registry: string,
  entry: { readonly stem: string; readonly scenario: TpScenario },
  write: boolean,
): 'already_present' | 'distillable' | 'written' {
  const path = join(registry, `${entry.stem}.json`)
  const existing = readBytesOrNull(path)
  if (existing !== null && decodeTpScenarioBytes(entry.stem, existing).ok) return 'already_present'
  if (!write) return 'distillable'
  const bytes = serializeCanonical(entry.scenario)
  const decoded = decodeTpScenarioBytes(entry.stem, new TextEncoder().encode(bytes))
  if (!decoded.ok)
    throw new DistillError(
      `proof-gt-distill: codec refused a realized scenario (${decoded.error.code})`,
    )
  writeFileAtomic(path, bytes, 0o644)
  return 'written'
}

export async function distill(opts: {
  readonly cassettes: readonly ProofGtCassetteV1[]
  readonly registry: string
  readonly write: boolean
}): Promise<DistillResult> {
  const records: CaseRecord[] = []
  const unmapped = new Map<ShapeAxis, number>()
  const realized = new Map<string, ScenarioEntry>()
  const outcomes = new Map<FidelityOutcome, number>()
  const rows: PairRow[] = []
  const projections: ShapeProjection[] = []
  let projected = 0
  let twinGated = 0
  let mapped = 0
  for (const c of opts.cassettes) {
    const startedAt = Date.now()
    const replay = replayCassette(c)
    records.push(caseRecord(c, replay.verdict, startedAt))
    rows.push({
      caseId: c.caseId,
      app: c.app,
      findingId: c.findingId,
      pairedFindingIds: c.pairedFindingIds ?? [],
      isDecoy: c.isDecoy,
      kernelOracle: replay.snapshot.oracle,
      verdictKind: replay.verdict.kind,
    })
    projections.push(projectKisToScenario(replay.snapshot, replay.verdict))
  }
  const { credited } = pairAccounting(rows)
  for (const [i, row] of rows.entries()) {
    if (row.isDecoy) continue
    projected += 1
    if (row.verdictKind === 'confirmed' && credited[i] !== true) {
      twinGated += 1
      continue
    }
    const p = projections[i]!
    if (p.kind === 'unmapped') {
      bump(unmapped, p.axis)
      continue
    }
    mapped += 1
    const r = realizeScenario(p.scenario)
    if (r.kind === 'unrealized') bump(outcomes, r.outcome)
    // One stem can be recorded confirmed and rejected (the stem excludes status): the credited confirmation decides.
    else if (realized.get(r.entry.stem)?.scenario.status.kind !== 'active')
      realized.set(r.entry.stem, r.entry)
  }
  let written = 0
  let alreadyPresent = 0
  const newlyDistillable = new Map<TpScenario['status']['kind'], number>()
  if (realized.size > 0) {
    const pool = await createSeamPool()
    try {
      for (const entry of [...realized.values()].sort((a, b) => (a.stem < b.stem ? -1 : 1))) {
        const outcome = await verifyFidelity(pool, entry)
        bump(outcomes, outcome)
        if (outcome !== 'fidelity_pass') continue
        const published = publishScenario(opts.registry, entry, opts.write)
        if (published === 'already_present') {
          alreadyPresent += 1
          continue
        }
        bump(newlyDistillable, entry.scenario.status.kind)
        if (published === 'written') written += 1
      }
    } finally {
      await pool.dispose()
    }
  }
  return {
    records,
    tally: {
      projected,
      twinGated,
      mapped,
      unmapped,
      scenarios: realized.size,
      outcomes,
      written,
      alreadyPresent,
      newlyDistillable,
    },
  }
}

/** One aggregate stdout line: closed keys (axis / outcome vocabulary) and counts only. */
export function renderDistillLine(t: DistillTally): string {
  const parts = [
    `projected=${t.projected}`,
    `twin_gated_skipped=${t.twinGated}`,
    `mapped=${t.mapped}`,
    ...[...t.unmapped.entries()]
      .sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([k, n]) => `unmapped_${k}=${n}`),
    `scenarios=${t.scenarios}`,
    ...[...t.outcomes.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, n]) => `${k}=${n}`),
    `written=${t.written}`,
    `already_present=${t.alreadyPresent}`,
    `new_active=${t.newlyDistillable.get('active') ?? 0}`,
    `new_tdd_target=${t.newlyDistillable.get('tdd_target') ?? 0}`,
  ]
  return `distill ${parts.join(' ')}\n`
}

// ---- CLI ------------------------------------------------------------------------------------------------------------

type OutputFormat = 'json' | 'md' | 'stdout'
interface CliArgs {
  readonly cassettes: string
  readonly registry: string
  readonly write: boolean
  readonly format: OutputFormat
  readonly privateReport: string | null
  /** Off-git output root of the recall-repro export (`null`: distill scenarios). */
  readonly exportRepros: string | null
}

function parseCliArgs(argv: readonly string[]): CliArgs {
  let cassettes = defaultCassettes()
  let registry = DEFAULT_REGISTRY
  let write = false
  let format: OutputFormat = 'stdout'
  let priv: string | null = null
  let exportRepros: string | null = null
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i]
    if (flag === '--write') {
      write = true
      continue
    }
    const value = argv[i + 1]
    if (value === undefined) throw new DistillError(`proof-gt-distill: missing value for ${flag}`)
    if (flag === '--cassettes') cassettes = value
    else if (flag === '--registry') registry = value
    else if (flag === '--private-report') priv = value
    else if (flag === '--export-repros') exportRepros = resolve(value)
    else if (flag === '--format') {
      if (value !== 'json' && value !== 'md' && value !== 'stdout')
        throw new DistillError('proof-gt-distill: --format must be json|md|stdout')
      format = value
    } else throw new DistillError('proof-gt-distill: unknown argument')
    i += 1
  }
  if (exportRepros !== null && (write || priv !== null || format === 'md'))
    throw new DistillError(
      'proof-gt-distill: --export-repros excludes --write, --private-report and --format md',
    )
  return { cassettes, registry, write, format, privateReport: priv, exportRepros }
}

async function main(argv: readonly string[]): Promise<number> {
  try {
    const args = parseCliArgs(argv)
    if (args.exportRepros !== null) {
      const report = await exportRecallRepros(resolve(args.cassettes), args.exportRepros)
      process.stdout.write(
        args.format === 'json' ? `${JSON.stringify(report, null, 2)}\n` : renderReproExport(report),
      )
      return report.cleanTwinGate === 'ok' ? 0 : 1
    }
    const cassettes = readProofGtCassettes(args.cassettes)
    const result = await distill({ cassettes, registry: args.registry, write: args.write })
    if (args.privateReport !== null)
      writePrivateReport(args.privateReport, privateReport(result.records))
    const out = publicSummary(result.records)
    const text =
      args.format === 'json' ? out.json : args.format === 'md' ? out.markdown : out.stdout
    process.stdout.write(text)
    process.stdout.write(renderDistillLine(result.tally))
    return 0
  } catch (err) {
    // Loader / replay errors can quote record bytes (case ids, JSON excerpts): print only the error class for them.
    const msg =
      err instanceof DistillError
        ? err.message
        : err instanceof ReproExportError
          ? `proof-gt-distill: ${err.message}`
          : `proof-gt-distill: failed (${err instanceof Error ? err.name : 'unknown'})`
    process.stderr.write(`${msg}\n`)
    return 2
  }
}

const entry = process.argv[1]
if (entry && existsSync(entry) && pathToFileURL(realpathSync(entry)).href === import.meta.url) {
  void main(process.argv.slice(2)).then(code => {
    process.exitCode = code
  })
}
