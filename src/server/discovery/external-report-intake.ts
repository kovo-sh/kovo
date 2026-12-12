/**
 * Operator `--report <path>` external intake (c56 M11b): an external scanner / audit report reaches the agents ONLY as
 * one file on the run-shared plane (`/kovo-shared/external-report.<ext>`), copied by the OS (`copyFileAtomic`: never
 * buffered in this process, never inlined into a prompt or the KV prefix, no byte ceiling of its own). Workers slice
 * it with `rg` / `jq` like any plane doc; every entry is an UNVERIFIED hypothesis that still has to be proven through
 * `kovo-run --prove` and the untouched confirmation kernel (the report is never a verdict or a coverage obligation).
 *
 * Benchmark firewall: `stampExternalReportIntake` writes the durable `run.external_report_intake` run event carrying
 * `scoredBenchmarkEligible: false` before the run starts, so a report-assisted run is permanently marked in its own
 * `kovo.sqlite` and can never be scored as an unassisted run. The intake is independent of `KOVO_VARIANT_LEADS_PATH`
 * (the sanctioned assisted-arm `/surface/` leads), which it neither reads nor sets.
 */
import { rmSync, statSync } from 'node:fs'
import { extname, isAbsolute, join } from 'node:path'
import { copyFileAtomic, SHARED_FILE_MODE } from '../core/scratch/shared-plane-files.ts'
import type { Store } from '../store.ts'

export const EXTERNAL_REPORT_INTAKE_EVENT = 'run.external_report_intake'
const DOC_STEM = 'external-report'

/** `external-report` + the source's lower-cased alphanumeric extension (any other extension is dropped). */
function sharedDocFor(sourcePath: string): string {
  const ext = extname(sourcePath).toLowerCase()
  return /^\.[a-z0-9]+$/.test(ext) ? `${DOC_STEM}${ext}` : DOC_STEM
}

export interface ExternalReportIntake {
  /** Absolute host path of the operator's report (host-side only; never mounted or shown to a worker). */
  readonly sourcePath: string
  /** Plane doc name (`external-report` + the source's alphanumeric extension, if any). */
  readonly sharedDoc: string
  readonly bytes: number
  /** A report-assisted run is never benchmark-eligible (durable provenance; see module doc). */
  readonly scoredBenchmarkEligible: false
  readonly disposition: 'unverified_hypotheses'
}

/** Validate an operator `--report` path (absolute, regular file) and describe its intake; throws on anything else. */
export function inspectExternalReport(path: string): ExternalReportIntake {
  if (!isAbsolute(path)) throw new Error('--report: path must be absolute')
  let st
  try {
    st = statSync(path)
  } catch (err) {
    throw new Error(`--report: ${(err as NodeJS.ErrnoException).code ?? 'stat failed'}: ${path}`)
  }
  if (!st.isFile()) throw new Error(`--report: not a regular file: ${path}`)
  return {
    sourcePath: path,
    sharedDoc: sharedDocFor(path),
    bytes: st.size,
    scoredBenchmarkEligible: false,
    disposition: 'unverified_hypotheses',
  }
}

/** Durably stamp the run's report provenance (`scoredBenchmarkEligible: false`) as a run event. */
export function stampExternalReportIntake(
  storage: Pick<Store, 'event'>,
  runId: string,
  intake: ExternalReportIntake,
): void {
  storage.event(
    runId,
    EXTERNAL_REPORT_INTAKE_EVENT,
    `External report intake (${intake.bytes} bytes) at /kovo-shared/${intake.sharedDoc}: unverified hypotheses; ` +
      'this run is not benchmark-eligible.',
    { ...intake },
  )
}

/** The run's stamped intake, or `null` when the run had no `--report`; a malformed stamp throws (fail closed). */
export function readExternalReportIntake(
  storage: Pick<Store, 'client'>,
  runId: string,
): ExternalReportIntake | null {
  const row = storage.client
    .prepare(`SELECT detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id DESC LIMIT 1`)
    .get(runId, EXTERNAL_REPORT_INTAKE_EVENT) as { detail?: string } | undefined
  if (row === undefined) return null
  const d = JSON.parse(row.detail ?? 'null') as Partial<ExternalReportIntake> | null
  if (
    !d ||
    typeof d.sourcePath !== 'string' ||
    typeof d.sharedDoc !== 'string' ||
    typeof d.bytes !== 'number' ||
    d.scoredBenchmarkEligible !== false ||
    d.disposition !== 'unverified_hypotheses' ||
    !isAbsolute(d.sourcePath) ||
    d.sharedDoc !== sharedDocFor(d.sourcePath) // the plane doc name is derived, never trusted from the row
  ) {
    throw new Error(`${EXTERNAL_REPORT_INTAKE_EVENT}: malformed provenance stamp for run ${runId}`)
  }
  return d as ExternalReportIntake
}

/**
 * Copy the stamped report into the run-shared plane's host dir; throws if the source drifted from its stamped size
 * (the agents must see exactly the report the provenance stamp describes).
 */
export function stageExternalReport(intake: ExternalReportIntake, sharedDir: string): void {
  const dest = join(sharedDir, intake.sharedDoc)
  const copied = copyFileAtomic(intake.sourcePath, dest, SHARED_FILE_MODE)
  if (copied !== intake.bytes) {
    rmSync(dest, { force: true })
    throw new Error(
      `--report: source changed since intake (${intake.bytes} -> ${copied} bytes); refusing to stage it`,
    )
  }
}
