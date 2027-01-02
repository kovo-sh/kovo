/**
 * Operator `--report <path>` external intake (c56 M11b): an external scanner / audit report reaches the agents ONLY as
 * one file on the run-shared plane (`/kovo-shared/external-report.<ext>`), streamed through SHA-256 and a host-canary
 * check before publication (no full-file buffering, no inline prompt bytes, no byte ceiling of its own). Workers slice
 * it with `rg` / `jq` like any plane doc; every entry is an UNVERIFIED hypothesis that still has to be proven through
 * `kovo-run --prove` and the untouched confirmation kernel (the report is never a verdict or a coverage obligation).
 *
 * Benchmark firewall: `stampExternalReportIntake` writes the durable `run.external_report_intake` run event carrying
 * `scoredBenchmarkEligible: false` before the run starts, so a report-assisted run is permanently marked in its own
 * `kovo.sqlite` and can never be scored as an unassisted run. `--focus-report` stamps `focusReport: true` on the same
 * intake (still `scoredBenchmarkEligible: false`): the engine then boots a seeded-lead micro-run over the report.
 */
import { createHash, randomUUID } from 'node:crypto'
import {
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  openSync,
  readSync,
  renameSync,
  rmSync,
  writeSync,
} from 'node:fs'
import { extname, isAbsolute, join } from 'node:path'
import { HOST_MARKER_RE } from '../../domain/seed-recipe.ts'
import { hiddenText, hideSecrets, type RunEventWriter } from '../core/redact/hidden-text.ts'
import { SHARED_FILE_MODE } from '../core/scratch/shared-plane-files.ts'
import type { StorePart } from '../store.ts'

export const EXTERNAL_REPORT_INTAKE_EVENT = 'run.external_report_intake'
const DOC_STEM = 'external-report'
const REPORT_CHUNK_BYTES = 64 * 1024
// One valid prefix of a longer marker suffices, so retain only enough bytes for the shortest HOST_MARKER_RE match.
const HOST_MARKER_MIN_BYTES = 'kovo_tc_'.length + 16

function containsHostMarker(text: string): boolean {
  for (let at = text.indexOf('kovo_'); at !== -1; at = text.indexOf('kovo_', at + 1)) {
    if (HOST_MARKER_RE.test(text.slice(at, at + HOST_MARKER_MIN_BYTES))) return true
  }
  return false
}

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
  /** Exact content identity, kept in the host-side provenance stamp. */
  readonly sha256: string
  /** A report-assisted run is never benchmark-eligible (durable provenance; see module doc). */
  readonly scoredBenchmarkEligible: false
  readonly disposition: 'unverified_hypotheses'
  /** `--focus-report`: the run focuses on this report's leads (present only then; absent = a full scan). */
  readonly focusReport?: true
}

/** How a `--report` run boots: a full scan beside the report, or a `--focus-report` seeded-lead micro-run. */
type ExternalReportScope = 'full' | 'focus'

function intakeWithDigest(intake: ExternalReportIntake): ExternalReportIntake {
  // Keep the existing enumerable metadata shape. The stamp serializes the host-only digest explicitly.
  return Object.defineProperty(intake, 'sha256', { enumerable: false, writable: false })
}

function streamReport(path: string, stage?: { fd: number; expectedBytes: number }) {
  let fd: number
  try {
    // A pathname swapped for a FIFO must fail the regular-file check without blocking in open().
    fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK)
  } catch (err) {
    throw new Error(`--report: ${(err as NodeJS.ErrnoException).code ?? 'open failed'}: ${path}`, {
      cause: err,
    })
  }
  try {
    const stat = fstatSync(fd)
    if (!stat.isFile()) throw new Error(`--report: not a regular file: ${path}`)
    const expectedBytes = stage?.expectedBytes ?? stat.size
    const hash = createHash('sha256')
    const buffer = Buffer.allocUnsafe(REPORT_CHUNK_BYTES)
    let bytes = 0
    let carry = ''
    for (let count = readSync(fd, buffer); count !== 0; count = readSync(fd, buffer)) {
      bytes += count
      if (bytes > expectedBytes)
        throw new Error('--report: source changed since intake (size grew while reading)')
      const chunk = buffer.subarray(0, count)
      if (stage) {
        // Latin-1 preserves byte boundaries for the ASCII marker grammar, even in binary reports.
        const text = carry + chunk.toString('latin1')
        if (containsHostMarker(text))
          throw new Error('--report: host canary marker found; refusing to stage it')
        carry = text.slice(1 - HOST_MARKER_MIN_BYTES)
        for (let written = 0; written < count;) {
          const copied = writeSync(stage.fd, chunk, written, count - written)
          if (copied === 0) throw new Error('--report: staged copy write made no progress')
          written += copied
        }
      }
      hash.update(chunk)
    }
    if (bytes !== expectedBytes)
      throw new Error('--report: source changed since intake (size shrank while reading)')
    return { bytes, sha256: hash.digest('hex') }
  } finally {
    closeSync(fd)
  }
}

/** Snapshot the content identity of an absolute, regular operator `--report` file. */
export function inspectExternalReport(
  path: string,
  scope: ExternalReportScope = 'full',
): ExternalReportIntake {
  if (!isAbsolute(path)) throw new Error('--report: path must be absolute')
  return intakeWithDigest({
    sourcePath: path,
    sharedDoc: sharedDocFor(path),
    ...streamReport(path),
    scoredBenchmarkEligible: false,
    disposition: 'unverified_hypotheses',
    ...(scope === 'focus' ? { focusReport: true as const } : {}),
  })
}

/** Durably stamp the run's report provenance (`scoredBenchmarkEligible: false`) as a run event. */
export function stampExternalReportIntake(
  storage: RunEventWriter,
  runId: string,
  intake: ExternalReportIntake,
): void {
  const at = hiddenText`/kovo-shared/${hideSecrets(intake.sharedDoc, [])}`
  const focus = intake.focusReport ? ' (focus-report micro-run)' : ''
  const unscored = 'this run is not benchmark-eligible.'
  storage.event(
    runId,
    EXTERNAL_REPORT_INTAKE_EVENT,
    hiddenText`External report intake (${intake.bytes} bytes) at ${at}: unverified hypotheses${focus}; ${unscored}`,
    { ...intake, sha256: intake.sha256 },
  )
}

/** The run's stamped intake, or `null` when the run had no `--report`; a malformed stamp throws (fail closed). */
export function readExternalReportIntake(
  storage: StorePart<'client'>,
  runId: string,
): ExternalReportIntake | null {
  const row = storage.client
    .prepare(`SELECT detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id DESC LIMIT 1`)
    .get(runId, EXTERNAL_REPORT_INTAKE_EVENT) as { detail?: string } | undefined
  if (row === undefined) return null
  let d: Partial<ExternalReportIntake> | null
  try {
    d = JSON.parse(row.detail ?? 'null') as Partial<ExternalReportIntake> | null
  } catch (err) {
    throw new Error(
      `${EXTERNAL_REPORT_INTAKE_EVENT}: malformed provenance stamp for run ${runId}`,
      { cause: err },
    )
  }
  if (
    !d ||
    typeof d.sourcePath !== 'string' ||
    typeof d.sharedDoc !== 'string' ||
    typeof d.bytes !== 'number' ||
    !Number.isSafeInteger(d.bytes) ||
    d.bytes < 0 ||
    typeof d.sha256 !== 'string' ||
    !/^[a-f0-9]{64}$/.test(d.sha256) ||
    d.scoredBenchmarkEligible !== false ||
    d.disposition !== 'unverified_hypotheses' ||
    (d.focusReport !== undefined && d.focusReport !== true) ||
    !isAbsolute(d.sourcePath) ||
    d.sharedDoc !== sharedDocFor(d.sourcePath) // the plane doc name is derived, never trusted from the row
  ) {
    throw new Error(`${EXTERNAL_REPORT_INTAKE_EVENT}: malformed provenance stamp for run ${runId}`)
  }
  return intakeWithDigest({
    sourcePath: d.sourcePath,
    sharedDoc: d.sharedDoc,
    bytes: d.bytes,
    sha256: d.sha256,
    scoredBenchmarkEligible: d.scoredBenchmarkEligible,
    disposition: d.disposition,
    ...(d.focusReport === true ? { focusReport: true as const } : {}),
  })
}

/** Publish the report atomically after the copied bytes pass canary and digest checks. */
export function stageExternalReport(intake: ExternalReportIntake, sharedDir: string): void {
  const dest = join(sharedDir, intake.sharedDoc)
  const temp = join(sharedDir, `.${DOC_STEM}.${randomUUID()}.tmp`)
  const fd = openSync(temp, 'wx', 0o600)
  try {
    try {
      const { sha256 } = streamReport(intake.sourcePath, { fd, expectedBytes: intake.bytes })
      if (sha256 !== intake.sha256) {
        throw new Error(
          '--report: source changed since intake (SHA-256 mismatch); refusing to stage it',
        )
      }
      fchmodSync(fd, SHARED_FILE_MODE)
    } finally {
      closeSync(fd)
    }
    renameSync(temp, dest)
  } finally {
    rmSync(temp, { force: true })
  }
}
