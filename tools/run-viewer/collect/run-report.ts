/**
 * Finds the benchmark report that scored a run. For a large app it lies beside the app's folder, some levels above the
 * run's own (`<app>/report.json` for `<app>/white_box/agentic/data`). A report above a run may be about other runs, so
 * only one that names this run counts.
 */
import { lstatSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { readRegularFile } from './redact-copy.ts'

export const REPORT_FILE = 'report.json'
/** The deepest layout a benchmark writes. */
const LEVELS_ABOVE = 4
const RUN_ID_FIELDS: ReadonlySet<string> = new Set(['runId', 'run_id'])

/** Whether `text` is JSON with this run's ID in a `runId` or `run_id` field, however deep. */
export function namesRun(text: string, runId: string): boolean {
  if (!text.includes(runId)) return false
  let report: unknown
  try {
    report = JSON.parse(text)
  } catch {
    return false // cut short or still being written: it names no run yet
  }
  const open = [report]
  for (let value = open.pop(); value !== undefined; value = open.pop()) {
    if (value === null || typeof value !== 'object') continue
    for (const [name, inner] of Object.entries(value)) {
      if (inner === runId && RUN_ID_FIELDS.has(name)) return true
      if (inner !== null && typeof inner === 'object') open.push(inner)
    }
  }
  return false
}

const isFile = (path: string): boolean =>
  lstatSync(path, { throwIfNoEntry: false })?.isFile() ?? false

/** One that cannot be read is no reason to leave the run itself behind. */
function isReportOf(path: string, runId: string): boolean {
  if (!isFile(path)) return false
  try {
    return namesRun(readRegularFile(path).toString('utf8'), runId)
  } catch (error) {
    console.error(`passed over the report ${path}: ${String(error)}`)
    return false
  }
}

/** The nearest report in `source` or above it that names the run, never at or above `workRoot`; null when none does. */
export function findReportNaming(source: string, runId: string, workRoot: string): string | null {
  let dir = source
  for (let level = 0; level <= LEVELS_ABOVE && dir !== workRoot; level += 1) {
    const path = join(dir, REPORT_FILE)
    if (isReportOf(path, runId)) return path
    if (dirname(dir) === dir) return null
    dir = dirname(dir)
  }
  return null
}
