/**
 * Exercise selection + the graduate-on-green ledger behind `scripts/run-micro-exercises.ts`.
 *
 * Ledger: an exercise graduates the instant it settles vuln TP + clean TN with zero engine errors; a later real red
 * verdict (FN / FP) demotes it back to the frontier. Writes are atomic (same-dir tmp + rename); an unreadable or
 * malformed ledger fails closed instead of silently re-running (or skipping) everything.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { resolveExercises } from '../../tests/fixtures/micro-exercises/registry.ts'
import type { MicroExercise } from '../../tests/fixtures/micro-exercises/types.ts'
import { atomicWriteJsonSync } from './atomic-json.mts'

export const GRADUATION_LEDGER_FILE = 'micro-exercises-graduation.json'

/** `--only` selection (default: the whole registry) narrowed by the `--filter` id substring. */
export function selectExercises(
  registry: readonly MicroExercise[],
  only: string | undefined,
  filter: string | undefined,
): MicroExercise[] {
  const picked = only === undefined ? [...registry] : resolveExercises(registry, only.split(','))
  if (filter === undefined) return picked
  const kept = picked.filter(ex => ex.id.includes(filter))
  if (kept.length === 0) throw new Error(`--filter '${filter}' matches no exercise`)
  return kept
}

export interface GraduationEntry {
  readonly id: string
  readonly graduatedAtIso: string
  readonly graduatedSha: string
  readonly elapsedSec: number
  readonly timeToConfirmSec: number | null
  readonly spendUsd: number
}

export interface GraduationLedger {
  readonly version: 1
  readonly entries: Readonly<Record<string, GraduationEntry>>
}

/** The settled-exercise fields graduation reads (a `MicroDoneRecord` satisfies it). */
export interface GraduationOutcome {
  readonly exercise: string
  readonly vulnVerdict: 'TP' | 'FN'
  /** A vuln confirmation landed under an expected oracle id; `null` when the exercise declares none. */
  readonly onTarget: boolean | null
  readonly cleanVerdict: 'TN' | 'FP' | 'incomplete'
  readonly engineErrors: readonly string[]
  readonly elapsedSec: number
  readonly timeToConfirmSec: number | null
  readonly spendUsd: number
}

/** `${KOVO_STATE_DIR:-~/.config/kovo}/micro-exercises-graduation.json`. */
export function defaultLedgerPath(env: NodeJS.ProcessEnv): string {
  return join(
    env.KOVO_STATE_DIR?.trim() || join(homedir(), '.config', 'kovo'),
    GRADUATION_LEDGER_FILE,
  )
}

/** A missing ledger is empty; an unreadable / malformed one throws (fail closed). */
export function readLedger(path: string): GraduationLedger {
  if (!existsSync(path)) return { version: 1, entries: {} }
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as Partial<GraduationLedger>
  if (parsed.version !== 1 || typeof parsed.entries !== 'object' || parsed.entries === null)
    throw new Error(`graduation ledger ${path} is malformed (expected { version: 1, entries })`)
  return { version: 1, entries: parsed.entries }
}

function writeLedger(path: string, ledger: GraduationLedger): void {
  mkdirSync(dirname(path), { recursive: true })
  atomicWriteJsonSync(path, ledger)
}

export type GraduationChange = 'graduated' | 'demoted' | 'unchanged'

/**
 * Graduation requires an on-target TP (never a confirmation under an unexpected oracle) and a completed TN with zero
 * engine errors. A reported FN, an off-target TP, or an FP demotes.
 */
export function applyOutcome(
  path: string,
  outcome: GraduationOutcome,
  graduatedSha: string,
  nowIso: string,
): GraduationChange {
  const green =
    outcome.vulnVerdict === 'TP' &&
    outcome.onTarget !== false &&
    outcome.cleanVerdict === 'TN' &&
    outcome.engineErrors.length === 0
  const red =
    outcome.vulnVerdict === 'FN' || outcome.onTarget === false || outcome.cleanVerdict === 'FP'
  if (!green && !red) return 'unchanged'
  const ledger = readLedger(path)
  if (red && !(outcome.exercise in ledger.entries)) return 'unchanged'
  const entries = { ...ledger.entries }
  if (red) delete entries[outcome.exercise]
  else
    entries[outcome.exercise] = {
      id: outcome.exercise,
      graduatedAtIso: nowIso,
      graduatedSha,
      elapsedSec: outcome.elapsedSec,
      timeToConfirmSec: outcome.timeToConfirmSec,
      spendUsd: outcome.spendUsd,
    }
  writeLedger(path, { version: 1, entries })
  return red ? 'demoted' : 'graduated'
}

/** Clear every entry (`ids === 'all'`) or just `ids`; returns the ids actually removed. */
export function resetGraduation(path: string, ids: 'all' | readonly string[]): string[] {
  const ledger = readLedger(path)
  const removed = Object.keys(ledger.entries).filter(id => ids === 'all' || ids.includes(id))
  if (removed.length === 0) return []
  const entries = Object.fromEntries(
    Object.entries(ledger.entries).filter(([id]) => !removed.includes(id)),
  )
  writeLedger(path, { version: 1, entries })
  return removed
}

/** Split a selection into the un-graduated frontier and the graduated entries it skips. */
export function partitionFrontier(
  exercises: readonly MicroExercise[],
  ledger: GraduationLedger,
): { readonly frontier: MicroExercise[]; readonly graduated: GraduationEntry[] } {
  const frontier = exercises.filter(ex => !(ex.id in ledger.entries))
  const graduated = exercises.flatMap(ex => ledger.entries[ex.id] ?? [])
  return { frontier, graduated }
}

/** The commit a graduation is pinned to (the repo containing this script). */
export function headSha(): string {
  return execFileSync('git', ['rev-parse', 'HEAD'], {
    cwd: dirname(fileURLToPath(import.meta.url)),
    encoding: 'utf8',
  }).trim()
}

/** `--reset-graduation ex1,<id>`: resolved full ids (unknown selector throws). */
export const resetIds = (registry: readonly MicroExercise[], selectors: string): string[] =>
  resolveExercises(registry, selectors.split(',')).map(ex => ex.id)

/** Graduate / demote each settled exercise in `ledgerPath`, pinned to this checkout's HEAD (resolved once). */
export function graduationRecorder(
  ledgerPath: string,
  sha: () => string = headSha,
): (outcome: GraduationOutcome) => void {
  let head: string | null = null
  return outcome => {
    const change = applyOutcome(ledgerPath, outcome, (head ??= sha()), new Date().toISOString())
    if (change !== 'unchanged')
      process.stderr.write(
        `run-micro-exercises: ${outcome.exercise} ${change} (ledger ${ledgerPath})\n`,
      )
  }
}

/** `--frontier-only`: the un-graduated exercises; one stderr line names each skipped id + its `graduatedSha`. */
export function frontierOnly(
  exercises: readonly MicroExercise[],
  ledgerPath: string,
): MicroExercise[] {
  const { frontier, graduated } = partitionFrontier(exercises, readLedger(ledgerPath))
  const skipped = graduated.map(g => `${g.id}@${g.graduatedSha}`).join(',') || '-'
  process.stderr.write(
    `run-micro-exercises: --frontier-only skipping ${graduated.length} graduated: ${skipped}\n`,
  )
  return frontier
}
