/**
 * Recall sprint lock (MASTER-PLAN-ASAP a). While `<state>/recall-sprint-lock.json` (default
 * `~/.config/kovo/recall-sprint-lock.json`) exists with `"active": true`, the backlog drainer claims only rows serving
 * the Master-Plan / recall streams: `p0` rows, `recall`-track rows, and the lease-rebase / infra stream families in
 * `SPRINT_STREAM_PREFIXES`. Every other pull (P1/P2 QA, quarry, c60, slow-test, flake-test, ...) is paused — skipped
 * with a `recall_sprint_lock` reason — until the file is removed or set to `"active": false`.
 *
 * An absent file is inactive. A present file that is not a JSON object with a boolean `active` reads as ACTIVE (fail
 * closed: the operator evidently meant to lock), and the skip reason names the parse problem so it is visible.
 */
import { join } from 'node:path'
import { readFileTextOrNull } from './file-lock.mts'

const RECALL_SPRINT_LOCK_FILE = 'recall-sprint-lock.json'

/** Backlog stream-id families the sprint keeps draining (Master-Plan lease-rebase chains and infra streams). */
const SPRINT_STREAM_PREFIXES: readonly string[] = Object.freeze([
  'lease-rebase-c9',
  'lease-rebase-k2',
  'lease-rebase-guard-audit',
  'lease-rebase-feat-',
  'infra-',
])

export type RecallSprintLock =
  | { readonly kind: 'inactive' }
  | { readonly kind: 'active'; readonly path: string; readonly problem: string | null }

const SPRINT_LOCK_INACTIVE: RecallSprintLock = Object.freeze({ kind: 'inactive' })

/** The sprint lock under the drainer's state root (`resolveFleetPaths().stateDir`). */
export function readRecallSprintLock(stateDir: string): RecallSprintLock {
  const path = join(stateDir, RECALL_SPRINT_LOCK_FILE)
  const text = readFileTextOrNull(path)
  if (text === null) return SPRINT_LOCK_INACTIVE
  const active = (problem: string | null): RecallSprintLock => ({ kind: 'active', path, problem })
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch (err) {
    return active(`unparseable: ${(err as Error).message}`)
  }
  const flag = doc && typeof doc === 'object' ? (doc as { active?: unknown }).active : undefined
  if (typeof flag !== 'boolean') return active('missing boolean "active"')
  return flag ? active(null) : SPRINT_LOCK_INACTIVE
}

interface SprintRow {
  readonly id: string
  readonly track: string
  readonly priority: string
  readonly briefPath?: string
}

/** True when an active sprint lock still admits `row`. */
function sprintAdmits(row: SprintRow): boolean {
  return (
    row.priority === 'p0' ||
    row.track === 'recall' ||
    SPRINT_STREAM_PREFIXES.some(prefix => row.id.startsWith(prefix))
  )
}

/** The skip record for a row an active sprint lock pauses; null when the lock is inactive or admits the row. */
export function sprintLockSkip(
  row: SprintRow,
  lock: RecallSprintLock,
): { id: string; file: string; reason: string } | null {
  if (lock.kind === 'inactive' || sprintAdmits(row)) return null
  const why = lock.problem ? ` (${lock.problem})` : ''
  const reason = `recall_sprint_lock: paused ${row.priority} ${row.track} row${why}`
  return { id: row.id, file: row.briefPath ?? lock.path, reason }
}
