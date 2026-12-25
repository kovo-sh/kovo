/**
 * The failure-class ledger (`<state>/merge-train-failure-classes.json`): its row types, look-back window and readers.
 * merge-train-failure-classes.mts is the only writer (module doc there); `readRecentTestFailures` serves the
 * pre-enqueue selection (gate-failure-history.mts).
 *
 * A leaf (node builtins only) on purpose: the writer's import graph reaches the dispatcher and merge-batch modules, and
 * gate-failure-history.mts sits in the gate selector's static closure (`gateSelectorFiles`), so importing the writer
 * there would make every one of those modules selector code.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

/** The look-back window of TRAIN-SPEED-2: failures settled in the last 24h. */
const REPEAT_WINDOW_MS = 24 * 60 * 60 * 1000
export const LEDGER_FILE = 'merge-train-failure-classes.json'

export interface FailureClass {
  readonly key: string
  readonly label: string
  readonly files: readonly string[]
  /** The failing test file of a test-failure class; null for any other failure. */
  readonly test: string | null
}
export interface Observation {
  readonly branch: string
  readonly sha: string
  readonly status: string
  /** The ticket's settlement time (`updatedAt`). */
  readonly at: string
  readonly logPath: string | null
  readonly classes: readonly FailureClass[]
}
interface FiledClass {
  readonly key: string
  readonly backlogId: string
  readonly filedAt: string
}
interface Ledger {
  observations: Observation[]
  filed: FiledClass[]
}

/** A row on disk: one written before the `test` field names its test only as the label's last `test="<file>"` part. */
type StoredClass = Omit<FailureClass, 'test'> & { readonly test?: string | null }

function upgradeClass(c: StoredClass): FailureClass {
  if (c.test !== undefined) return { ...c, test: c.test }
  const [file] = c.files
  const named = file !== undefined && c.label.endsWith(` test=${JSON.stringify(file)}`)
  return { ...c, test: named ? file : null }
}

export const inRepeatWindow = (at: string, nowMs: number): boolean =>
  nowMs - Date.parse(at) < REPEAT_WINDOW_MS

/** The ledger (a missing file is an empty one). Throws on a malformed file. */
export function readLedger(file: string): Ledger {
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { observations: [], filed: [] }
    throw err
  }
  const raw = JSON.parse(text) as Partial<Ledger> | null
  if (!Array.isArray(raw?.observations) || !Array.isArray(raw.filed))
    throw new Error(`${file}: malformed failure-class ledger (observations/filed must be arrays)`)
  const observations = raw.observations.map(o => ({ ...o, classes: o.classes.map(upgradeClass) }))
  return { observations, filed: raw.filed }
}

/** A test file that failed `branch`'s merge gate. */
export interface RecentTestFailure {
  readonly branch: string
  readonly test: string
}

/**
 * Every test failure of a GATE_FAILED ticket settled inside the window, whatever became of its branch since (a landing
 * never erases an observation). Reads without the ledger lock: the writer publishes by atomic rename. Throws on a
 * malformed ledger.
 */
export function readRecentTestFailures(stateDir: string, nowMs: number): RecentTestFailure[] {
  return readLedger(join(stateDir, LEDGER_FILE))
    .observations.filter(o => o.status === 'GATE_FAILED' && inRepeatWindow(o.at, nowMs))
    .flatMap(o => o.classes.flatMap(c => (c.test ? [{ branch: o.branch, test: c.test }] : [])))
}
