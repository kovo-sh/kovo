/**
 * What Kovo's server may ask the lab copy gate (`src/server/runtime/lab-copy-gate/`), and what the gate answers. The gate
 * holds the Docker socket and does not trust the server, so a request can only point at things the gate already knows: a
 * lab that `kovo lab boot` recorded, or an id the gate gave out. No request has a field for an image, a command, a mount,
 * a network or a container, and one with a field this file does not name is refused.
 *
 * One request is one `POST /` with a JSON body; every answer is one JSON object, told apart by `kind`. Only the answer
 * to a `read` has lines before that object ({@link LabCopyReadLine}), so that neither side ever holds the rows.
 * Requests take turns, and an interim `102 Processing` says that a request has its turn. A `freeze` that pauses the lab
 * sends two more: when the lab begins to stand still, and when it goes on. The gate sets no time limit: a `copy` is
 * answered once its app answers HTTP or a container of it stops, so a caller decides how long it waits for an app that
 * does neither. Hanging up ends the request: the lab goes on, all that the request made is removed, and the next
 * request has its turn.
 */

/** The name `kovo lab boot` recorded a lab under: its compose project. The label `sh.kovo.lab-copy` holds it. */
export type LabName = string & { readonly __labName: true }
/** The gate's id of one frozen data set. */
export type FrozenId = string & { readonly __frozenId: true }
/** The gate's id of one running copy. */
export type CopyId = string & { readonly __copyId: true }

/** What a `remove` takes away, always with everything made from it. */
export type LabCopyRemoval =
  | { readonly kind: 'copy'; readonly copy: CopyId }
  /** The frozen data and every copy started from it. */
  | { readonly kind: 'frozen'; readonly frozen: FrozenId }
  /** Everything the gate made for this lab, also what a request made whose answer never arrived. */
  | { readonly kind: 'lab'; readonly lab: LabName }

export type LabCopyRequest =
  /** Pause the lab for a moment, copy its data, let it go on. */
  | { readonly kind: 'freeze'; readonly lab: LabName }
  /** Start one closed copy of the lab from data frozen earlier. */
  | { readonly kind: 'copy'; readonly frozen: FrozenId }
  /** Every row a copy holds at one moment, its app standing still. There is no way to ask for a row of the live lab. */
  | { readonly kind: 'read'; readonly copy: CopyId }
  /**
   * Asked by a caller whose request got no answer because the gate ended: what became of the work on this lab. It is answered at
   * once, by the gate that runs now, with `out_of_memory` or with `not_known`.
   */
  | { readonly kind: 'lost'; readonly lab: LabName }
  | { readonly kind: 'remove'; readonly what: LabCopyRemoval }

/** The rows of one question to a database's own catalog, each cell under the name the reader gave it. */
export type LabCopyCatalogRows = readonly Readonly<Record<string, string | null>>[]

/**
 * What a database says about its tables: without their keys no row has a name, and without their types no cell a meaning.
 * As raw as the rows are: the four catalog reads of `src/server/runtime/lab/db-engine/`, which both sides know.
 */
export interface LabCopyCatalog {
  readonly columns: LabCopyCatalogRows
  readonly primaryKeys: LabCopyCatalogRows
  readonly foreignKeys: LabCopyCatalogRows
  readonly uniqueKeys: LabCopyCatalogRows
}

export interface LabCopyDatabase {
  readonly engine: 'postgres' | 'mysql' | 'mariadb' | 'sqlite'
  /** The database's name; for SQLite the path of its file in the app's container. */
  readonly name: string
  readonly catalog: LabCopyCatalog
  /** Tables the database names but does not let the login read. A lab that has one is not frozen. */
  readonly unreadable: readonly string[]
}

/** One table of a copy. Every name and cell is the lab's own text: untrusted. */
export interface LabCopyTable {
  readonly name: string
  readonly columns: readonly string[]
}

/**
 * What stands in the lines of a `read` between the rows: which database is next, and which tables the rows after this line are
 * of. Every other line is one row, a JSON array as the database's own client printed it: first the place of its table in
 * `tables`, then `cells` cells as text, SQL `NULL` as `null`: those of the table's `columns`, and `null` after them.
 * The last line of every answer is the {@link LabCopyAnswer} itself. Without one the rows are not whole.
 */
export type LabCopyReadLine =
  | ({ readonly kind: 'database' } & LabCopyDatabase)
  | { readonly kind: 'rows_of'; readonly tables: readonly LabCopyTable[]; readonly cells: number }

/** Why the gate did not do what it was asked. Nothing the request made is left, and the lab goes on. */
export type LabCopyRefusalKind =
  | 'malformed_request'
  /** The record of `kovo lab boot` cannot be read, or is not in its form. */
  | 'record_unreadable'
  | 'lab_not_recorded'
  | 'unknown_frozen'
  | 'unknown_copy'
  | 'lab_not_running'
  /** The lab runs something beside one app and one database (what Kovo puts into every lab does not count). */
  | 'other_service'
  | 'no_database_on_disk'
  | 'data_in_memory'
  /** Data in a folder of the computer, which a pause of the lab does not hold still. */
  | 'data_on_host_path'
  | 'shared_with_another_container'
  /** The original has a right or setting the gate does not give to a copy. */
  | 'setting_not_copied'
  | 'unsafe_name'
  | 'database_not_answering'
  /** No login the lab names is shown everything, so nobody can tell whether a copy holds it all. */
  | 'data_not_all_visible'
  /** The app was stopped while it held a table back, so its rows cannot be counted before it goes on. */
  | 'data_locked'
  /** A SQLite file is broken, or its app writes in a way that leaves no safe moment to copy it. */
  | 'data_unsafe_to_copy'
  /** Something else let a container of the lab go on, or restarted it, while its data was copied. */
  | 'pause_broken'
  /** The copy does not hold what the original held. */
  | 'copy_differs'
  | 'copy_did_not_start'
  | 'too_little_memory'
  | 'too_little_disk'
  /** The gate itself ran out of its memory while it worked on this lab, by the engine's own word, and was started again. */
  | 'out_of_memory'
  /** The engine did not make the copy's network as closed as it was told to. */
  | 'network_not_closed'
  | 'engine_error'

/** `reason` is one plain sentence of the gate's own; it never quotes the lab or the request. */
export type LabCopyRefusal = {
  readonly [K in LabCopyRefusalKind]: { readonly kind: K; readonly reason: string }
}[LabCopyRefusalKind]

export type LabCopyAnswer =
  | {
      readonly kind: 'frozen'
      readonly frozen: FrozenId
      /** How long the lab stood still. */
      readonly pausedMs: number
      readonly copiedBytes: number
      /** Folders the app keeps in memory only: no copy has what is in them. The lab's own text: untrusted. */
      readonly startsEmpty: readonly string[]
      /**
       * SQLite files in the app's container that are no data of the app, such as a fixture of a package: a copy has them, but
       * nobody looked whether they are whole, and `read` does not show them. The lab's own text: untrusted.
       */
      readonly leftOut: readonly string[]
      /**
       * SQLite databases of the app that SQLite's own check could not look at whole, because it needs something only the app has,
       * such as a sort order of its own. A copy has them as they are. The lab's own text: untrusted.
       */
      readonly notChecked: readonly string[]
    }
  | {
      readonly kind: 'copied'
      readonly copy: CopyId
      /** Where the server reaches the copy's app: a plain TCP relay on the network the copies share with the server. */
      readonly reach: { readonly host: string; readonly port: number }
    }
  /** Every row stands in the lines before this one. */
  | {
      readonly kind: 'rows'
      /** False: the server shows its login only a part, so there may be databases, tables or columns that are not here. */
      readonly everyDatabase: boolean
    }
  | { readonly kind: 'removed' }
  /** To `lost`: the gate that runs now knows of no work on this lab that ended for want of memory. */
  | { readonly kind: 'not_known' }
  | LabCopyRefusal

export type LabCopyRequestRead =
  | { readonly kind: 'request'; readonly request: LabCopyRequest }
  | Extract<LabCopyRefusal, { readonly kind: 'malformed_request' }>

/** `value` when it is an object with exactly the keys `keys`. */
function exactly(value: unknown, keys: readonly string[]): Record<string, unknown> | null {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return null
  const own = Object.keys(value)
  return own.length === keys.length && keys.every(key => own.includes(key))
    ? (value as Record<string, unknown>)
    : null
}

const LOWER_HEX = '0123456789abcdef'
const LAB_NAME_CHARS = 'abcdefghijklmnopqrstuvwxyz0123456789_-'
const madeOf = (value: unknown, chars: string): value is string =>
  typeof value === 'string' && value !== '' && [...value].every(char => chars.includes(char))

/** The gate's ids: 16 random bytes in lowercase hex. */
const isGateId = (value: unknown): boolean => madeOf(value, LOWER_HEX) && value.length === 32
export const isFrozenId = (value: unknown): value is FrozenId => isGateId(value)
export const isCopyId = (value: unknown): value is CopyId => isGateId(value)
/** A compose project name. */
export const isLabName = (value: unknown): value is LabName =>
  madeOf(value, LAB_NAME_CHARS) && !value.startsWith('-') && !value.startsWith('_')

function removalOf(value: unknown): LabCopyRemoval | null {
  const copy = exactly(value, ['kind', 'copy'])
  if (copy?.kind === 'copy' && isCopyId(copy.copy)) return { kind: 'copy', copy: copy.copy }
  const frozen = exactly(value, ['kind', 'frozen'])
  if (frozen?.kind === 'frozen' && isFrozenId(frozen.frozen))
    return { kind: 'frozen', frozen: frozen.frozen }
  const lab = exactly(value, ['kind', 'lab'])
  if (lab?.kind === 'lab' && isLabName(lab.lab)) return { kind: 'lab', lab: lab.lab }
  return null
}

function requestOf(value: unknown): LabCopyRequest | null {
  const ofLab = exactly(value, ['kind', 'lab'])
  if (ofLab !== null && isLabName(ofLab.lab)) {
    if (ofLab.kind === 'freeze') return { kind: 'freeze', lab: ofLab.lab }
    if (ofLab.kind === 'lost') return { kind: 'lost', lab: ofLab.lab }
  }
  const copy = exactly(value, ['kind', 'frozen'])
  if (copy?.kind === 'copy' && isFrozenId(copy.frozen)) return { kind: 'copy', frozen: copy.frozen }
  const read = exactly(value, ['kind', 'copy'])
  if (read?.kind === 'read' && isCopyId(read.copy)) return { kind: 'read', copy: read.copy }
  const remove = exactly(value, ['kind', 'what'])
  const what = remove?.kind === 'remove' ? removalOf(remove.what) : null
  return what === null ? null : { kind: 'remove', what }
}

/** The request in one body, or why it is none. */
export function readLabCopyRequest(body: string): LabCopyRequestRead {
  const malformed = (reason: string): LabCopyRequestRead => ({ kind: 'malformed_request', reason })
  let value: unknown
  try {
    value = JSON.parse(body)
  } catch {
    return malformed('The request is not JSON.')
  }
  const request = requestOf(value)
  return request === null
    ? malformed(
        'The request is not one of freeze, copy, read, lost or remove with exactly the fields each of them has.',
      )
    : { kind: 'request', request }
}
