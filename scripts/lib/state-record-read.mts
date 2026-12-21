/**
 * The one owner-judging reader of a JSON state record under the state dir (QA bug-hunt 36a0da537;
 * static-invariants/state-record-single-reader.mts).
 *
 * Writers publish records by tmp write + rename without fsync, so a host crash can leave one torn or zero-length.
 * Before this module four readers parsed such a record bare: the parse threw before the owner / liveness check, nothing
 * ever rewrote or pruned the record, and the reader wedged for good. Now:
 * - `readStateRecord` yields a typed read: `parsed` (shape-checked by the caller's decoder), `absent`, or
 *   `unreadable` (torn, zero-length, malformed); any other I/O error surfaces;
 * - `judgeUnreadableOwner` judges the writer an unreadable record still names: the `{ pid, owner }` the record text
 *   itself carries when it still parses, else the caller's fallback (the pid its file name embeds, or an owner the
 *   caller read elsewhere). A `dead` writer means the record is abandoned (prune or rewrite it), a `live` one holds,
 *   and a record naming no writer is `unjudgeable` (the caller fails closed);
 * - `recordOwnerLive` is the boot-safe owner judgment every caller shares (`isPidAlive` + `sameOwner`: a pid reused
 *   after a reboot or on this boot is dead). A pid from a file name carries no identity: it keeps the legacy PID probe,
 *   so a reused pid holds (fail closed) and only a gone pid reads dead.
 */
import { readFileSync } from 'node:fs'
import {
  type BootIdentity,
  legacyPidOnlyAlive,
  type OwnerAlive,
  parseBootIdentity,
  sameOwner,
} from './boot-safe-lock.mts'

/** One state record as every reader sees it (`text` = the bytes read; null when the path could not be read as a file). */
export type StateRecordRead<T> =
  | { readonly kind: 'parsed'; readonly value: T; readonly text: string }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unreadable'; readonly why: string; readonly text: string | null }

const errCode = (err: unknown) => (err as NodeJS.ErrnoException)?.code
const errText = (err: unknown) => String((err as Error)?.message ?? err).split('\n')[0]

/**
 * Read and shape-check one record. `decode` returns the typed record or null when the JSON is off-shape. A missing
 * path (ENOENT, or a parent that is no directory) is `absent`; a path that is a directory, unparseable text or an
 * off-shape value is `unreadable`; any other I/O error throws (never erased).
 */
export function readStateRecord<T>(
  path: string,
  decode: (value: unknown) => T | null,
): StateRecordRead<T> {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    const code = errCode(err)
    if (code === 'ENOENT' || code === 'ENOTDIR') return { kind: 'absent' }
    if (code === 'EISDIR') return { kind: 'unreadable', why: 'not a file', text: null }
    throw err
  }
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return { kind: 'unreadable', why: text === '' ? 'empty' : `torn: ${errText(err)}`, text }
  }
  const decoded = decode(value)
  return decoded === null
    ? { kind: 'unreadable', why: 'malformed', text }
    : { kind: 'parsed', value: decoded, text }
}

/** Is the recorded owner `pid` (stamped with `owner`) still the same live process? The one owner judgment. */
export function recordOwnerLive(
  pid: number,
  owner: BootIdentity | null,
  isPidAlive: OwnerAlive,
): boolean {
  return isPidAlive(pid, owner) && sameOwner(pid, owner)
}

/** Who else may have written an unreadable record, when its own text names no owner. */
export type RecordWriterHint =
  | { readonly kind: 'none' }
  /** The pid the record's file name embeds (no identity: legacy PID probe, a reused pid holds). */
  | { readonly kind: 'file-name'; readonly pid: number }
  /** An owner the caller read elsewhere (e.g. the lock holder a ticket belongs to). */
  | { readonly kind: 'caller'; readonly pid: number; readonly owner: BootIdentity | null }

export type WriterSource = 'record' | 'file-name' | 'caller'

/** The judged writer of an unreadable record: `dead` = abandoned (prune it), `live` = holds, `unjudgeable` = fail closed. */
export type UnreadableOwner =
  | { readonly kind: 'dead'; readonly source: WriterSource }
  | { readonly kind: 'live'; readonly source: WriterSource }
  | { readonly kind: 'unjudgeable' }

/** The `{ pid, owner }` an off-shape record's text still carries, or null (torn, empty, or no positive pid). */
function salvagedOwner(text: string | null): { pid: number; owner: BootIdentity | null } | null {
  if (text === null) return null
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return null
  }
  if (typeof v !== 'object' || v === null) return null
  const { pid, owner } = v as { pid?: unknown; owner?: unknown }
  if (typeof pid !== 'number' || !Number.isSafeInteger(pid) || pid <= 0) return null
  return { pid, owner: parseBootIdentity(owner) }
}

/** Judge the writer an unreadable record (`unreadable.text`) still names; `hint` when its text names none. */
export function judgeUnreadableOwner(
  text: string | null,
  hint: RecordWriterHint,
  isPidAlive: OwnerAlive,
): UnreadableOwner {
  const own = salvagedOwner(text)
  const verdict = (live: boolean, source: WriterSource): UnreadableOwner =>
    live ? { kind: 'live', source } : { kind: 'dead', source }
  if (own !== null) return verdict(recordOwnerLive(own.pid, own.owner, isPidAlive), 'record')
  switch (hint.kind) {
    case 'none':
      return { kind: 'unjudgeable' }
    case 'file-name':
      return verdict(legacyPidOnlyAlive(hint.pid), 'file-name')
    case 'caller':
      return verdict(recordOwnerLive(hint.pid, hint.owner, isPidAlive), 'caller')
    default: {
      const never: never = hint
      throw new Error(`state-record-read: unhandled writer hint ${JSON.stringify(never)}`)
    }
  }
}
