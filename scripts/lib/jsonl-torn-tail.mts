/**
 * Append-only JSONL files that survive a write cut short (ENOSPC, process death).
 *
 * - `appendJsonlRows` ends an unterminated last line before it writes, so a new row never lands on a fragment. A whole
 *   row that only lost its newline gets the newline; a fragment gets `TORN_ROW_MARK` and is reported.
 * - `readJsonlRows` skips and reports an unterminated fragment, and skips the marked ones. Any other malformed line
 *   throws `SyntaxError`, the last line included when it is terminated: that is corruption, not a cut write.
 *
 * Appends judge the tail before writing, so writers that can run concurrently must hold a lock around the call.
 */
import { appendFileSync, readFileSync } from 'node:fs'

/**
 * Ends the line of a fragment. It goes before the newline, so a cut inside the marker leaves an unterminated line
 * again. JSON rows end with `}`, never with this.
 */
const TORN_ROW_MARK = '#torn-row'

export interface JsonlAppendOptions {
  /** Permissions when the append creates the file. */
  readonly mode?: number
  /** Fsync before returning, for rows another process is promised. */
  readonly flush?: boolean
}

const parses = (line: string): boolean => {
  try {
    JSON.parse(line)
    return true
  } catch {
    return false
  }
}

/** The file's text; an absent file is empty. */
function readText(file: string): string {
  try {
    return readFileSync(file, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return ''
    throw err
  }
}

const reportTorn = (file: string, fragment: string): void =>
  void process.stderr.write(`JSONL_TORN_ROW file=${file} fragment=${JSON.stringify(fragment)}\n`)

/** What must precede the next append so that it starts on its own line ('' for a cleanly terminated file). */
function tailTerminator(file: string): string {
  const text = readText(file)
  const tail = text.slice(text.lastIndexOf('\n') + 1)
  if (tail === '') return ''
  if (!tail.trim() || parses(tail)) return '\n'
  reportTorn(file, tail)
  return `${TORN_ROW_MARK}\n`
}

/** Append `rows`, one line each, in a single write. The parent directory must exist. */
export function appendJsonlRows(
  file: string,
  rows: readonly object[],
  options: JsonlAppendOptions = {},
): void {
  if (!rows.length) return
  const lines = rows.map(r => `${JSON.stringify(r)}\n`).join('')
  appendFileSync(file, tailTerminator(file) + lines, options)
}

/** Every row in append order through `parseRow` (`at` is `<file>:<line>`, for its errors); an absent file has none. */
export function readJsonlRows<T>(file: string, parseRow: (raw: unknown, at: string) => T): T[] {
  const lines = readText(file).split('\n')
  const tail = lines.at(-1) ?? ''
  if (tail.trim() && !parses(tail)) {
    reportTorn(file, tail)
    lines.pop()
  }
  return lines.flatMap((line, i) => {
    if (!line.trim() || line.endsWith(TORN_ROW_MARK)) return []
    const at = `${file}:${i + 1}`
    let raw: unknown
    try {
      raw = JSON.parse(line)
    } catch (err) {
      throw new SyntaxError(`${at}: invalid JSON (${(err as Error).message})`, { cause: err })
    }
    return [parseRow(raw, at)]
  })
}
