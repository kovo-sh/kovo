/**
 * The one row framing of every lab DB engine (`layer: runtime`): a statement answers one JSON array per row, each on a
 * line of its own, and nothing else. There is no count row and no in-band end marker: whether the output is whole is the
 * transport's fact (the session's post-query sentinel, a one-shot client's exit status), and a line cut anywhere is
 * neither JSON nor newline-terminated. JSON escapes every control character, so no cell can hold a raw newline.
 *
 * This is also the leaf the three drivers share (`driver.ts` imports them, so they import only its types).
 */
import { createHash } from 'node:crypto'
import { brandAcrossModuleCopies } from '../../../core/js/module-copy-brand.ts'
import type { DbClientAuth, DbRelation } from '../db-plant.ts'

/** The DB client answered with something other than the rows its statement shapes. */
export class DbPlantProtocolError extends Error {
  static {
    // The tag of `db-plant-reads.ts`' class: `instanceof` on either one matches both.
    brandAcrossModuleCopies(this, 'DbPlantProtocolError')
  }

  constructor(detail: string) {
    super(`DbPlant protocol error: ${detail}`)
    this.name = 'DbPlantProtocolError'
  }
}

/** One cell as the engine's own text; SQL `NULL` is `null`. */
export type StreamCell = string | null

/** One statement and the name of each cell of its rows, in order. */
export interface StreamQuery<K extends string> {
  readonly sql: string
  readonly keys: readonly K[]
}

export type StreamRecord<K extends string> = Readonly<Record<K, StreamCell>>

/** `cells` (name -> SQL expression) of every row of `from`, through an engine's `streamRows`. */
export function streamQuery<K extends string>(
  streamRows: (cells: readonly [string, ...string[]], from: string) => string,
  cells: Readonly<Record<K, string>>,
  from: string,
): StreamQuery<K> {
  const [first, ...rest] = Object.values<string>(cells)
  if (first === undefined) throw new Error('lab db stream: a row has at least one cell')
  return { sql: streamRows([first, ...rest], from), keys: Object.keys(cells) as K[] }
}

/** An engine renders a small integer unquoted; one JSON cannot carry exactly, or any other type, is refused. */
function cellOf(value: unknown, what: string): StreamCell {
  if (value === null || typeof value === 'string') return value
  if (typeof value === 'number' && Number.isSafeInteger(value)) return String(value)
  throw new DbPlantProtocolError(`${what}: a cell is neither text, an exact integer nor null`)
}

/** Every row of one statement's whole stdout, each exactly `width` cells wide. Anything else throws. */
export function decodeStreamRows(stdout: string, width: number, what: string): StreamCell[][] {
  if (stdout === '') return []
  if (!stdout.endsWith('\n')) throw new DbPlantProtocolError(`${what}: the last row is cut`)
  return stdout
    .slice(0, -1)
    .split('\n')
    .map(line => {
      let row: unknown
      try {
        row = JSON.parse(line)
      } catch (err) {
        throw new DbPlantProtocolError(`${what}: a row is not JSON (${(err as Error).message})`)
      }
      if (!Array.isArray(row)) throw new DbPlantProtocolError(`${what}: a row is no JSON array`)
      if (row.length !== width)
        throw new DbPlantProtocolError(`${what}: a row has ${row.length} of ${width} cells`)
      return row.map(cell => cellOf(cell, what))
    })
}

/** {@link decodeStreamRows}, each row by the query's cell names. */
export function decodeStreamQuery<K extends string>(
  query: StreamQuery<K>,
  stdout: string,
  what: string,
): StreamRecord<K>[] {
  return decodeStreamRows(stdout, query.keys.length, what).map(
    row => Object.fromEntries(query.keys.map((key, i) => [key, row[i]!])) as StreamRecord<K>,
  )
}

/** A cell the catalog never answers `NULL` for. */
export function textOf<K extends string>(row: StreamRecord<K>, key: K, what: string): string {
  const cell = row[key]
  if (cell === null) throw new DbPlantProtocolError(`${what}.${key}: expected text, got NULL`)
  return cell
}

// @syntactic-regex: wire-grammar SQL base-10 integer literal as the engine renders it — not a semantic classifier.
const INTEGER_TEXT = /^-?\d+$/

/** An integer cell, exact at any width. */
export function integerOf<K extends string>(row: StreamRecord<K>, key: K, what: string): bigint {
  const text = textOf(row, key, what)
  if (!INTEGER_TEXT.test(text))
    throw new DbPlantProtocolError(`${what}.${key}: expected integer text`)
  return BigInt(text)
}

/**
 * SHA-256 of `rows` as a sorted multiset: the engine's scan order never moves it, while a repeated row always does (a
 * combination of per-row hashes such as XOR would cancel a pair).
 */
export function digestStreamRows(rows: readonly (readonly StreamCell[])[]): string {
  const hash = createHash('sha256').update(`${rows.length}\n`)
  for (const line of rows.map(row => JSON.stringify(row)).sort()) hash.update(`${line}\n`)
  return hash.digest('hex')
}

// ------------------------------------------------------------------------------------------------ driver SQL text

/** `value`'s UTF-8 bytes as hex digits: the only form in which a value enters SQL text. */
export const utf8Hex = (value: string): string => Buffer.from(value, 'utf8').toString('hex')

/** The standard SQL quoted identifier. */
export const doubleQuoted = (name: string): string => `"${name.replaceAll('"', '""')}"`

/** `rel`'s name under its schema (when it has one), each part quoted on its own. */
export const qualifiedName = (
  ident: (name: string) => string,
  { schema, name }: DbRelation,
): string => (schema === null ? ident(name) : `${ident(schema)}.${ident(name)}`)

/**
 * The rows whose `width` operands equal one of `tuples`, component by component: portable `AND` / `OR`, as row-value
 * `IN` lists differ per engine.
 */
export function anyTuple(
  width: number,
  tuples: readonly (readonly string[])[],
  equals: (at: number, value: string) => string,
): string {
  if (tuples.length === 0 || tuples.some(t => t.length !== width))
    throw new Error(`lab db driver: every key tuple needs ${width} values`)
  const all = tuples.map(t => `(${t.map((value, i) => equals(i, value)).join(' AND ')})`)
  return `(${all.join(' OR ')})`
}

/** `sql` on lines of its own (a trailing `--` comment cannot eat the `;`), without a second, empty statement. */
export function statementFrame(sql: string): string {
  let end = sql.length
  while (end > 0 && (sql[end - 1] === ';' || sql[end - 1]!.trim() === '')) end--
  return `${sql.slice(0, end)}\n;\n`
}

/** The `exec --env` pair carrying an explicit client password (none for container-local auth). */
export function passwordEnv(auth: DbClientAuth, name: string): string[] {
  switch (auth.kind) {
    case 'container_local':
      return []
    case 'password_env':
      return ['--env', `${name}=${auth.password}`]
    default:
      return assertNever(auth)
  }
}

export function assertNever(value: never): never {
  throw new Error(`lab db driver: unhandled variant ${JSON.stringify(value)}`)
}
