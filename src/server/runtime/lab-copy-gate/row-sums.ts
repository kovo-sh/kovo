/**
 * The rows a database client prints, summed or passed on while they stream by (`layer: runtime`): whatever the size of the
 * database, no more than one row of it is in memory. For the sum, each row is hashed on its own, and the hashes are added up as numbers beside the count of
 * the rows. So their order does not matter, and a row that is there twice counts twice.
 */
import { hash } from 'node:crypto'
import { DbPlantProtocolError } from '../lab/db-engine/stream.ts'

const [NEWLINE, COMMA, ROW_BEGINS, ROW_ENDS] = [0x0a, 0x2c, 0x5b, 0x5d] as const

/** Cuts the pieces of an output into its lines, each handed to `take` without its end as soon as it is whole. */
export function linesOf(take: (line: Buffer) => void): {
  readonly add: (piece: Buffer) => void
  /** Whether the output ended with the end of a line. */
  readonly whole: () => boolean
} {
  let open: Buffer[] = []
  const add = (piece: Buffer): void => {
    let from = 0
    for (let end = piece.indexOf(NEWLINE); end >= 0; end = piece.indexOf(NEWLINE, from)) {
      const last = piece.subarray(from, end)
      take(open.length === 0 ? last : Buffer.concat([...open, last]))
      open = []
      from = end + 1
    }
    if (from < piece.length) open.push(piece.subarray(from))
  }
  return { add, whole: () => open.length === 0 }
}

/** Takes the next piece of an answer. What it returns settles once there is room for another one. */
export type Send = (piece: Buffer) => Promise<void>

/**
 * Passes the pieces of an output on to `send` as they come, and keeps none. A line that is no row ends it: what a client prints
 * beside the rows could pass for a line of the gate's own. A line may be longer than memory, so it is never put together.
 */
export function rowsInto(send: Send): {
  readonly add: (piece: Buffer) => Promise<void>
  /** Whether the output ended with the end of a line. */
  readonly whole: () => boolean
} {
  let before: number = NEWLINE
  const add = (piece: Buffer): Promise<void> => {
    for (let at = 0; at < piece.length;) {
      const starts = (at === 0 ? before : NEWLINE) === NEWLINE
      if (starts && piece[at] !== ROW_BEGINS) throw new DbPlantProtocolError('a line is no row')
      const end = piece.indexOf(NEWLINE, at)
      if (end < 0) break
      if ((end === 0 ? before : piece[end - 1]) !== ROW_ENDS)
        throw new DbPlantProtocolError('a line is no whole row')
      at = end + 1
    }
    before = piece.at(-1) ?? before
    return send(piece)
  }
  return { add, whole: () => before === NEWLINE }
}

/**
 * The tag of the table a row belongs to, which is its first cell (`db-plant-reads.ts`), or null when the line holds no row. A
 * client may print a word such as `NULL` for a row it could not make.
 */
function tagOf(line: Buffer): string | null {
  const isRow = line[0] === ROW_BEGINS && line[line.length - 1] === ROW_ENDS
  const end = isRow ? line.indexOf(COMMA) : -1
  return end < 0 ? null : line.toString('latin1', 1, end)
}

/**
 * The sums of one statement's rows, table by table. No row is parsed: Node keeps the short values `JSON.parse` makes until its
 * next full clean-up, so the memory would still grow with the number of rows.
 */
export class RowSums {
  readonly #byTable = new Map<string, { sum: bigint; count: number }>()

  add(line: Buffer): void {
    const table = tagOf(line)
    if (table === null) throw new DbPlantProtocolError('digest: a line is no row')
    const { sum, count } = this.#byTable.get(table) ?? { sum: 0n, count: 0 }
    const one = BigInt(`0x${hash('sha256', line, 'hex')}`)
    this.#byTable.set(table, { sum: sum + one, count: count + 1 })
  }

  /** Table, count and sum of every table with a row, whatever order they came in. */
  result(): readonly (readonly [table: string, count: number, sum: string])[] {
    return [...this.#byTable]
      .sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([table, { sum, count }]) => [table, count, sum.toString(16)])
  }
}
