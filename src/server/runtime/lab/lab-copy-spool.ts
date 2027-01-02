/**
 * The rows of one copy of an installed lab, as the lab copy gate sends them (`layer: runtime`; the lines: `LabCopyReadLine` of
 * `src/domain/lab-copies.ts`). They go into a file as they come and are read from there as often as somebody asks, some at a
 * time. So the server's memory holds where the rows of each table are, and never the rows.
 *
 * The file has no name from the moment it is open: whatever ends this process, the computer has its room back.
 */
import { randomUUID } from 'node:crypto'
import { open, unlink } from 'node:fs/promises'
import type { FileHandle } from 'node:fs/promises'
import { join } from 'node:path'
import { z } from 'zod'
import type { LabCopyDatabase, LabCopyReadLine, LabCopyTable } from '../../../domain/lab-copies.ts'
import { decodeStreamRows } from './db-engine/stream.ts'
import { err, isErr, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import { unreadable } from './lab-copy-gate-client.ts'
import type { AnswerLines, LabCopyGateFault } from './lab-copy-gate-client.ts'

export type CopiedRow = readonly (string | null)[]

/** One table of a copy, as of one answer. */
export interface CopiedTable extends LabCopyTable {
  /** How many rows it has, and what they take in the file. */
  readonly count: number
  readonly bytes: number
  /** All of its rows, some at a time, each aligned with `columns`. Ends with an error when one is no row of this table. */
  rows(signal: AbortSignal): AsyncIterable<readonly CopiedRow[]>
}
export interface CopiedDatabase extends LabCopyDatabase {
  readonly tables: readonly CopiedTable[]
}

const catalogRows = z.array(z.record(z.string(), z.string().nullable()))
const readLine: z.ZodType<LabCopyReadLine> = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('database'),
    engine: z.enum(['postgres', 'mysql', 'mariadb', 'sqlite']),
    name: z.string(),
    catalog: z.object({
      ...{ columns: catalogRows, primaryKeys: catalogRows },
      ...{ foreignKeys: catalogRows, uniqueKeys: catalogRows },
    }),
    unreadable: z.array(z.string()),
  }),
  z.object({
    kind: z.literal('rows_of'),
    tables: z.array(z.object({ name: z.string(), columns: z.array(z.string()) })),
    cells: z.number().int().min(1),
  }),
])

const [NEWLINE, COMMA, ROW_BEGINS] = [0x0a, 0x2c, 0x5b] as const
/** How much of the file is read at once. */
const PIECE_BYTES = 1 << 20

/** Where the rows of one table are: one piece of the file after the other, each of whole lines. */
class SpooledTable implements CopiedTable {
  readonly name: string
  readonly columns: readonly string[]
  count = 0
  bytes = 0
  readonly #file: FileHandle
  /** What its rows begin with, and how many cells each has after that. */
  readonly #tag: string
  readonly #width: number
  readonly #pieces: { start: number; end: number }[] = []

  constructor(file: FileHandle, { name, columns }: LabCopyTable, tag: number, width: number) {
    this.name = name
    this.columns = columns
    this.#file = file
    this.#tag = String(tag)
    this.#width = width
  }

  /** One more row, which is at `start` in the file. */
  holds(start: number, end: number): void {
    this.count += 1
    this.bytes += end - start
    const last = this.#pieces.at(-1)
    if (last?.end === start) last.end = end
    else this.#pieces.push({ start, end })
  }

  async *rows(signal: AbortSignal): AsyncGenerator<readonly CopiedRow[]> {
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
    const decoded = (lines: Buffer): CopiedRow[] =>
      decodeStreamRows(text.decode(lines), 1 + this.#width, 'copy rows').map(([tag, ...cells]) => {
        if (tag !== this.#tag) throw new Error('copy rows: a row of another table')
        return cells.slice(0, this.columns.length)
      })
    for (const { start, end } of this.#pieces) {
      let cut: Buffer[] = []
      for (let at = start; at < end;) {
        signal.throwIfAborted()
        const piece = Buffer.allocUnsafe(Math.min(PIECE_BYTES, end - at))
        const { bytesRead } = await this.#file.read(piece, 0, piece.length, at)
        if (bytesRead === 0) throw new Error('copy rows: the file ended before its rows')
        at += bytesRead
        const whole = piece.lastIndexOf(NEWLINE, bytesRead - 1) + 1
        if (whole === 0) cut.push(piece.subarray(0, bytesRead))
        else {
          yield decoded(Buffer.concat([...cut, piece.subarray(0, whole)]))
          cut = [piece.subarray(whole, bytesRead)]
        }
      }
    }
  }
}

/** One answer to a `read` while it comes, and what it held once it is whole. */
export class LabCopySpool implements AnswerLines {
  readonly #file: FileHandle
  readonly #databases: (LabCopyDatabase & { readonly tables: SpooledTable[] })[] = []
  /** The tables of the rows that come now, by the tag of their rows. */
  #current: readonly SpooledTable[] = []
  #size = 0
  #cut: Buffer[] = []
  #closed: Promise<void> | null = null

  private constructor(file: FileHandle) {
    this.#file = file
  }

  /** `dir`: a folder on the disk of the server. */
  static async in(dir: string): Promise<LabCopySpool> {
    const path = join(dir, `lab-copy-rows-${randomUUID()}`)
    const file = await open(path, 'wx+', 0o600)
    try {
      await unlink(path)
      return new LabCopySpool(file)
    } catch (error) {
      await file.close()
      throw error
    }
  }

  get databases(): readonly CopiedDatabase[] {
    return this.#databases
  }

  async take(piece: Buffer): Promise<Result<void, LabCopyGateFault>> {
    const end = piece.lastIndexOf(NEWLINE) + 1
    if (end === 0) {
      this.#cut.push(piece)
      return ok(undefined)
    }
    const lines = Buffer.concat([...this.#cut, piece.subarray(0, end)])
    this.#cut = [piece.subarray(end)]
    /** From where on `lines` holds rows that are not in the file yet. */
    let rows = 0
    for (let at = 0; at < lines.length;) {
      const next = lines.indexOf(NEWLINE, at) + 1
      if (lines[at] === ROW_BEGINS) {
        const start = this.#size + at - rows
        const table = this.#tableOf(lines, at)
        if (table === undefined) return err(unreadable('it has a row of no table'))
        table.holds(start, start + next - at)
      } else {
        const written = await this.#write(lines.subarray(rows, at))
        if (isErr(written)) return written
        const said = this.#said(lines.toString('utf8', at, next))
        if (isErr(said)) return said
        rows = next
      }
      at = next
    }
    return this.#write(lines.subarray(rows))
  }

  end(): string {
    return Buffer.concat(this.#cut.splice(0)).toString('utf8')
  }

  /** Gives the room of the rows back. Whoever still reads them gets an error. */
  close(): Promise<void> {
    return (this.#closed ??= this.#file.close())
  }

  async #write(rows: Buffer): Promise<Result<void, LabCopyGateFault>> {
    try {
      for (let at = 0; at < rows.length;) {
        const { bytesWritten } = await this.#file.write(rows, at, rows.length - at, this.#size)
        at += bytesWritten
        this.#size += bytesWritten
      }
      return ok(undefined)
    } catch (cause) {
      const reason = cause instanceof Error ? cause.message : String(cause)
      return err({ kind: 'not_kept', reason, cause })
    }
  }

  /** A client prints the tag as a number or as a text. */
  #tableOf(lines: Buffer, at: number): SpooledTable | undefined {
    const tag = lines.toString('latin1', at + 1, lines.indexOf(COMMA, at))
    return this.#current[Number(tag.startsWith('"') ? tag.slice(1, -1) : tag)]
  }

  #said(text: string): Result<void, LabCopyGateFault> {
    let raw: unknown
    try {
      raw = JSON.parse(text)
    } catch {
      return err(unreadable('it has a line that is not JSON'))
    }
    const read = readLine.safeParse(raw)
    if (!read.success) return err(unreadable('it has a line that says nothing of rows'))
    const said = read.data
    if (said.kind === 'database') {
      const { engine, name, catalog, unreadable } = said
      this.#databases.push({ engine, name, catalog, unreadable, tables: [] })
      this.#current = []
      return ok(undefined)
    }
    const database = this.#databases.at(-1)
    if (database === undefined) return err(unreadable('it has rows of no database'))
    const { tables, cells } = said
    this.#current = tables.map((table, tag) => new SpooledTable(this.#file, table, tag, cells))
    database.tables.push(...this.#current)
    return ok(undefined)
  }
}
