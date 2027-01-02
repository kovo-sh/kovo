/** The lines an answer to `read` has before its last one (`LabCopyReadLine` of `src/domain/lab-copies.ts`), for the tests of both sides. */
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import type {
  LabCopyAnswer,
  LabCopyDatabase,
  LabCopyReadLine,
  LabCopyTable,
} from '../../src/domain/lab-copies.ts'
import { sqliteRows } from '../../src/server/runtime/lab-copy-gate/databases.ts'
import { Engine } from '../../src/server/runtime/lab-copy-gate/engine.ts'
import type { Command, TakePiece } from '../../src/server/runtime/lab-copy-gate/engine.ts'
import { ok, unwrapOrThrow } from '../../src/server/core/fx/result.ts'
import { done } from './lab-copy-ends.ts'
import { labCopyGateError } from '../../src/server/runtime/lab/lab-copy-gate-client.ts'
import type { LabCopyReading } from '../../src/server/runtime/lab/lab-copy-rows.ts'
import { LabCopySpool } from '../../src/server/runtime/lab/lab-copy-spool.ts'

const execFileAsync = promisify(execFile)

type Row = readonly (string | null)[]
/** A database with its rows in memory: a test has few. */
export interface ReadDatabase extends LabCopyDatabase {
  readonly tables: readonly (LabCopyTable & { readonly rows: readonly Row[] })[]
}

/** What the gate sends of `databases`. */
export function linesOf(databases: readonly ReadDatabase[]): Buffer {
  const lines = databases.flatMap(({ tables, ...database }): unknown[] => {
    const cells = Math.max(1, ...tables.map(({ columns }) => columns.length))
    const filled = (row: Row) => Array.from({ length: cells }, (_, at) => row[at] ?? null)
    return [
      { kind: 'database', ...database } satisfies LabCopyReadLine,
      {
        ...{ kind: 'rows_of', cells },
        tables: tables.map(({ name, columns }) => ({ name, columns })),
      } satisfies LabCopyReadLine,
      ...tables.flatMap(({ rows }, tag) => rows.map(row => [String(tag), ...filled(row)])),
    ]
  })
  return Buffer.from(lines.map(line => `${JSON.stringify(line)}\n`).join(''))
}

/** Collects what the gate's code sends. */
export function collected(): {
  readonly send: (piece: Buffer) => Promise<void>
  readonly all: () => Buffer
} {
  const pieces: Buffer[] = []
  // The sender may use the memory of a piece again.
  return {
    send: async piece => void pieces.push(Buffer.from(piece)),
    all: () => Buffer.concat(pieces),
  }
}

/** The answer in a whole text of the gate, and the databases before it. */
export function readAnswer(text: string): {
  readonly answer: LabCopyAnswer
  readonly databases: readonly ReadDatabase[]
} {
  const lines = text.split('\n')
  const answer = JSON.parse(lines.pop() ?? '') as LabCopyAnswer
  return { answer, databases: answer.kind === 'rows' ? databasesIn(lines) : [] }
}

/** The databases in the lines of a read. */
export function databasesIn(lines: readonly string[]): ReadDatabase[] {
  type Table = LabCopyTable & { readonly rows: Row[] }
  const out: (LabCopyDatabase & { readonly tables: Table[] })[] = []
  let now: Table[] = []
  for (const line of lines.filter(one => one !== '')) {
    const said = JSON.parse(line) as LabCopyReadLine | readonly [string | number, ...Row]
    if (!('kind' in said)) {
      const [tag, ...cells] = said
      const table = now[Number(tag)]
      if (table === undefined) throw new Error(`a row of no table: ${line}`)
      table.rows.push(cells.slice(0, table.columns.length))
    } else if (said.kind === 'database') {
      const { engine, name, catalog, unreadable } = said
      out.push({ engine, name, catalog, unreadable, tables: [] })
    } else {
      now = said.tables.map(table => ({ ...table, rows: [] }))
      out.at(-1)?.tables.push(...now)
    }
  }
  return out
}

/** What the server has of a read, through its own code. */
export async function readingOf(
  lines: Buffer,
  dir: string,
  everyDatabase = true,
): Promise<LabCopyReading> {
  const rows = await LabCopySpool.in(dir)
  unwrapOrThrow(await rows.take(lines), labCopyGateError)
  return { databases: rows.databases, everyDatabase, close: () => rows.close() }
}

/** Runs what the gate would run in its reader container here: `node` with a script of its own. */
export class EngineHere extends Engine {
  constructor() {
    super('/none')
  }

  override async run(_container: string, { cmd }: Command, take: TakePiece) {
    const [program, ...args] = cmd
    if (program !== 'node') throw new Error(`a reader was asked to run ${program}`)
    const said = await execFileAsync(process.execPath, args, {
      ...{ encoding: 'buffer', maxBuffer: 1 << 26 },
    } as const)
    await take(said.stdout)
    return ok({ exitCode: 0, stderr: said.stderr.toString() })
  }
}

/** What the gate sends of the SQLite database in `file`, which the app knows as `name`. */
export async function sqliteLines(file: string, name: string): Promise<Buffer> {
  const { send, all } = collected()
  const { signal } = new AbortController()
  done(await sqliteRows(new EngineHere(), 'reader', file, name, send, signal))
  return all()
}
