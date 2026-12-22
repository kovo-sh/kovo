/**
 * The DB universe ledger a scripted container engine observed (test helper, no Docker): read back from the engine's
 * own argv log, what the REAL `createLabUniversePort` pool froze, minted and dropped. Postgres rides the admitted
 * `psql --command=<sql>` exec (`CREATE DATABASE "x" WITH TEMPLATE "y"` / `DROP DATABASE IF EXISTS "x"`); SQLite rides
 * `sqlite3 ... <file> "VACUUM INTO CAST(X'<hex>' AS TEXT)"` and `rm -f -- <file> ...`. Names are database names
 * (Postgres) or container file paths (SQLite); `S_0`s carry the `kovo_s0` / `kovo-s0` prefix, forks `kovo_fork` /
 * `kovo-fork`.
 */

export interface LabUniverseLedger {
  /** Every live database / file an `S_0` was frozen from, in freeze order. */
  readonly frozenFrom: readonly string[]
  /** Every fork minted, in mint order (the standby hands them out FIFO: `[0]` is the first checkout). */
  readonly forks: readonly string[]
  /** Every `S_0` frozen. */
  readonly frozen: readonly string[]
  /** Every database / file dropped. */
  readonly dropped: readonly string[]
}

const PG_CREATE = /^CREATE DATABASE "([^"]+)" WITH TEMPLATE "?([^" ]+)"?/
const PG_DROP = /^DROP DATABASE IF EXISTS "([^"]+)"/
const SQLITE_VACUUM = /^VACUUM INTO CAST\(X'([0-9a-f]+)' AS TEXT\)$/

const isFrozen = (name: string): boolean => /(?:^|\/)kovo[-_]s0[-_]/.test(name)

export function labUniverseLedger(calls: readonly (readonly string[])[]): LabUniverseLedger {
  const created: { readonly name: string; readonly from: string }[] = []
  const dropped: string[] = []
  for (const argv of calls) {
    if (argv[0] !== 'exec') continue
    const command = argv.find(a => a.startsWith('--command='))?.slice('--command='.length)
    if (command !== undefined) {
      const create = PG_CREATE.exec(command)
      if (create) created.push({ name: create[1]!, from: create[2]! })
      const drop = PG_DROP.exec(command)
      if (drop) dropped.push(drop[1]!)
      continue
    }
    if (argv[2] === 'sqlite3') {
      const vacuum = SQLITE_VACUUM.exec(argv.at(-1) ?? '')
      if (vacuum)
        created.push({ name: Buffer.from(vacuum[1]!, 'hex').toString('utf8'), from: argv.at(-2)! })
      continue
    }
    if (argv[2] === 'rm' && argv[3] === '-f' && argv[4] === '--' && argv[5] !== undefined)
      dropped.push(argv[5])
  }
  return {
    frozenFrom: created.filter(c => isFrozen(c.name)).map(c => c.from),
    frozen: created.filter(c => isFrozen(c.name)).map(c => c.name),
    forks: created.filter(c => !isFrozen(c.name)).map(c => c.name),
    dropped,
  }
}
