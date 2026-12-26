/**
 * The SQLite `S_0` ledger a scripted container engine observed (test helper, no Docker): read back from the engine's own
 * argv log, what the freeze (`lab-fork-sqlite-s0.ts`) snapshotted and removed inside the live primary:
 * `sqlite3 ... <file> "VACUUM INTO CAST(X'<hex>' AS TEXT)"` and `rm -f -- <file> ...`. Names are container file paths.
 */

export interface LabUniverseLedger {
  /** Every live file an `S_0` was frozen from, in freeze order. */
  readonly frozenFrom: readonly string[]
  /** Every `S_0` snapshot written, in freeze order. */
  readonly frozen: readonly string[]
  /** Every file removed. */
  readonly dropped: readonly string[]
}

const SQLITE_VACUUM = /^VACUUM INTO CAST\(X'([0-9a-f]+)' AS TEXT\)$/

export function labUniverseLedger(calls: readonly (readonly string[])[]): LabUniverseLedger {
  const frozenFrom: string[] = []
  const frozen: string[] = []
  const dropped: string[] = []
  for (const argv of calls) {
    if (argv[0] !== 'exec') continue
    const vacuum = argv[2] === 'sqlite3' ? SQLITE_VACUUM.exec(argv.at(-1) ?? '') : null
    if (vacuum) {
      frozenFrom.push(argv.at(-2)!)
      frozen.push(Buffer.from(vacuum[1]!, 'hex').toString('utf8'))
    } else if (argv[2] === 'rm' && argv[3] === '-f' && argv[4] === '--' && argv[5] !== undefined)
      dropped.push(argv[5])
  }
  return { frozenFrom, frozen, dropped }
}
