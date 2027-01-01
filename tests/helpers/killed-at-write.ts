/**
 * A process that is killed at one of its writes to Kovo's database or to a copy of it, in this process: from that write on, nothing more
 * reaches the disk. What SQLite had in an open transaction is gone with it, as after a real kill.
 */
import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { DatabaseSync } from 'node:sqlite'

/** Each of them gets the path that it writes to, or both of them. */
const WRITES = [
  'writeFileSync',
  'chmodSync',
  'utimesSync',
  'linkSync',
  'renameSync',
  'rmSync',
] as const
/** What goes to the disk with one statement. */
const WRITTEN = /^(?:COMMIT|PRAGMA wal_checkpoint\(TRUNCATE\)|ROLLBACK)$/
const KILLED = 'killed at a write'

/** Run `action`, killed right before its write number `at`, from 1 on. False when it ended before that one. */
export function killedAtWrite(at: number, action: () => void): boolean {
  let writes = 0
  let isDead = false
  const write = (): void => {
    writes += isDead ? 0 : 1
    isDead = isDead || writes === at
    if (isDead) throw new Error(KILLED)
  }
  const functions = fs as unknown as Record<string, (...args: unknown[]) => unknown>
  const real = Object.fromEntries(WRITES.map(name => [name, functions[name]!]))
  for (const name of WRITES)
    functions[name] = (...args) => {
      if (args.slice(0, 2).some(path => String(path).includes('kovo.sqlite'))) write()
      return real[name]!(...args)
    }
  syncBuiltinESMExports()
  const { exec, prepare } = DatabaseSync.prototype
  const isStore = (client: DatabaseSync): boolean => !!client.location()?.endsWith('kovo.sqlite')
  DatabaseSync.prototype.exec = function (sql) {
    if (isStore(this) && WRITTEN.test(sql)) write()
    exec.call(this, sql)
  }
  DatabaseSync.prototype.prepare = function (sql, ...rest) {
    const statement = prepare.call(this, sql, ...rest)
    if (!sql.startsWith('VACUUM INTO')) return statement
    const run = statement.run.bind(statement)
    // A kill in the middle of it leaves a part of the file.
    statement.run = ((path: string) => {
      const result = run(path)
      try {
        write()
      } catch (error) {
        fs.truncateSync(path, Math.floor(fs.statSync(path).size / 2))
        throw error
      }
      return result
    }) as typeof statement.run
    return statement
  }
  try {
    action()
    return false
  } catch (error) {
    if (!isDead) throw error
    return true
  } finally {
    Object.assign(DatabaseSync.prototype, { exec, prepare })
    Object.assign(functions, real)
    syncBuiltinESMExports()
  }
}
