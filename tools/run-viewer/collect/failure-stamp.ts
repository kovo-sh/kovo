/**
 * What a run looked like when it could not be collected, kept in the list so that later sweeps leave it alone until
 * something it failed on has changed. Read by the shared machine too, so this needs Node alone.
 */
import { createHash } from 'node:crypto'
import { readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { nullable, number, object, type Read, text } from '../json-shape.ts'

/** Raise this when a change to the collector may let a run through that failed before: each is then tried once more. */
export const COLLECTOR_VERSION = 1

export const failureStamp = object({
  collectorVersion: number,
  /** The run database with its unmerged changes. */
  database: text,
  /** Everything in the logins folder. */
  logins: text,
  /** The one other file or folder the collection stopped at. */
  blockedBy: nullable(object({ path: text, state: text })),
})
export type FailureStamp = Read<typeof failureStamp>
export type SourceState = Pick<FailureStamp, 'database' | 'logins'>

const errorCode = (error: unknown): string =>
  error instanceof Error && 'code' in error ? String(error.code) : 'unknown'

/** Changes whenever the file is replaced or written, or its permissions change. Says so when it is missing or closed. */
export function fileState(path: string): string {
  try {
    const { ino, size, mtimeNs, ctimeNs } = statSync(path, { bigint: true })
    return `${ino}:${size}:${mtimeNs}:${ctimeNs}`
  } catch (error) {
    const code = errorCode(error)
    return code === 'ENOENT' ? 'missing' : `unreadable (${code})`
  }
}

/** {@link fileState} of a file and, should it be a SQLite database, of its unmerged changes. */
export const databaseState = (path: string): string =>
  ['', '-wal', '-journal'].map(part => fileState(path + part)).join(' ')

function folderState(dir: string): string {
  const lines = [fileState(dir)]
  try {
    for (const name of readdirSync(dir, { recursive: true, encoding: 'utf8' }).sort())
      lines.push(`${name} ${fileState(join(dir, name))}`)
  } catch (error) {
    lines.push(`unreadable (${errorCode(error)})`)
  }
  return createHash('sha256').update(lines.join('\n')).digest('hex')
}

/** Take this before reading the run, so that a change made meanwhile counts as one. */
export const sourceState = (database: string, loginsDir: string): SourceState => ({
  database: databaseState(database),
  logins: folderState(loginsDir),
})

export const stampOf = (source: SourceState, blockedBy: string | null): FailureStamp => ({
  collectorVersion: COLLECTOR_VERSION,
  ...source,
  blockedBy: blockedBy === null ? null : { path: blockedBy, state: databaseState(blockedBy) },
})

export const isSameStamp = (a: FailureStamp | undefined, b: FailureStamp | undefined): boolean =>
  JSON.stringify(a) === JSON.stringify(b)

/** Whether trying again would meet just what the failed collection met. */
export const isUnchanged = (failed: FailureStamp, database: string, loginsDir: string): boolean =>
  failed.collectorVersion === COLLECTOR_VERSION &&
  isSameStamp(failed, stampOf(sourceState(database, loginsDir), failed.blockedBy?.path ?? null))
