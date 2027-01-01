/**
 * Copy of a babysat run's log for its diagnostic session. The log keeps growing and may pass the dispatcher's
 * per-file `--attach` limit, which refuses the whole dispatch, so the session gets a fixed copy of the newest lines.
 */
import { closeSync, fstatSync, openSync, readSync, writeFileSync } from 'node:fs'
import { ATTACH_MAX_BYTES } from './dispatch-attachments.mts'

export interface RunLogSnapshot {
  readonly path: string
  /** Bytes of older log text left out of the copy (0: the copy is complete). */
  readonly omittedBytes: number
}

/** Write the newest whole lines of `logPath` that fit one attachment to `path`. */
export function snapshotRunLog(logPath: string, path: string): RunLogSnapshot {
  const fd = openSync(logPath, 'r')
  try {
    const { size } = fstatSync(fd)
    const start = Math.max(0, size - ATTACH_MAX_BYTES)
    const buf = Buffer.alloc(size - start)
    let read = 0
    while (read < buf.length) {
      const n = readSync(fd, buf, read, buf.length - read, start + read)
      if (n === 0) break
      read += n
    }
    // A cut inside a line starts the copy at the next one (a single oversized line keeps its tail).
    const skip = start > 0 ? buf.indexOf('\n') + 1 : 0
    writeFileSync(path, buf.subarray(skip, read), { mode: 0o600 })
    return { path, omittedBytes: start + skip }
  } finally {
    closeSync(fd)
  }
}
