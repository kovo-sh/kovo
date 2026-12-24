/**
 * File names of the lab universe pool's own SQLite copies (`layer: runtime`): how the pool (`lab-universe-pool.ts`)
 * mints them, and how the volume clone and SQLite discovery recognize them. A leaf module, so discovery (which the
 * pool's SQL client imports) reads it without an import cycle.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'

/** A fresh host-minted `S_0` / fork database id: its file is `<id>.sqlite`. */
export const mintFileId = (prefix: 'kovo-s0' | 'kovo-fork'): string =>
  `${prefix}-${randomBytes(8).toString('hex')}`

/** Whether `path` names a file of a host-minted ({@link mintFileId}) `S_0` / fork database: it or one of its journals. */
export const isLabUniverseScratchFile = (path: string): boolean =>
  // @syntactic-regex: wire-grammar Kovo's own `mintFileId` file names plus SQLite's fixed journal suffixes
  /^kovo-(?:s0|fork)-[0-9a-f]{16}\.sqlite(?:-wal|-shm|-journal)?$/.test(posix.basename(path))
