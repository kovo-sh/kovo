/**
 * File names of Kovo's own SQLite copies beside a live database (`layer: runtime`): how the `S_0` freeze
 * (`lab-fork-sqlite-s0.ts`) mints them, how SQLite discovery recognizes one an interrupted run orphaned, and how a
 * volume clone recognizes one another run removed mid-copy. A leaf module, so discovery (which the freeze's SQL client imports) reads it without an import cycle.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'

/** A fresh host-minted `S_0` database id: its file is `<id>.sqlite`. */
export const mintS0FileId = (): string => `kovo-s0-${randomBytes(8).toString('hex')}`

/** Whether `path` names a host-minted database copy: an `S_0`, an older Kovo's per-fork copy, or one of their journals. */
export const isLabUniverseScratchFile = (path: string): boolean =>
  // @syntactic-regex: wire-grammar Kovo's own minted file names plus SQLite's fixed journal suffixes
  /^kovo-(?:s0|fork)-[0-9a-f]{16}\.sqlite(?:-wal|-shm|-journal)?$/.test(posix.basename(path))
