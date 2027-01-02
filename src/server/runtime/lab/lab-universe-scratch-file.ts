/**
 * File names of the SQLite copies an older Kovo made beside a live database (`layer: runtime`): an interrupted run left
 * some, and SQLite discovery must not take one for a database of the app. Nothing makes them any more.
 */
import { posix } from 'node:path'

/** Whether `path` names a host-minted database copy: an `S_0`, an older Kovo's per-fork copy, or one of their journals. */
export const isLabUniverseScratchFile = (path: string): boolean =>
  // @syntactic-regex: wire-grammar Kovo's own minted file names plus SQLite's fixed journal suffixes
  /^kovo-(?:s0|fork)-[0-9a-f]{16}\.sqlite(?:-wal|-shm|-journal)?$/.test(posix.basename(path))
