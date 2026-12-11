/**
 * The ONE umask-immune writer for host-written files the sandboxed worker container (uid 10001) reads back: the
 * run-shared `/kovo-shared` plane (repo topology docs, observed surface, wire index, page-bundle archive) and the
 * per-worker explore archive.
 *
 * `mkdir` / `open` modes are masked by the process umask, so a `kovo-worker` host running under umask 0077 would leave
 * a `{ mode: 0o644 }` write at 0600 and a container `cat` fails with EACCES. Every directory THIS process creates and
 * every file it writes is therefore `chmod`-ed explicitly after creation. Shared-plane contents are exact-scrubbed or
 * secret-filtered repo metadata (no credential bytes), so the shared modes widen no secret; the plane root itself keeps
 * its private mount mode (`prepareRunSharedDir`), so only the worker uid / shared group can reach these files.
 */
import { randomBytes } from 'node:crypto'
import {
  appendFileSync,
  chmodSync,
  constants,
  copyFileSync,
  mkdirSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { dirname } from 'node:path'

/** Host-created shared dirs: traversable by the container uid, writable only by the host. */
export const SHARED_DIR_MODE = 0o755
/** Host-written shared files: readable by the container uid, writable only by the host. */
export const SHARED_FILE_MODE = 0o644

/** Atomic write: temp file (`wx`, `mode` applied umask-independently) then rename; readers never see a torn file. */
export function writeFileAtomic(path: string, data: string | Buffer, mode: number): void {
  const tmp = `${path}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
  try {
    writeFileSync(tmp, data, { mode, flag: 'wx' })
    chmodSync(tmp, mode)
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

/**
 * Atomic kernel-side copy (`copyFileSync`: the bytes never pass through this process's heap) to a `wx` temp file,
 * chmod-ed to `mode` umask-independently, then renamed over `dest`; readers never see a torn file. Returns the copied
 * size so callers can assert it against their recorded provenance.
 */
export function copyFileAtomic(src: string, dest: string, mode: number): number {
  const tmp = `${dest}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
  try {
    copyFileSync(src, tmp, constants.COPYFILE_EXCL)
    chmodSync(tmp, mode)
    const { size } = statSync(tmp)
    renameSync(tmp, dest)
    return size
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

/** `mkdir -p` with every dir THIS call created chmod-ed to `SHARED_DIR_MODE` (umask-independent; pre-existing untouched). */
export function mkdirShared(dir: string): void {
  const first = mkdirSync(dir, { recursive: true, mode: SHARED_DIR_MODE })
  if (first === undefined) return
  for (let p = dir; p.length >= first.length; p = dirname(p)) {
    chmodSync(p, SHARED_DIR_MODE)
    if (p === first) break
  }
}

/**
 * Append one JSONL line (a single `O_APPEND` write, so concurrent in-process appenders never interleave a line) and
 * chmod the file to `SHARED_FILE_MODE` umask-independently.
 */
export function appendLineShared(path: string, line: string): void {
  appendFileSync(path, `${line}\n`, { mode: SHARED_FILE_MODE })
  chmodSync(path, SHARED_FILE_MODE)
}
