/**
 * Zero-`docker exec` worker IPC (spilled NDJSON bodies).
 *
 * A worker response above the bridge's 48 KiB spill threshold is written to `KOVO_IPC_DIR` and the
 * host receives a `{ path, bytes, sha256 }` pointer. Every worker container (one-shot and
 * `--session`) bind-mounts a per-container host directory at
 * `/kovo-ipc`, so the host reads the spilled file straight from disk. `docker exec` is never used:
 * `docker compose`'s least-privilege socket proxy runs with `EXEC: "0"` and answers it with 403.
 *
 * Security invariants (identical for every caller):
 *   - the pointer path must be `/kovo-ipc/<uuid>.json` and resolves only to `<ipcDir>/<uuid>.json`;
 *   - the file is opened `O_NOFOLLOW | O_NONBLOCK` and must be a regular file (no symlink escape
 *     to host files, no FIFO that would hang the host);
 *   - byte size is capped and must equal the pointer, and the SHA-256 must match;
 *   - the spilled file is unlinked after it is read.
 */
import { createHash } from 'node:crypto'
import { closeSync, constants as fsConstants, fstatSync, openSync, readSync, unlinkSync } from 'node:fs'
import { basename, join } from 'node:path'
import { z } from 'zod'

/** Container mount point of the per-container host IPC directory. */
export const WORKER_IPC_CONTAINER_DIR = '/kovo-ipc'
/** Cap for a spilled (file-pointer) worker body; larger refs are rejected as hostile. */
const MAX_WORKER_REF_BYTES = 8 * 1024 * 1024

const refFields = {
  bytes: z.number().int().positive().max(MAX_WORKER_REF_BYTES),
  sha256: z.string().regex(/^[a-f0-9]{64}$/),
}
const mountedRefSchema = z.object({ path: z.string().regex(/^\/kovo-ipc\/[a-f0-9-]{36}\.json$/), ...refFields })

function parseRefPayload(file: Buffer, ref: { bytes: number; sha256: string }): Record<string, unknown> {
  if (file.length !== ref.bytes) throw new Error('Worker result pointer size mismatch.')
  const digest = createHash('sha256').update(file).digest('hex')
  if (digest !== ref.sha256) throw new Error('Worker result pointer checksum mismatch.')
  const parsed = JSON.parse(file.toString('utf8')) as unknown
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Worker result pointer payload is invalid.')
  return parsed as Record<string, unknown>
}

/** A spilled reply arrived for a container with no live host `/kovo-ipc` dir: nothing host-attested can be read. */
class WorkerIpcMountMissingError extends Error {
  readonly code = 'WORKER_IPC_MOUNT_MISSING'

  constructor() {
    super('Worker result pointer rejected: the container has no host /kovo-ipc mount (WORKER_IPC_MOUNT_MISSING).')
    this.name = 'WorkerIpcMountMissingError'
  }
}

/** Read, validate and unlink a spilled body from the host directory mounted at `/kovo-ipc`. */
export function readMountedIpcRef(ipcDir: string | undefined, rawRef: unknown): Record<string, unknown> {
  if (!ipcDir) throw new WorkerIpcMountMissingError()
  const ref = mountedRefSchema.parse(rawRef)
  const path = join(ipcDir, basename(ref.path))
  let fd: number | undefined
  try {
    fd = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK)
    const st = fstatSync(fd)
    if (!st.isFile()) throw new Error('Worker result pointer is not a regular file.')
    if (st.size !== ref.bytes) throw new Error('Worker result pointer size mismatch.')
    const file = Buffer.alloc(ref.bytes)
    let read = 0
    while (read < file.length) {
      const n = readSync(fd, file, read, file.length - read, read)
      if (n <= 0) break
      read += n
    }
    return parseRefPayload(file.subarray(0, read), ref)
  } finally {
    if (fd !== undefined) closeSync(fd)
    try { unlinkSync(path) } catch { /* already gone */ }
  }
}
