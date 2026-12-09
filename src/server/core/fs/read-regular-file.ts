/**
 * Descriptor-based regular-file reads: the file is opened `O_NOFOLLOW | O_NONBLOCK` and every policy check runs on
 * the OPENED descriptor (`fstat`), so there is no `lstat` -> `readFile` TOCTOU window, a symlink fails with `ELOOP`
 * and a FIFO never blocks the open. Each refusal carries its own reason (symlink, non-regular, empty, oversize,
 * caller budget denial, I/O error) so callers decide policy without conflating error cases. A caller budget is
 * consulted with the descriptor's size BEFORE any byte is read.
 */
import { closeSync, constants as fsConstants, fstatSync, openSync, readSync } from 'node:fs'

export type RegularFileRefusal =
  | 'not_found'
  | 'symlink'
  | 'not_regular'
  | 'empty'
  | 'too_large'
  | 'budget_denied'
  | 'io_error'

export interface RegularFileOptions {
  /** `reject` refuses a 0-byte file with reason `empty`; `allow` (default) returns it. */
  readonly emptyFile?: 'reject' | 'allow'
  /** Caller-registered per-file ceiling; a larger file is refused with `too_large` before any read. */
  readonly maxBytes?: number
  /** Consulted with the opened file's size before any read; `false` refuses with `budget_denied`. */
  readonly admit?: (size: number) => boolean
}

export type RegularFileRefused = {
  readonly ok: false
  readonly reason: RegularFileRefusal
  /** Opened descriptor size when the refusal happened after `fstat`. */
  readonly size?: number
  /** Errno code for `io_error` (never a path or file content). */
  readonly code?: string
  readonly bytesRead: 0
}

export type OpenRegularFileResult =
  | { readonly ok: true; readonly fd: number; readonly size: number }
  | RegularFileRefused

export type ReadRegularFileResult =
  | { readonly ok: true; readonly bytes: Buffer; readonly size: number; readonly bytesRead: number }
  | RegularFileRefused

function refused(reason: RegularFileRefusal, size?: number, code?: string): RegularFileRefused {
  return {
    ok: false,
    reason,
    ...(size !== undefined ? { size } : {}),
    ...(code !== undefined ? { code } : {}),
    bytesRead: 0,
  }
}

function errnoCode(error: unknown): string {
  const code = (error as NodeJS.ErrnoException | null)?.code
  return typeof code === 'string' ? code : 'UNKNOWN'
}

/**
 * Open `path` as a policy-checked regular file. On `ok: true` the caller owns `fd` and MUST close it; every refusal
 * has already closed the descriptor.
 */
export function openRegularFile(
  path: string,
  opts: RegularFileOptions = {},
): OpenRegularFileResult {
  let fd: number
  try {
    fd = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK)
  } catch (error) {
    const code = errnoCode(error)
    if (code === 'ENOENT' || code === 'ENOTDIR') return refused('not_found')
    if (code === 'ELOOP') return refused('symlink')
    return refused('io_error', undefined, code)
  }
  let size: number | undefined
  let verdict: RegularFileRefused | null = null
  try {
    const st = fstatSync(fd)
    size = st.size
    if (!st.isFile()) verdict = refused('not_regular', size)
    else if (size === 0 && opts.emptyFile === 'reject') verdict = refused('empty', size)
    else if (opts.maxBytes !== undefined && size > opts.maxBytes)
      verdict = refused('too_large', size)
    else if (opts.admit && !opts.admit(size)) verdict = refused('budget_denied', size)
  } catch (error) {
    verdict = refused('io_error', size, errnoCode(error))
  }
  if (verdict) {
    closeSync(fd)
    return verdict
  }
  return { ok: true, fd, size: size! }
}

/** Read a policy-checked regular file fully (see {@link openRegularFile}); a file that shrank mid-read is short. */
export function readRegularFile(
  path: string,
  opts: RegularFileOptions = {},
): ReadRegularFileResult {
  const opened = openRegularFile(path, opts)
  if (!opened.ok) return opened
  const { fd, size } = opened
  try {
    const bytes = Buffer.alloc(size)
    let read = 0
    while (read < size) {
      const n = readSync(fd, bytes, read, size - read, read)
      if (n <= 0) break
      read += n
    }
    return { ok: true, bytes: bytes.subarray(0, read), size, bytesRead: read }
  } catch (error) {
    return refused('io_error', size, errnoCode(error))
  } finally {
    closeSync(fd)
  }
}
