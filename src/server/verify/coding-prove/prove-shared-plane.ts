/**
 * Host-side writers for explore artifacts the sandboxed workers read back (`layer: verify`): the atomic, mode-explicit
 * file primitives shared by the per-worker exchange archive / `kovo.state`, and the run-shared page-bundle archive
 * (`<shared>/bundles/<sha12>.{js,html}`, cited under `/kovo-shared/bundles/`) behind `kovo.fetchPageBundles`.
 *
 * Bundle bodies are exact-scrubbed by the caller's scrub (minted secrets + the round's attested credential values) and
 * clipped to the registered `PROVE_SCRIPT_IO_BUDGETS.archiveBodyBytes` ceiling (`coding_prove.page_bundles.archive_
 * clipped`, marked `bodyTruncated`). Files are content-addressed, so every worker fetching the same live bundle shares
 * one file and a concurrent identical write is an atomic same-content rename.
 */
import { createHash, randomBytes } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, posix } from 'node:path'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import type { PageBundleArchive } from './prove-page-bundles.ts'

/** Subdirectory of the run-shared plane holding archived page / bundle bodies. */
export const SHARED_BUNDLES_SUBDIR = 'bundles'

/**
 * Scratch dirs / archived artifacts are read back by the sandboxed worker, which runs as a different uid than the host
 * (container uid 10001): dirs the host creates are world-traversable and files world-readable. Their contents are
 * exact-scrubbed (no credential bytes), so the shared modes widen no secret.
 */
export const SHARED_DIR_MODE = 0o755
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

/** `mkdir -p` with every dir THIS call created chmod-ed to `SHARED_DIR_MODE` (umask-independent; pre-existing untouched). */
export function mkdirShared(dir: string): void {
  const first = mkdirSync(dir, { recursive: true, mode: SHARED_DIR_MODE })
  if (first === undefined) return
  for (let p = dir; p.length >= first.length; p = dirname(p)) {
    chmodSync(p, SHARED_DIR_MODE)
    if (p === first) break
  }
}

export interface PageBundleArchiveOptions {
  /** Run-shared plane host dir + the path commands see it at (`/kovo-shared`). */
  readonly shared: { readonly dir: string; readonly containerDir: string }
  /** Exact scrub every body passes before a byte reaches disk. */
  readonly scrub: (text: string) => string
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
}

/** The run-shared bundle archive `kovo.fetchPageBundles` persists page HTML and fetched script bodies into. */
export function openPageBundleArchive(opts: PageBundleArchiveOptions): PageBundleArchive {
  const dir = join(opts.shared.dir, SHARED_BUNDLES_SUBDIR)
  const containerDir = posix.join(opts.shared.containerDir, SHARED_BUNDLES_SUBDIR)
  return Object.freeze({
    save(kind: 'html' | 'js', body: string) {
      const clipped = clipUtf8(opts.scrub(body), PROVE_SCRIPT_IO_BUDGETS.archiveBodyBytes)
      if (clipped.clippedBytes > 0) opts.onCounter?.('coding_prove.page_bundles.archive_clipped')
      const bytes = Buffer.from(clipped.text, 'utf8')
      const name = `${createHash('sha256').update(bytes).digest('hex').slice(0, 12)}.${kind}`
      mkdirShared(dir)
      const path = join(dir, name)
      if (!existsSync(path)) writeFileAtomic(path, bytes, SHARED_FILE_MODE)
      opts.onCounter?.('coding_prove.page_bundles.archived')
      return {
        path: posix.join(containerDir, name),
        bytes: bytes.length,
        clipped: clipped.clippedBytes > 0,
      }
    },
  })
}
