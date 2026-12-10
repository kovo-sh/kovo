/**
 * Host-side writers for explore artifacts the sandboxed workers read back (`layer: verify`): the atomic, mode-explicit
 * file primitives shared by the per-worker exchange archive / `kovo.state`, and the run-shared page-bundle archive
 * (`<shared>/bundles/<sha12>.{js,html}`, cited under `/kovo-shared/bundles/`, one `bundles/index.jsonl` line per save)
 * behind `kovo.fetchPageBundles`.
 *
 * Bundle bodies are exact-scrubbed by the caller's scrub (minted secrets + the round's attested credential values) and
 * clipped to the registered `PROVE_SCRIPT_IO_BUDGETS.archiveBodyBytes` ceiling (`coding_prove.page_bundles.archive_
 * clipped`, marked `bodyTruncated`). Files are content-addressed, so every worker fetching the same live bundle shares
 * one file and a concurrent identical write is an atomic same-content rename.
 */
import { createHash } from 'node:crypto'
import { existsSync } from 'node:fs'
import { join, posix } from 'node:path'
import {
  appendLineShared,
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../core/scratch/shared-plane-files.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import type { PageBundleArchive, PageBundleSaveInput } from '../../core/ports/kovo-scan-runtime.ts'

/** Subdirectory of the run-shared plane holding archived page / bundle bodies. */
export const SHARED_BUNDLES_SUBDIR = 'bundles'
/** Append-only `{url, persona, path, bytes, bodyTruncated}` index of every archived body (`bundles/index.jsonl`). */
export const SHARED_BUNDLES_INDEX_FILE = 'index.jsonl'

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
    save(input: PageBundleSaveInput) {
      const clipped = clipUtf8(opts.scrub(input.body), PROVE_SCRIPT_IO_BUDGETS.archiveBodyBytes)
      if (clipped.clippedBytes > 0) opts.onCounter?.('coding_prove.page_bundles.archive_clipped')
      const bytes = Buffer.from(clipped.text, 'utf8')
      const name = `${createHash('sha256').update(bytes).digest('hex').slice(0, 12)}.${input.kind}`
      mkdirShared(dir)
      const path = join(dir, name)
      if (!existsSync(path)) writeFileAtomic(path, bytes, SHARED_FILE_MODE)
      opts.onCounter?.('coding_prove.page_bundles.archived')
      const file = {
        path: posix.join(containerDir, name),
        bytes: bytes.length,
        bodyTruncated: clipped.clippedBytes > 0 || input.upstreamTruncated,
      }
      const entry = { url: opts.scrub(input.url), persona: input.persona, ...file }
      appendLineShared(join(dir, SHARED_BUNDLES_INDEX_FILE), JSON.stringify(entry))
      return file
    },
  })
}
