/**
 * `file_boundary` `archive_entry_traversal` download admission (R3-05 kernel): control and variant downloads bind to one
 * protocol operation (C-BIND-2D); each archive parses through the one shared kernel ZIP directory parser
 * (`support/zip-directory.ts`, pure / sync / fail-closed, the same parser the binary export leaf projection uses), and
 * this module only adds the per-entry archive-root escape view.
 */
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationRequirement,
  type RecordedRequest,
} from '../support/evidence-binding.ts'
import { parseZipDirectory } from '../support/zip-directory.ts'

const DRIVE_RE = /^[A-Za-z]:/

/** `name` as an extractor sees it (UTF-8 when valid, else Latin-1); `localHeader`: raw LFH + name (echo needle). */
export interface ZipBoundaryEntry {
  readonly name: string
  readonly normalizedPath: string // `\` folded to `/`
  readonly escapesRoot: boolean // absolute / drive-prefixed, or a `..` pops above the archive root
  readonly localHeader: Uint8Array
}
export type ZipBoundaryParse =
  | { readonly ok: true; readonly entries: readonly ZipBoundaryEntry[] }
  | { readonly ok: false; readonly error: 'archive_invalid_zip'; readonly detail: string }
/** Escape check over cumulative depth from the archive root; `a/b/../c` stays inside. */
function zipPathEscapesRoot(name: string): boolean {
  const p = name.replace(/\\/g, '/')
  if (p.startsWith('/') || DRIVE_RE.test(p)) return true
  let depth = 0
  for (const seg of p.split('/')) {
    if (seg === '' || seg === '.') continue
    depth += seg === '..' ? -1 : 1
    if (depth < 0) return true
  }
  return false
}
/** C-BIND-2D: the benign control download decodes to the variant's protocol operation (`null` when bound). */
export function assessZipDownloadBinding(
  control: RecordedRequest,
  variant: RecordedRequest,
): 'control_operation_unbound' | 'control_operation_unobserved' | null {
  const op = bindEvidence([operationRequirement(control, variant)])
  if (op.bound) return null
  return evidenceBindingRejectSuffix(op) === 'operation_unbound'
    ? 'control_operation_unbound'
    : 'control_operation_unobserved'
}
/** Parse a whole ZIP archive through the shared kernel directory parser; any structural doubt rejects the archive. */
export function parseZipBoundary(bytes: Uint8Array): ZipBoundaryParse {
  const dir = parseZipDirectory(bytes)
  if (!dir.ok)
    return Object.freeze({
      ok: false as const,
      error: 'archive_invalid_zip' as const,
      detail: dir.detail,
    })
  const entries = dir.entries.map(e =>
    Object.freeze({
      name: e.name,
      normalizedPath: e.name.replace(/\\/g, '/'),
      escapesRoot: zipPathEscapesRoot(e.name),
      localHeader: e.localHeader,
    }),
  )
  return Object.freeze({ ok: true as const, entries: Object.freeze(entries) })
}
