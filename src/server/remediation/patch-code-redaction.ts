/**
 * The one redaction authority for patch CODE (diffs, fixBefore/fixAfter, cited snippets).
 *
 * Pattern `redact()` is for prose only: it rewrites ordinary code (header names, `key: value` object literals,
 * credential-named assignments), so a pattern-redacted diff silently differs from the diff Gate 6 verified.
 * Code therefore gets exact-value redaction ONLY, and if even that alters the bytes the verified patch carries
 * real credential material and must never ship: the proposal is `export_blocked` instead of corrupted.
 */
import { redactExactValues, redactZdr, type NamedSecret } from '../redact.ts'
import type { PatchStatus } from './patch-workflow-types.ts'

export interface ExactRedactedPatchCode {
  readonly code: string
  /** True when exact-value redaction changed the bytes: the redacted copy is no longer the verified code. */
  readonly altered: boolean
}

export function exactRedactPatchCode(
  code: string,
  secrets: readonly NamedSecret[] = [],
): ExactRedactedPatchCode {
  const redacted = redactExactValues(code, secrets)
  return { code: redacted, altered: redacted !== code }
}

/**
 * The diff bytes an export may ship, or `null` when the patch is export-blocked (persisted `export_blocked`
 * status, or the stored diff still carries exact credential material). Never returns an altered diff.
 */
export function exportablePatchDiff(
  patch: { readonly status: PatchStatus; readonly diff: string },
  secrets: readonly NamedSecret[] = [],
): string | null {
  if (patch.status === 'export_blocked') return null
  const { code, altered } = exactRedactPatchCode(patch.diff, secrets)
  return altered ? null : code
}

/** Under Zero-Data-Retention, patch code the ZDR scrub would alter is blocked whole rather than shipped altered. */
export function zdrAltersPatchCode(code: string, secrets: readonly NamedSecret[] = []): boolean {
  return redactZdr(code, secrets) !== code
}
