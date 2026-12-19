/**
 * `Kernel-cosmetic: <reason>` claim (R3-05, SCRIPTS-PURGE-C: b).
 *
 * The trailer only ASSERTS that a kernel diff is a semantic no-op; the proof comes from the two compiler-backed
 * predicates, never from hand-rolled AST heuristics or copy wordlists:
 *   1. format-equivalence (`kernel-format-equivalence.ts`: head === main's pinned oxfmt(base) + strict AST identity);
 *   2. emit-equivalence (`kernel-emit-equivalence.ts`: emitted JS token-identical, or a proven dead-export deletion).
 * Comment / JSDoc / type-only edits emit identical JS and pass; any edit to an emitted string, number, operator,
 * regex or control flow changes the emit and fails closed (it needs the independent review lane instead).
 */
import { partitionEmitEquivalentKernelFiles } from './kernel-emit-equivalence.ts'

const KERNEL_COSMETIC_TRAILER_RE = /^\s*Kernel-cosmetic:\s*(.*)$/im
const MIN_REASON_CHARS = 6

export type KernelCosmeticTrailer =
  | { kind: 'absent' }
  | { kind: 'claimed'; reason: string }
  | { kind: 'malformed'; raw: string }

export function parseKernelCosmeticTrailer(text: string): KernelCosmeticTrailer {
  const m = KERNEL_COSMETIC_TRAILER_RE.exec(text)
  if (!m) return { kind: 'absent' }
  const raw = (m[1] ?? '').trim()
  return raw.length < MIN_REASON_CHARS
    ? { kind: 'malformed', raw: raw || '(empty)' }
    : { kind: 'claimed', reason: raw }
}

export const MALFORMED_COSMETIC_HINT = 'expected "Kernel-cosmetic: <reason (min 6 chars)>"'

export type KernelCosmeticClaimResult =
  | { ok: true; checkedFiles: string[] }
  | { ok: false; failedFiles: Array<{ file: string; reason: string }> }

/**
 * Verify a claim over `kernelFiles` — the files `partitionFormatEquivalentKernelFiles` already left behavioral, so
 * only the emit-equivalence proof remains. Every file must be proven; any doubt fails the whole claim closed.
 */
export function verifyKernelCosmeticClaim(opts: {
  rootDir: string
  baseRef: string | null
  headRef: string
  kernelFiles: readonly string[]
}): KernelCosmeticClaimResult {
  const split = partitionEmitEquivalentKernelFiles(opts)
  if (split.behavioral.length === 0)
    return { ok: true, checkedFiles: [...new Set(opts.kernelFiles)].sort() }
  return {
    ok: false,
    failedFiles: split.failures.map(f => ({
      file: f.file,
      reason: `not format-equivalent (pinned oxfmt + strict AST) and not emit-equivalent: ${f.reason}`,
    })),
  }
}
