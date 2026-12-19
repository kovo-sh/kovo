/**
 * `Kernel-cosmetic: <reason>` claim (R3-05, SCRIPTS-PURGE-C: b).
 *
 * The trailer only ASSERTS that a kernel diff is a semantic no-op; the proof comes from the two compiler-backed
 * predicates, never from hand-rolled AST heuristics or copy wordlists:
 *   1. format-equivalence (`kernel-format-equivalence.ts`: head === main's pinned oxfmt(base) + strict AST identity);
 *   2. emit-equivalence (`kernel-emit-equivalence.ts`: emitted JS token-identical, or a proven dead-export deletion).
 * Comment / JSDoc / type-only edits emit identical JS and pass; any edit to an emitted string, number, operator,
 * regex or control flow changes the emit and fails closed (it needs the independent review lane instead).
 *
 * This module only parses the trailer; `scripts/check-kernel-review.ts` is the one authoritative verifier: it drops
 * format-/emit-equivalent files first, so a claim over any remaining kernel file fails closed there.
 */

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
