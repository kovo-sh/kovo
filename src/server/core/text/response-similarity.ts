/**
 * Pure response-body similarity primitive (core layer; W4-A3; C51 W0 Unicode rewrite).
 *
 * Discovery differential probes and the R3-05 confirmation kernel's structural comparison
 * (`src/server/kernel/support/structural-diff.ts`) share this ONE implementation: discovery and kernel may both
 * value-import `core/**`, and the kernel call-graph walk pulls this module into `scripts/kernel-manifest.json` (so
 * edits here take the independent kernel review lane). `probes/context.ts` re-exports it for probe families.
 *
 * Bodies compare as order-preserving Unicode token sequences (`unicode-tokens.ts`). No value is masked by key name,
 * length or shape: callers that need to discount per-request noise compare against a repeat read of the same request
 * (its similarity is the noise floor) or use the drift slots in `unicode-tokens.ts`.
 *
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
import { tokenSequenceSimilarity, unicodeTokens } from './unicode-tokens.ts'

/** Order-preserving token-sequence similarity of two response bodies (1 = identical token sequences). */
export function responseSimilarity(a: string, b: string): number {
  if (a === b) return 1
  const ta = unicodeTokens(a)
  const tb = unicodeTokens(b)
  // Token-free bodies (punctuation / whitespace only) carry no comparable content: only identical bytes match.
  if (ta.length === 0 && tb.length === 0) return 0
  return tokenSequenceSimilarity(ta, tb).similarity
}
