/**
 * C19 W0: closed table of confirmation-kernel reject codes that mean the kernel REFUTED the claim (the attempt carried
 * contradicting evidence, or the target behaved safely). Thin aggregator: each oracle family registers its refuted
 * literals in its own `reject-codes/<oracle>.ts` module (`refuted` table); `reject-lattice.ts` owns classification.
 *
 * Every reject-code literal in `src/server/kernel/oracles/**` must be classified exactly once, either in a registry's
 * `refuted` table or in one of its non-refuted `kernel` / `host` tables (AST totality test in
 * `tests/verification-lead-lattice-and-admission.test.ts`; per-registry disjointness in
 * `tests/reject-codes-per-oracle-registry.test.ts`). A new kernel code fails that test until it is classified; at runtime
 * an unclassified code is `'inconclusive'` (never a lead, never a refutation): `'refuted'` needs an entry here.
 *
 * `header_contract` / `temporal_revocation` / `economic_conservation` are universal-impact oracle ids (snake_case keys of
 * `UNIVERSAL_IMPACT_V8_FAMILY`) that the AST extractor also yields; `reject-codes/universal-impact.ts` pins them here at
 * the runtime default.
 */
import { mergeRejectCodeTable } from './reject-codes/registry.ts'
import type { RefutedReading } from './reject-codes/types.ts'

export const REFUTED_KERNEL_REJECT_CODES: Readonly<Record<string, RefutedReading>> =
  mergeRejectCodeTable('refuted')
