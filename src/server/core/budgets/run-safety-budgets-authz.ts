/**
 * Scoped AuthZ lattice ceilings (C59 M1). Re-exported from `run-safety-budgets.ts` in C59 W2; until then this leaf is
 * the registration point so the frozen facade surface stays unchanged.
 *
 * Every ceiling is a finite combinatorial OOM bound. The pure kernel may not import host modules, so
 * `kernel/support/scoped-capability-lattice.ts` mirrors the lattice ceilings locally and
 * `tests/kernel-scoped-capability-lattice.test.ts` pins both equal. Hitting one fails closed with a typed reject code
 * (`scope_cells_oversized`; a slot-overflowing fact never binds a scope and never masks a counter) — never a silent
 * clip.
 */

// kovo-cap: physical:SCOPE_CELLS — distinct (cell key, principal) stats entries across the exact, scoped-operation
// and operation-wide cell maps of one scoped dominance query.
export const MAX_SCOPE_CELLS = 4_096

// kovo-cap: physical:SLOTS_PER_FACT — path segments + string body argument slots scanned per fact for a custody id.
export const MAX_SLOTS_PER_FACT = 256

// kovo-cap: physical:REFRESH_CHAIN_HOPS — C59 §7 bound on session-refresh hops between a self-grant mutation and its
// granted gate read (RefreshChainCustody); `kernel/oracles/self-role-grant.ts` mirrors it as
// `KERNEL_MAX_REFRESH_CHAIN_HOPS` (pinned equal in `tests/kernel-self-role-grant.test.ts`); a longer chain fails closed.
export const MAX_REFRESH_CHAIN_HOPS = 3
