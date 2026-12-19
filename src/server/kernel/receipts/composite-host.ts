/**
 * Host-recorded exchange view + HTTP method-token normalization for agent-script proofs (W4-A2, R3-05 kernel).
 *
 * The inline verification shell (`src/server/verify/inline/exec-verify.ts`) reads verified terminals through this
 * shape and normalizes their method tokens here. The prod-dead host-origin / persistence-gate helpers formerly in
 * this module were deleted by BL-TRIM-COMPOSITE-HOST-AND-STRUCTURAL-DIFF; composite verdicts flow exclusively
 * through `composite-receipt.ts` + the canonical `composite-terminal.ts` resolver.
 *
 * Synchronous and side-effect free: no imports.
 */

/** Host-recorded exchange view derived strictly from signed host transcripts / broker exchanges. */
export interface HostRecordedExchangeView {
  exchangeId: string
  origin: string
  method: string | null
  pathAndQuery: string
  status: number | null
  sessionRole: string | null
}

/** Uppercase HTTP method token; empty and wildcard `ANY` normalize to null. */
export function normalizeMethodToken(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const upper = raw.trim().toUpperCase()
  if (!upper || upper === 'ANY') return null
  return upper
}
