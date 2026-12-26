/**
 * Fail-closed guards on a legacy replay: whether a stored agent-script envelope may be retested, and the receipt gate mode.
 */

export type ProofReceiptMode = 'off' | 'shadow' | 'strict'

/**
 * Confirmation gate mode for legacy declarative replay specs:
 *  - `strict` (default): `verifyReceipt()` is the final confirmation gate and vetoes any
 *    unsubstantiated DSL confirmation (never widens a non-confirming verdict).
 *  - `shadow` / `advisory`: records the receipt without changing the DSL verdict (explicit env
 *    override, allowed ONLY when `NODE_ENV === 'test'`).
 *  - `off` / `0` / `false` / `no`: disables receipt evaluation on legacy DSL replays (allowed
 *    ONLY when `NODE_ENV === 'test'`).
 */
export function proofReceiptMode(
  env: Readonly<Record<string, string | undefined>> = {},
): ProofReceiptMode {
  const raw = (env.KOVO_PROOF_RECEIPT ?? '').trim().toLowerCase()
  const requested: ProofReceiptMode =
    raw === '0' || raw === 'off' || raw === 'false' || raw === 'no'
      ? 'off'
      : raw === 'shadow' || raw === 'advisory'
        ? 'shadow'
        : 'strict'
  if (requested !== 'strict') {
    const nodeEnv = (env.NODE_ENV ?? '').trim().toLowerCase()
    if (nodeEnv !== 'test') {
      throw new Error(
        `KOVO_PROOF_RECEIPT=${raw} (${requested}) is rejected outside NODE_ENV=test; strict receipt confirmation is mandatory.`,
      )
    }
  }
  return requested
}

export function validateReplayAgentScriptEnvelope(input: {
  specKind?: unknown
  origin: string
  verdict: string
  envelopeTrust?: 'host_persisted' | 'untrusted'
  tier: number
  canRead: (origin: string) => boolean
  hasStoredMatch?: () => boolean
}): { ok: true } | { ok: false; reason: string } {
  if (input.envelopeTrust === 'untrusted') {
    return {
      ok: false,
      reason: 'Untrusted model-supplied agentScript envelope rejected by verification kernel.',
    }
  }
  if (input.specKind === 'static_ast_proof') {
    return {
      ok: false,
      reason: 'static_ast_proof cannot carry or execute a live agentScript envelope.',
    }
  }
  if (input.tier === 0) {
    return { ok: false, reason: 'Live agentScript retest is disabled in Tier 0.' }
  }
  if (!input.origin || !input.canRead(input.origin)) {
    return {
      ok: false,
      reason: `agentScript envelope origin ${input.origin || '(missing)'} is not in approved scope.`,
    }
  }
  if (input.verdict !== 'confirmed') {
    return {
      ok: false,
      reason: `agentScript envelope verdict must be "confirmed" to retest (got "${input.verdict}").`,
    }
  }
  if (input.hasStoredMatch && input.envelopeTrust !== 'host_persisted' && !input.hasStoredMatch()) {
    return {
      ok: false,
      reason: 'agentScript envelope has no matching host-confirmed proof record in run storage.',
    }
  }
  return { ok: true }
}
