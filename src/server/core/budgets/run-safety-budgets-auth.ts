/** Run-bounded session verification evidence. Oversized observations cannot provide body evidence. */
export const SESSION_LIVENESS_BUDGET = Object.freeze({
  maxBodyChars: 262_144,
  maxVerifyPathChars: 512,
})

/** Keep admitted templates until run disposal. The broker reports when new evidence cannot be admitted. */
export const PERSONA_SESSION_KEEPER_LIMITS = Object.freeze({
  maxTemplates: 4_096,
  minSoftRefreshIntervalMs: 5_000,
  consecutiveFailureThreshold: 3,
})

/**
 * Generic login-response credential discovery. The JSON walk and replay ladder are bounded so a hostile
 * login body cannot amplify into unbounded traversal or credential-bearing probes; exceeding either bound
 * reports `truncated` and fails closed unless a replay already confirmed a candidate.
 */
export const PERSONA_TOKEN_DISCOVERY_BUDGET = Object.freeze({
  maxDepth: 12,
  maxNodes: 4_096,
  maxReplayCandidates: 8,
})
