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
