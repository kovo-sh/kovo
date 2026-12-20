/** Model thinking/role affinities, specialist profiles, and the swarm message board vocabulary. */

/** `xhigh` is the maximum effort an operator / profile may select; endpoints rejecting it are stripped on first 400. */
export const thinkingLevels = ['off', 'low', 'medium', 'high', 'xhigh'] as const
export type ThinkingLevel = (typeof thinkingLevels)[number]

export const roleAffinities = ['reasoning', 'tactical', 'fast', 'any'] as const
export type RoleAffinity = (typeof roleAffinities)[number]

export const specialistProfiles = [
  'bola-bfla-specialist',
  'injection-parser-specialist',
  'auth-session-oauth-specialist',
  'client-browser-dom-specialist',
  'graphql-api-specialist',
  'business-logic-race-specialist',
  'protocol-cache-edge-specialist',
] as const
export type SpecialistProfile = (typeof specialistProfiles)[number]

// --- Swarm Message Board (v5 M5 Phase 1) -----------------------------------
export const boardMemberRoles = ['coordinator', 'specialist', 'verifier', 'system'] as const
export type BoardMemberRole = (typeof boardMemberRoles)[number]

export const boardMemberStates = ['working', 'waiting', 'paused', 'retired'] as const
export type BoardMemberState = (typeof boardMemberStates)[number]

export const boardMessageKinds = [
  'brief',
  'claim',
  'handoff',
  'lead',
  'blocker',
  'approval',
  'verdict',
  'status',
  'note',
] as const
export type BoardMessageKind = (typeof boardMessageKinds)[number]

export const boardAuthorRoles = [
  'operator',
  'coordinator',
  'specialist',
  'verifier',
  'system',
] as const
export type BoardAuthorRole = (typeof boardAuthorRoles)[number]

/** Canonical short handle grammar for roster members (reserved names excluded separately). */
export const boardHandlePattern = /^[a-z][a-z0-9_-]{1,23}$/
/** Hard cap on board post bodies so peer text cannot carry bulk HTTP dumps into prompts. */
export const maxBoardBodyLength = 1200
/** Handles usable in @mentions even before a member row exists (lazy spawn). */
export const boardSystemHandles = [
  'coordinator',
  'operator',
  'verifier',
  'broker',
  'canary',
] as const
/** Handles no specialist may claim: system actors plus the `system` author and `@all` broadcast handles. */
export const boardReservedHandles: readonly string[] = [...boardSystemHandles, 'system', 'all']

export const specialistHandleByProfile: Record<SpecialistProfile, string> = {
  'bola-bfla-specialist': 'bola',
  'injection-parser-specialist': 'injection',
  'auth-session-oauth-specialist': 'auth',
  'client-browser-dom-specialist': 'browser',
  'graphql-api-specialist': 'graphql',
  'business-logic-race-specialist': 'logic',
  'protocol-cache-edge-specialist': 'edge',
}

export const specialistProfileByHandle: Record<string, SpecialistProfile> =
  /* @__PURE__ */ Object.fromEntries(
    Object.entries(specialistHandleByProfile).map(([profile, handle]) => [
      handle,
      profile as SpecialistProfile,
    ]),
  )

/** Canonical roster offered by the composer autocomplete and roster strip. */
export const canonicalBoardHandles = [
  'coordinator',
  'verifier',
  'broker',
  ...Object.values(specialistHandleByProfile),
] as const

/** Strip an optional leading '@' and validate/normalize a handle. Returns null when invalid. */
export function normalizeBoardHandle(input: string): string | null {
  const handle = input.trim().replace(/^@+/, '').toLowerCase()
  return boardHandlePattern.test(handle) ? handle : null
}

/** Extract unique, normalized @handle mentions from plain text, excluding email-like tokens. */
export function parseBoardMentions(text: string): string[] {
  const mentions: string[] = []
  const seen = new Set<string>()
  for (const match of text.matchAll(/(^|[^A-Za-z0-9_.@-])@([a-z][a-z0-9_-]{1,23})\b/gi)) {
    const handle = match[2]!.toLowerCase()
    if (seen.has(handle)) continue
    seen.add(handle)
    mentions.push(handle)
  }
  return mentions
}
