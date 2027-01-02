// The levels of findings as the dashboard names them, for every text this CLI prints. The server's table is `exportedTierSpec` in
// `src/lead.ts`; this package ships on its own, so `tests/report-shows-both-levels.test.mjs` pins the two to the same words.

/** @typedef {'tier_1_proved' | 'tier_2_live_verified' | 'tier_3_source_evidenced'} FindingLevel */

/** @type {Readonly<Record<FindingLevel, string>>} */
export const LEVEL_NAMES = Object.freeze({
  tier_1_proved: 'Tier 1 — Proved',
  tier_2_live_verified: 'Tier 2 — Live Verified',
  tier_3_source_evidenced: 'Tier 3 — Source-Evidenced',
})
export const LIVE_VERIFIED = LEVEL_NAMES.tier_2_live_verified

/** What the second level means, for a reader who knows nothing of Kovo. */
export const LIVE_VERIFIED_MEANS =
  'Kovo saw this on the running app, and a second look judged it a fault, but the strict check did not prove it: look at it yourself.'
