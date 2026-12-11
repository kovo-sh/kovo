/**
 * Browser-navigation half of the rejection contract checklist (`prove-rejection-diagnostics.ts`): an
 * attestation-armed `kovo.browser.visit` / `session` navigation carries its own settlement slot tag
 * (`BrowserAttestationRecord.roleTag`, the tag `browser_exec` settles on), so a role slot is matched by a tagged
 * exchange step OR a tagged navigation. Advisory facts only (slot tags and counts, never URLs or nonces).
 */
import type { ProveSettlementKind } from './oracle-spec-registry.ts'

/** One registry role slot matched by exchange steps and/or attested navigations (both 1-based, round order). */
export interface RoleSlotEvidence {
  readonly role: string
  readonly alts: readonly string[]
  readonly steps: readonly number[]
  readonly navigations: readonly number[]
}

/** 1-based attested navigations whose slot tag is one of `alts` (`null` = an untagged navigation). */
export const navigationsTaggedOf = (
  navigationTags: readonly (string | null)[],
  alts: readonly string[],
): number[] => navigationTags.flatMap((t, i) => (t !== null && alts.includes(t) ? [i + 1] : []))

/** A slot no exchange step and no attested navigation played. */
export const roleSlotMissing = (r: RoleSlotEvidence): boolean =>
  r.steps.length === 0 && r.navigations.length === 0

/** `probe|alias:#2+nav#1` (exchange steps, then navigations) or `probe|alias:missing`. */
export function renderRoleSlot(r: RoleSlotEvidence): string {
  const hits = [...r.steps.map(s => `#${s}`), ...r.navigations.map(n => `nav#${n}`)]
  return `${r.alts.join('|')}:${hits.length > 0 ? hits.join('+') : 'missing'}`
}

/** The `fix:` line of a missing slot: `browser_exec` settles on attested navigations, every other route on exchanges. */
export function roleSlotFixOf(settlement: ProveSettlementKind, r: RoleSlotEvidence): string {
  const plays = r.alts.join('|')
  return settlement === 'browser_exec'
    ? `arm the navigation that plays ${plays}: ` +
        `kovo.browser.visit(persona, '/path', { attestationNonce: n, role: '${r.role}' })`
    : `tag the step that plays ${plays}: kovo.http(persona, 'METHOD /path', { role: '${r.role}' })`
}

/** Distinct slot tags the round carried: exchange role tags, then attested-navigation slot tags. */
export const presentRoleTagsOf = (
  exchangeTags: readonly (string | undefined)[],
  navigationTags: readonly (string | null)[],
): string[] => [
  ...new Set([...exchangeTags, ...navigationTags].flatMap(t => (t != null ? [t] : []))),
]

/** `[a:2,b:1]` histogram in first-seen order. */
export function histogramOf(values: readonly string[]): string {
  const counts = new Map<string, number>()
  for (const v of values) counts.set(v, (counts.get(v) ?? 0) + 1)
  return `[${[...counts].map(([k, n]) => `${k}:${n}`).join(',')}]`
}

/** `navigations=[probe:1,control:1]` observation fragment; none when the round armed no navigation. */
export const navigationObservationOf = (navigationTags: readonly (string | null)[]): string[] =>
  navigationTags.length > 0
    ? [`navigations=${histogramOf(navigationTags.map(t => t ?? 'untagged'))}`]
    : []
