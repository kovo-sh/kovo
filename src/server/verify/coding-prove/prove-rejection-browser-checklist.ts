/**
 * Browser-navigation half of the rejection contract checklist (`prove-rejection-diagnostics.ts`): an
 * attestation-armed `kovo.browser.visit` / `session` navigation carries its own settlement slot tag
 * (`BrowserAttestationRecord.roleTag`, the tag `browser_exec` settles on), so a role slot is matched by a tagged
 * exchange step OR a tagged navigation. Advisory facts only (slot tags and counts, never URLs or nonces).
 */
import { ARRAY_SLOTS } from './prove-explicit-binding-keys.ts'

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

/** `kovo.diff` arms: each binds its one attributed exchange to the slot of the same name (`prove-diff.ts`). */
const DIFF_ARMS: readonly string[] = ['control', 'probe']

/**
 * SDK v2 statement that fills one exchange-settled slot: a `kovo.diff` arm for its own slot names, an array
 * `kovo.bind` for a multi-exchange slot (`ARRAY_SLOTS`; one bare exchange there throws `expected an array`, and
 * `parallel` members go out together through the host-scheduled `kovo.sync` barrier), else `kovo.bind` of one
 * `user.fetch` response (`user.fetch` takes no `role`: the slot comes from the arm or the bind).
 */
export const roleSlotArmOf = (role: string): string => {
  if (DIFF_ARMS.includes(role)) return `kovo.diff({ ${role}: () => user.fetch(url, init), ... })`
  const key = [...ARRAY_SLOTS].find(([k, tag]) => k === role || tag === role)?.[0]
  if (key === undefined) return `kovo.bind({ ${role}: await user.fetch(url, init) })`
  return key === 'parallel'
    ? `kovo.bind({ ${key}: await kovo.sync([() => user.fetch(url, init), () => user.fetch(url, init)]) })`
    : `kovo.bind({ ${key}: [await user.fetch(url, init), await user.fetch(url, init)] })`
}

/** Distinct slot tags the round carried: exchange role tags, then attested-navigation slot tags. */
export const presentRoleTagsOf = (
  exchangeTags: readonly (string | undefined)[],
  navigationTags: readonly (string | null)[],
): string[] => [
  ...new Set([...exchangeTags, ...navigationTags].flatMap(t => (t != null ? [t] : []))),
]
