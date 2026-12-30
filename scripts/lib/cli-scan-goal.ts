/** The goal `kovo scan` saves when the user gives none. It is also the run's title, so it names the scan mode. */
import { runModeMeta, runModeOf } from '../../src/components/run-state.ts'
import type { CapabilityTier } from '../../src/domain.ts'

export function defaultScanGoal(input: {
  readonly tier: CapabilityTier
  readonly origins: readonly string[]
  readonly mountedRepos: readonly string[]
  readonly diff: { readonly base: string; readonly changedFiles: readonly string[] } | null
}): string {
  const { tier, origins, mountedRepos, diff } = input
  // `kovo scan` sets no approval policy, so its Tier 3 runs are Supervised.
  const mode = runModeMeta[runModeOf({ capabilityTier: tier })].scanLabel
  const target = origins.length ? `of ${origins.join(', ')}` : 'over mounted source repositories'
  const repos = mountedRepos.length ? ` with mounted repos: ${mountedRepos.join(', ')}` : ''
  const scope = diff
    ? ` PR-diff mode (${diff.base}...HEAD): prioritize changed files and their callers: ${diff.changedFiles
        .slice(0, 40)
        .join(', ')}.`
    : ''
  return `${mode} ${target}${repos}.${scope}`
}
