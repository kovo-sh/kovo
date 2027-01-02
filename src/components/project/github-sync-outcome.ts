/** Outcome of the first GitHub sync of a new project: failed repositories and thrown-error codes (no React). */

/** A project that was created while some of its selected repositories failed to sync. */
export interface PartialRepoSync {
  readonly projectId: string
  readonly projectName: string
  readonly requested: number
  /** One line per failed repository, starting with its full name. */
  readonly failed: readonly string[]
}

/**
 * One line per requested repository the server did not sync: its own warning (`owner/repo: sync failed: …`), or just
 * the name when the server gave none. Warnings about repositories that did sync are left out.
 */
export function failedRepoLines(
  requested: readonly string[],
  result: {
    readonly repos: readonly { readonly fullName: string }[]
    readonly warnings: readonly string[]
  },
): string[] {
  const synced = new Set(result.repos.map(repo => repo.fullName))
  return requested
    .filter(name => !synced.has(name))
    .map(name => result.warnings.find(warning => warning.startsWith(`${name}: `)) ?? name)
}

/**
 * Map an initial GitHub sync failure to a fixed error code for the project
 * page's banner. Only the code crosses the URL; the project page owns the copy,
 * so raw server text (or anything a crafted link puts in `?syncError=`) is
 * never rendered.
 */
export function classifyGithubSyncError(err: unknown): string {
  const text = err instanceof Error ? err.message : typeof err === 'string' ? err : ''
  if (/rate.?limit|secondary rate|\b429\b/i.test(text)) return 'rate_limited'
  if (/\b401\b|bad credentials|unauthori[sz]ed|token|not connected|no github|reconnect/i.test(text))
    return 'auth'
  if (/\b40[34]\b|not found|forbidden|permission|access denied|not accessible/i.test(text))
    return 'repo_access'
  if (/timed? ?out|timeout|network|fetch failed|ECONN|ENOTFOUND|EAI_AGAIN|socket/i.test(text))
    return 'network'
  if (/too large|size limit|exceeds/i.test(text)) return 'too_large'
  return 'unknown'
}
