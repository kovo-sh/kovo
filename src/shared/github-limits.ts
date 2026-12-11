/**
 * Isomorphic GitHub connector limits consumed by UI components without importing `src/server/**`.
 *
 * - `GITHUB_SYNC_REPO_MAX`: repositories accepted per sync batch (`syncGithubRepositories` validator
 *   in `src/actions.ts`). The UI blocks larger selections instead of truncating them.
 * - `GITHUB_REPO_LIST_MAX`: default repository-list size returned by the server lister
 *   (`src/server/github-auth.ts` `maxRepos` default); drives the "showing the N most recent" copy.
 */
export const GITHUB_SYNC_REPO_MAX = 20
export const GITHUB_REPO_LIST_MAX = 200
