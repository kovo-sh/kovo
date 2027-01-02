/**
 * The source checkout every test run mounts by default: a run needs readable source, so no helper starts one without.
 * The committed tree declares no HTTP route; a test that reads source mounts its own instead.
 */
import { cpSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { unwrapOrThrow } from '../../src/server/core/fx/result.ts'
import { createSeamRepoPort } from '../../src/server/engine/coding-swarm/seam-repo-port.ts'
import { intakeError, runSourceOf } from '../../src/server/orchestration/execution-grants.ts'
import { projectReposDir } from '../../src/server/remediation/github-repo-sync-api.ts'
import type { Store } from '../../src/server/store.ts'

/** The committed checkout itself. Runs mount a copy, so nothing may write here. */
export const SOURCE_REPO_DIR = fileURLToPath(new URL('../fixtures/source-repo', import.meta.url))

/** The `sourceRepo` port of a hand-built prove host, over the same checkout. */
export const TEST_SOURCE_REPO = { kind: 'mounted', repoRoot: SOURCE_REPO_DIR } as const

/** The `repo` port of a hand-built runtime, as the seam opens it over the committed checkout. */
export const sourceRepoPort = () => createSeamRepoPort(SOURCE_REPO_DIR)

/** Where a project's checkout is mounted unless the caller names another place. */
export const DEFAULT_SOURCE_REPO = 'acme/app'

/** Copy the checkout to `<owner>/<repo>` of the project and return its path; files the caller adds there join it. */
export function mountSourceRepo(
  dataDir: string,
  projectId: string,
  repo: string = DEFAULT_SOURCE_REPO,
): string {
  const dir = join(projectReposDir(dataDir, projectId), ...repo.split('/'))
  cpSync(SOURCE_REPO_DIR, dir, { recursive: true })
  return dir
}

/** The source folder of a stored run, asked for as the product does just before it opens the run's session. */
export function sourceDirOf(storage: Store, runId: string): string {
  return unwrapOrThrow(runSourceOf(storage, storage.run(runId).projectId), intakeError)
}
