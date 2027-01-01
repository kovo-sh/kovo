/** RPC handlers for the GitHub connector: auth status, device flow, PAT, repo listing + sync (`src/actions.ts`). */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { recordGithubConnectedTelemetry, recordReposConnectedTelemetry } from '../../orchestration/telemetry/telemetry-hooks.ts'
import { replaceRepoDerivedSpecs } from '../../remediation/project-repo-resync.ts'
import type { ActionContext } from '../action-context.ts'

function getGithubStatus({ store, vcs }: ActionContext) {
  return vcs.authStatus(store().directory)
}

async function startDeviceFlow({ store, vcs }: ActionContext, data: { clientId?: string } | undefined) {
  const db = store()
  return vcs.startDeviceFlow({
    dataDir: db.directory,
    ...(data?.clientId ? { clientId: data.clientId } : {}),
  })
}

async function pollDeviceFlow({ store, vcs }: ActionContext, data: { flowId: string }) {
  const db = store()
  const result = await vcs.pollDeviceFlow(data.flowId, { dataDir: db.directory })
  if (result.status === 'authorized') recordGithubConnectedTelemetry(db)
  return result
}

function cancelDeviceFlow({ vcs }: ActionContext, data: { flowId: string }) {
  return vcs.cancelDeviceFlow(data.flowId)
}

/**
 * Validate a candidate PAT against GitHub from a throwaway mode-0600 vault BEFORE touching the workspace vault, so a
 * mistyped/revoked PAT (401/403/network error) never destroys a working GitHub App / device-flow / PAT connection.
 */
async function saveGithubToken({ store, vcs }: ActionContext, data: { token: string }) {
  const db = store()
  const candidateDir = mkdtempSync(join(tmpdir(), 'kovo-github-pat-candidate-'))
  try {
    vcs.saveToken(candidateDir, data.token)
    const listed = await vcs.listRepos({ dataDir: candidateDir })
    vcs.saveToken(db.directory, data.token)
    recordGithubConnectedTelemetry(db)
    return {
      status: vcs.authStatus(db.directory),
      repos: listed.repos,
      defaultSelected: vcs.defaultSelectedRepoNames(listed.repos),
      truncated: listed.truncated,
    }
  } finally {
    vcs.clearToken(candidateDir)
    rmSync(candidateDir, { recursive: true, force: true })
  }
}

function clearGithubToken({ store, vcs }: ActionContext) {
  const db = store()
  const res = vcs.clearToken(db.directory)
  return {
    cleared: res.cleared,
    status: vcs.authStatus(db.directory),
  }
}

async function listGithubRepositories({ store, vcs }: ActionContext) {
  const db = store()
  const status = vcs.authStatus(db.directory)
  // An unreadable credential goes on to `listRepos`, which throws the reason.
  if (!status.configured && !status.unreadableFiles.includes('github.pat')) {
    return { status, repos: [], defaultSelected: [], truncated: false }
  }
  const listed = await vcs.listRepos({ dataDir: db.directory })
  return {
    status: vcs.authStatus(db.directory),
    repos: listed.repos,
    defaultSelected: vcs.defaultSelectedRepoNames(listed.repos),
    truncated: listed.truncated,
  }
}

async function syncGithubRepositories({ store, vcs }: ActionContext, data: { projectId: string; repos: string[] }) {
  const db = store()
  db.project(data.projectId)
  const repoErrors: string[] = []
  // Isolate per-repo failures so repos that did clone still get their specs imported (partial sync).
  const synced = await vcs.syncRepos(data.repos, undefined, {
    dataDir: db.directory,
    cloneDir: vcs.reposDir(db.directory, data.projectId),
    continueOnError: true,
    onRepoError: (fullName, error) => repoErrors.push(`${fullName}: sync failed: ${error.message}`),
  })
  if (synced.length > 0) recordReposConnectedTelemetry(db, synced.length)
  let specsImported = 0
  let staleSpecsRemoved = 0
  const warnings: string[] = [...repoErrors]
  for (const repo of synced) {
    warnings.push(...repo.warnings)
    const specs = replaceRepoDerivedSpecs(db, data.projectId, repo)
    specsImported += specs.specsImported
    staleSpecsRemoved += specs.staleSpecsRemoved
    warnings.push(...specs.keptSpecWarnings)
  }
  return {
    repos: synced.map(r => ({
      fullName: r.fullName,
      defaultBranch: r.defaultBranch,
      filesCount: r.files.length,
      specsCount: r.specs.length,
    })),
    specsImported,
    staleSpecsRemoved,
    warnings,
  }
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const githubRpc = Object.freeze({
  getGithubStatus,
  startDeviceFlow,
  pollDeviceFlow,
  cancelDeviceFlow,
  saveGithubToken,
  clearGithubToken,
  listGithubRepositories,
  syncGithubRepositories,
})
