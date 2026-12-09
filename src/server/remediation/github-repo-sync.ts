import {
  parseGoMod,
  parsePackageJson,
  parsePackageLock,
  parsePnpmLock,
  parsePoetryLock,
  parsePyproject,
  parseRequirements,
  parseYarnLock,
  type RawDep,
} from '../engine/sca-lockfile-parsers.ts'
import type { MeasureDirectoryOptions, RepoDependency, SyncedRepoSpec } from './github-repo-sync-types.ts'
import { measureDirectoryUsage } from './github-repo-sync-api.ts'
import { bindGithubRepoSyncHostPort, type ClonedRepoSpecInput } from './github-repo-sync-host.ts'
import { RepoWorkspaceManager } from './github-repo-sync-workspace.ts'

export {
  DEFAULT_CLONE_DEPTH,
  DEFAULT_MAX_PROJECT_DISK_BYTES,
  DEFAULT_MAX_PROJECT_FILES,
  DEFAULT_MAX_REPO_DEPTH,
  DEFAULT_MAX_REPO_DISK_BYTES,
  DEFAULT_MAX_REPO_FILES,
  RepoDepthLimitExceededError,
  RepoDiskQuotaExceededError,
  RepoFileLimitExceededError,
  RepoWorkspaceBusyError,
} from './github-repo-sync-types.ts'
export type {
  DirectoryMeasurement,
  GithubSyncOptions,
  MeasureDirectoryOptions,
  OrphanCleanupResult,
  ProjectMountedRepo,
  RepoCommitDiffMining,
  RepoDependency,
  RepoWorkspaceManagerOptions,
  SyncedGithubRepo,
  SyncedRepoFile,
  SyncedRepoSpec,
  UnlinkMountedRepoOptions,
  UnlinkMountedRepoResult,
} from './github-repo-sync-types.ts'
export {
  buildHardenedGitCloneArgs,
  readRepoCommitDiffs,
  verifyAndStripRepoSymlinks,
} from './github-repo-sync-git.ts'
export {
  isRepoOperationLocked,
  withRepoOperationLock,
} from './github-repo-sync-helpers.ts'
export {
  cleanupOrphanedRepoDirs,
  listMountedRepos,
  listProjectMountedRepos,
  measureDirectoryUsage,
  measureProjectDiskBytes,
  projectReposDir,
  unlinkProjectMountedRepo,
  unlinkProjectMountedRepoLocked,
} from './github-repo-sync-api.ts'
export { cloneGithubRepos } from './github-repo-sync-clone.ts'
export { RepoWorkspaceManager, syncGithubRepos } from './github-repo-sync-workspace.ts'

function isTestRuntime(): boolean {
  if (typeof process === 'undefined') return false
  return Boolean(process.env.NODE_TEST_CONTEXT)
    || process.env.NODE_ENV === 'test'
    || (Array.isArray(process.execArgv) && process.execArgv.includes('--test'))
}

function parsePositiveEnvBytes(name: string): number | undefined {
  if (typeof process === 'undefined' || !process.env) return undefined
  const raw = process.env[name]?.trim()
  if (!raw) return undefined
  const parsed = Number(raw)
  if (!Number.isFinite(parsed) || parsed <= 0) return undefined
  return Math.floor(parsed)
}

/**
 * Asynchronously measure directory disk usage in bytes, failing closed on over-depth
 * directories (`> 32` by default) and file/inode caps.
 */
export async function measureDirectoryBytes(
  dirPath: string,
  options: MeasureDirectoryOptions = {},
): Promise<number> {
  const usage = await measureDirectoryUsage(dirPath, options)
  return usage.bytes
}

const defaultMaxLockfileBytes = 8 * 1024 * 1024

const skippedDirNames = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.vercel',
  'coverage',
  'vendor',
  '__pycache__',
  '.venv',
  'target',
])

/** Lowercased basenames `parseDependenciesFromFile` dispatches to an authoritative SCA parser. */
const dependencyFileParsers: ReadonlyMap<string, (text: string, warnings: string[], label: string) => RepoDependency[]> = new Map([
  ['package.json', (text, warnings, label) => toRepoDeps('npm', parsePackageJson(text, warnings, label)?.exact ?? [], label)],
  ['package-lock.json', (text, warnings, label) => toRepoDeps('npm', parsePackageLock(text, warnings, label), label)],
  ['pnpm-lock.yaml', (text, _warnings, label) => toRepoDeps('npm', parsePnpmLock(text, '.'), label)],
  ['yarn.lock', (text, _warnings, label) => toRepoDeps('npm', parseYarnLock(text), label)],
  ['requirements.txt', (text, _warnings, label) => toRepoDeps('PyPI', parseRequirements(text, false), label)],
  ['pyproject.toml', (text, _warnings, label) => toRepoDeps('PyPI', parsePyproject(text), label)],
  ['poetry.lock', (text, _warnings, label) => toRepoDeps('PyPI', parsePoetryLock(text), label)],
  ['uv.lock', (text, _warnings, label) => toRepoDeps('PyPI', parsePoetryLock(text), label)],
  ['go.mod', (text, _warnings, label) => toRepoDeps('Go', parseGoMod(text), label)],
])

/** Manifest/lockfile basenames (other than `package.json`) the cloned-tree walk indexes and parses. */
const lockfileNames: ReadonlySet<string> = new Set([...dependencyFileParsers.keys()].filter(name => name !== 'package.json'))

function toRepoDeps(ecosystem: string, raw: readonly RawDep[], sourceFile: string): RepoDependency[] {
  return raw.map(dep => ({ ecosystem, package: dep.name, version: dep.version, sourceFile }))
}

/**
 * Thin dispatcher onto the authoritative SCA lockfile parsers (`engine/sca-lockfile-parsers.ts`), keyed by
 * lowercased basename. Parser diagnostics (e.g. invalid JSON) are appended to `warnings` when supplied (the
 * cloned-tree walk passes its per-repo warnings); ad-hoc callers that only want the dependency list get a
 * throwaway array by default. Unsupported basenames yield `[]`.
 */
export function parseDependenciesFromFile(filePath: string, content: string, warnings: string[] = []): RepoDependency[] {
  const base = (filePath.split('/').pop() ?? filePath).toLowerCase()
  const parse = dependencyFileParsers.get(base)
  return parse ? parse(content, warnings, filePath) : []
}

function deduplicateDependencies(allDependencies: readonly RepoDependency[]): RepoDependency[] {
  const depMap = new Map<string, RepoDependency>()
  for (const dep of allDependencies) {
    const key = `${dep.ecosystem}:${dep.package}`
    const existing = depMap.get(key)
    const isManifest = dep.sourceFile.endsWith('package.json') || dep.sourceFile.endsWith('pyproject.toml')
    const existingIsManifest = existing
      ? (existing.sourceFile.endsWith('package.json') || existing.sourceFile.endsWith('pyproject.toml'))
      : false
    if (!existing || (!isManifest && existingIsManifest)) {
      depMap.set(key, dep)
    }
  }
  return [...depMap.values()]
}

function buildDependenciesSpec(fullName: string, dependencies: readonly RepoDependency[]): SyncedRepoSpec | null {
  if (dependencies.length === 0) return null
  const depLines = dependencies
    .slice(0, 600)
    .map(d => `${d.ecosystem}:${d.package}@${d.version} (${d.sourceFile})`)
  return {
    name: `${fullName}:dependencies`.slice(0, 160),
    kind: 'notes',
    content: `# Extracted Dependencies for ${fullName} (${dependencies.length} total)\n\n${depLines.join('\n')}`,
  }
}

function buildClonedRepoSpecs(input: ClonedRepoSpecInput): SyncedRepoSpec[] {
  const specs: SyncedRepoSpec[] = []

  const inventoryLines = [
    `# Cloned Repository Inventory: ${input.fullName}`,
    '',
    `- Repository: ${input.fullName}`,
    `- Branch: ${input.defaultBranch}${input.commitSha ? ` (${input.commitSha})` : ''}`,
    `- Container Mount Path (read-only): ${input.mountPath}`,
    `- Total Files: ${input.treeCount}`,
    `- Top-Level Directories: ${input.topLevelDirs.length ? input.topLevelDirs.join(', ') : '(none)'}`,
    `- Top-Level Files: ${input.topLevelFiles.length ? input.topLevelFiles.slice(0, 40).join(', ') : '(none)'}`,
    `- Manifests & Lockfiles Scanned (${input.manifestPaths.length}): ${input.manifestPaths.length ? input.manifestPaths.slice(0, 40).join(', ') : '(none)'}`,
    `- Dependencies Extracted: ${input.dependencies.length}`,
    '',
    'Explore this full codebase inside `derive_evidence` using standard bash commands:',
    `- \`find ${input.mountPath} -maxdepth 3\``,
    `- \`grep -rn "pattern" ${input.mountPath}\` or \`rg -n "pattern" ${input.mountPath}\``,
    `- \`sed -n '1,120p' ${input.mountPath}/path/to/file\``,
  ]
  specs.push({
    name: `${input.fullName}:inventory`.slice(0, 160),
    kind: 'notes',
    content: inventoryLines.join('\n'),
  })

  for (const file of input.schemaFiles) {
    if (file.category === 'openapi') {
      specs.push({
        name: `${input.fullName}:${file.path}`.slice(0, 160),
        kind: 'openapi',
        content: file.content.slice(0, 512 * 1024),
      })
    } else if (file.category === 'graphql') {
      specs.push({
        name: `${input.fullName}:${file.path}`.slice(0, 160),
        kind: 'graphql',
        content: file.content.slice(0, 512 * 1024),
      })
    }
  }

  const depSpec = buildDependenciesSpec(input.fullName, input.dependencies)
  if (depSpec) specs.push(depSpec)

  return specs
}

let sharedRepoWorkspaceManager: RepoWorkspaceManager | null = null

export function getSharedRepoWorkspaceManager(): RepoWorkspaceManager {
  if (!sharedRepoWorkspaceManager) {
    sharedRepoWorkspaceManager = new RepoWorkspaceManager()
  }
  return sharedRepoWorkspaceManager
}

bindGithubRepoSyncHostPort({
  isTestRuntime,
  parsePositiveEnvBytes,
  gitProcessEnv: () => ({ PATH: process.env.PATH, HOME: process.env.HOME }),
  resolveFetch: fetchImpl => fetchImpl ?? fetch,
  parseDependenciesFromFile,
  deduplicateDependencies,
  buildClonedRepoSpecs,
  defaultMaxLockfileBytes,
  skippedDirNames,
  lockfileNames,
})
