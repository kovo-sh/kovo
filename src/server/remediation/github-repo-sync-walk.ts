/**
 * Cloned working-tree walk (split from `github-repo-sync.ts`): strips symlinks, normalizes uid-10001
 * readable permissions, and indexes manifests, lockfiles, and API schemas with redacted bounded previews.
 * Every API schema is indexed (no count cap): the walk is bounded by the registered repo admission ceilings
 * (`DEFAULT_MAX_REPO_FILES` / `DEFAULT_MAX_REPO_DISK_BYTES`) and each preview by `maxFileBytes`.
 */
import { chmodSync, lstatSync, readdirSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import { isOpenApiDocument } from '../core/http/openapi-document.ts'
import { parseJsonOrYaml } from '../discovery/providers/phase0/surface-parsers.ts'
import { type NamedSecret, redact } from '../redact.ts'
import type { RepoDependency, SyncedRepoFile } from './github-repo-sync-types.ts'
import {
  chmodTreeReadable,
  isSymlinkEscapingRoot,
  redactThenTruncate,
  sanitizeGitMetadata,
} from './github-repo-sync-git.ts'
import { githubRepoSyncHost } from './github-repo-sync-host.ts'

export function walkClonedRepo(
  rootDir: string,
  secrets: readonly NamedSecret[],
  maxFileBytes: number,
  warnings: string[],
): {
  treeCount: number
  topLevelDirs: string[]
  topLevelFiles: string[]
  manifestPaths: string[]
  files: SyncedRepoFile[]
  schemaFiles: SyncedRepoFile[]
  dependencies: RepoDependency[]
} {
  const {
    skippedDirNames,
    lockfileNames,
    defaultMaxLockfileBytes,
    parseDependenciesFromFile,
    deduplicateDependencies,
  } = githubRepoSyncHost()
  const resolvedRoot = realpathSync(rootDir)
  const topLevelDirs: string[] = []
  const topLevelFiles: string[] = []
  const manifestPaths: string[] = []
  const files: SyncedRepoFile[] = []
  const schemaFiles: SyncedRepoFile[] = []
  const allDependencies: RepoDependency[] = []
  let treeCount = 0

  const visit = (currentDir: string, depth: number) => {
    chmodSync(currentDir, 0o755)
    const entries = readdirSync(currentDir, { withFileTypes: true })
    entries.sort((a, b) => a.name.localeCompare(b.name))

    for (const entry of entries) {
      const fullPath = join(currentDir, entry.name)
      const lstat = lstatSync(fullPath)

      // Strip ALL symlinks unconditionally so mounts and patch tooling never traverse links.
      if (lstat.isSymbolicLink()) {
        const escaped = isSymlinkEscapingRoot(fullPath, resolvedRoot)
        rmSync(fullPath, { force: true })
        warnings.push(
          `${escaped ? 'Removed out-of-tree symlink' : 'Removed in-tree symlink'}: ${relative(rootDir, fullPath).split(sep).join('/')}`,
        )
        continue
      }

      if (lstat.isDirectory()) {
        if (entry.name === '.git') {
          // Preserve bounded history for Stage-3 regression mining; sanitize + make readable.
          sanitizeGitMetadata(fullPath)
          chmodTreeReadable(fullPath)
          continue
        }
        if (depth === 0) topLevelDirs.push(entry.name)
        if (skippedDirNames.has(entry.name)) {
          // Still ensure readable permissions if somehow present in repo, without scanning dependencies inside it
          chmodTreeReadable(fullPath)
          continue
        }
        visit(fullPath, depth + 1)
        continue
      }

      if (!lstat.isFile()) continue
      chmodSync(fullPath, 0o644)
      treeCount += 1
      if (depth === 0) topLevelFiles.push(entry.name)

      const relPath = relative(rootDir, fullPath).split(sep).join('/')
      const lowerBase = entry.name.toLowerCase()
      const isManifest = lowerBase === 'package.json'
      const isLockfile = lockfileNames.has(lowerBase)
      // OpenAPI is decided structurally after parsing (never by file name); JSON/YAML is only the parse candidate set.
      const isSpecCandidate = /\.(?:json|ya?ml)$/i.test(lowerBase)
      const isGraphql = /\.(?:graphql|gql)$/i.test(lowerBase)

      if (isManifest || isLockfile) {
        manifestPaths.push(relPath)
        if (lstat.size <= defaultMaxLockfileBytes) {
          try {
            const raw = readFileSync(fullPath, 'utf8')
            allDependencies.push(...parseDependenciesFromFile(relPath, raw, warnings))
            const { content, truncated } = redactThenTruncate(raw, secrets, maxFileBytes)
            files.push({
              path: relPath,
              category: isManifest ? 'manifest' : 'lockfile',
              size: lstat.size,
              truncated,
              content,
            })
          } catch (err) {
            warnings.push(
              `Failed to read ${relPath}: ${redact(err instanceof Error ? err.message : String(err), secrets)}`,
            )
          }
        } else {
          warnings.push(`Skipped oversized lockfile ${relPath} (${lstat.size} bytes).`)
        }
      } else if (isSpecCandidate || isGraphql) {
        if (lstat.size > maxFileBytes * 2) {
          const kind = isGraphql
            ? 'schema'
            : 'JSON/YAML document (not checked for OpenAPI structure)'
          warnings.push(`Skipped oversized ${kind} ${relPath} (${lstat.size} bytes).`)
          continue
        }
        try {
          const raw = readFileSync(fullPath, 'utf8')
          if (!isGraphql && !isOpenApiDocument(parseJsonOrYaml(raw))) continue
          const { content, truncated } = redactThenTruncate(raw, secrets, maxFileBytes)
          const item: SyncedRepoFile = {
            path: relPath,
            category: isGraphql ? 'graphql' : 'openapi',
            size: lstat.size,
            truncated,
            content,
          }
          schemaFiles.push(item)
          files.push(item)
        } catch (err) {
          warnings.push(
            `Failed to read ${relPath}: ${redact(err instanceof Error ? err.message : String(err), secrets)}`,
          )
        }
      }
    }
  }

  visit(rootDir, 0)
  return {
    treeCount,
    topLevelDirs,
    topLevelFiles,
    manifestPaths,
    files,
    schemaFiles,
    dependencies: deduplicateDependencies(allDependencies),
  }
}
