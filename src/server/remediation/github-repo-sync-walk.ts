/**
 * Cloned working-tree walk (split from `github-repo-sync.ts`): strips symlinks, normalizes uid-10001
 * readable permissions, and indexes API schemas with their whole redacted text.
 * Every API schema is indexed (no count cap): the walk is bounded by the registered repo admission ceilings
 * (`DEFAULT_MAX_REPO_FILES` / `DEFAULT_MAX_REPO_DISK_BYTES`) and each document by `maxFileBytes`.
 * A document over that limit is reported as unreadable, never stored as a cut prefix that no longer parses.
 */
import { chmodSync, lstatSync, readdirSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import { isOpenApiDocument } from '../core/http/openapi-document.ts'
import { parseJsonOrYaml } from '../discovery/providers/phase0/surface-parsers.ts'
import { type NamedSecret, redact } from '../redact.ts'
import type { SyncedRepoFile, UnreadableRepoFile } from './github-repo-sync-types.ts'
import {
  chmodTreeReadable,
  isSymlinkEscapingRoot,
  redactThenTruncate,
  sanitizeGitMetadata,
} from './github-repo-sync-git.ts'
import { githubRepoSyncHost } from './github-repo-sync-host.ts'

/** Walk the whole checkout; any directory it cannot list throws, so a returned result is always complete. */
export function walkClonedRepo(
  rootDir: string,
  secrets: readonly NamedSecret[],
  maxFileBytes: number,
  warnings: string[],
): {
  treeCount: number
  topLevelDirs: string[]
  schemaFiles: SyncedRepoFile[]
  unreadableFiles: UnreadableRepoFile[]
} {
  const { skippedDirNames } = githubRepoSyncHost()
  const resolvedRoot = realpathSync(rootDir)
  const topLevelDirs: string[] = []
  const schemaFiles: SyncedRepoFile[] = []
  const unreadableFiles: UnreadableRepoFile[] = []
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
          // Still ensure readable permissions if somehow present in repo, without scanning inside it
          chmodTreeReadable(fullPath)
          continue
        }
        visit(fullPath, depth + 1)
        continue
      }

      if (!lstat.isFile()) continue
      chmodSync(fullPath, 0o644)
      treeCount += 1

      const relPath = relative(rootDir, fullPath).split(sep).join('/')
      const lowerBase = entry.name.toLowerCase()
      // OpenAPI is decided structurally after parsing (never by file name); JSON/YAML is only the parse candidate set.
      const isSpecCandidate = /\.(?:json|ya?ml)$/i.test(lowerBase)
      const isGraphql = /\.(?:graphql|gql)$/i.test(lowerBase)

      if (isSpecCandidate || isGraphql) {
        // `maxFileBytes` bounds the redacted text in characters, so this byte check only avoids reading huge files.
        if (lstat.size > maxFileBytes * 2) {
          const kind = isGraphql
            ? 'schema'
            : 'JSON/YAML document (not checked for OpenAPI structure)'
          warnings.push(`Skipped oversized ${kind} ${relPath} (${lstat.size} bytes).`)
          unreadableFiles.push({ path: relPath, reason: 'oversized' })
          continue
        }
        try {
          const raw = readFileSync(fullPath, 'utf8')
          if (!isGraphql) {
            const doc = parseJsonOrYaml(raw)
            // No warning here: most unparseable YAML is a template that never was a spec. The purge reports stored ones.
            if (doc === null) unreadableFiles.push({ path: relPath, reason: 'unparseable' })
            if (!isOpenApiDocument(doc)) continue
          }
          const { content, truncated } = redactThenTruncate(raw, secrets, maxFileBytes)
          if (truncated) {
            const kind = isGraphql ? 'schema' : 'OpenAPI document'
            warnings.push(`Skipped oversized ${kind} ${relPath} (${lstat.size} bytes).`)
            unreadableFiles.push({ path: relPath, reason: 'oversized' })
            continue
          }
          schemaFiles.push({
            path: relPath,
            category: isGraphql ? 'graphql' : 'openapi',
            size: lstat.size,
            content,
          })
        } catch (err) {
          warnings.push(
            `Failed to read ${relPath}: ${redact(err instanceof Error ? err.message : String(err), secrets)}`,
          )
          unreadableFiles.push({ path: relPath, reason: 'read_failed' })
        }
      }
    }
  }

  visit(rootDir, 0)
  return {
    treeCount,
    topLevelDirs,
    schemaFiles,
    unreadableFiles,
  }
}
