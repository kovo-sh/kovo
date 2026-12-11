/**
 * The coding swarm's host-side `repo` port over the seam's resolved checkout (`seam.v9RepoDir`), split from
 * `seam-runtime-bridge.ts`: jailed `readSlice` (`loadJailedSourceLines`) and `listFiles`. Code search runs in the
 * worker's own workspace (`rg` over the `:ro` filtered `/repos` mount), never through a host-side port.
 */
import { realpathSync } from 'node:fs'
import { relative } from 'node:path'
import { walkRepoFiles } from '../../discovery/providers/phase0/repo-files.ts'
import { loadJailedSourceLines } from '../source-tools.ts'
import type { SeamCodingSwarmRuntime } from './seam-runtime-bridge.ts'

export function createSeamRepoPort(
  repoDir: string | null | undefined,
  onRead: (relPath: string) => void,
): SeamCodingSwarmRuntime['repo'] {
  const rootDir = typeof repoDir === 'string' && repoDir.trim().length > 0 ? repoDir.trim() : null
  if (!rootDir) return null
  return {
    rootDir,
    async readSlice(relPath, startLine, endLine) {
      if (
        !Number.isInteger(startLine) ||
        !Number.isInteger(endLine) ||
        startLine < 1 ||
        endLine < startLine
      ) {
        throw new RangeError(
          `repo.readSlice needs 1-based start <= end (got ${startLine}..${endLine})`,
        )
      }
      const loaded = loadJailedSourceLines(rootDir, relPath)
      if (!loaded.ok) throw new Error(`${loaded.errorCode}: ${loaded.message}`)
      onRead(relPath)
      return loaded.lines.slice(startLine - 1, endLine).join('\n')
    },
    async listFiles(prefix) {
      const root = realpathSync(rootDir)
      const rel = walkRepoFiles(root).map(abs => relative(root, abs).split('\\').join('/'))
      return (prefix ? rel.filter(p => p.startsWith(prefix)) : rel).sort()
    },
  }
}
