/**
 * The coding swarm's host-side `repo` port over the seam's resolved checkout (`seam.v9RepoDir`), split from
 * `seam-runtime-bridge.ts`: jailed `readSlice` (`loadJailedSourceLines`) and `listFiles`. Code search runs in the
 * worker's own workspace (`rg` over the `:ro` filtered `/repos` mount), never through a host-side port.
 */
import { accessSync, constants, statSync } from 'node:fs'
import { buildRepoTopologyDigest } from '../../discovery/repo-topology.ts'
import { loadJailedSourceLines } from '../source-tools.ts'
import type { SeamCodingSwarmRuntime } from './seam-runtime-bridge.ts'

/** The seam names no source checkout, or one this process cannot list: the run must not start. */
export class SeamRepoUnavailableError extends Error {
  override readonly name = 'SeamRepoUnavailableError'
}

/** The seam's source checkout, once it is known to be a directory that can be listed. Throws otherwise. */
export function requireReadableRepoRoot(repoDir: string): string {
  const rootDir = repoDir.trim()
  if (rootDir === '')
    throw new SeamRepoUnavailableError('The run has no source checkout (v9RepoDir).')
  let isDirectory: boolean
  try {
    isDirectory = statSync(rootDir).isDirectory()
    accessSync(rootDir, constants.R_OK | constants.X_OK)
  } catch (cause) {
    const code = (cause as NodeJS.ErrnoException).code ?? 'unknown error'
    throw new SeamRepoUnavailableError(`The source checkout ${rootDir} cannot be read (${code}).`, {
      cause,
    })
  }
  if (!isDirectory)
    throw new SeamRepoUnavailableError(`The source checkout ${rootDir} is not a directory.`)
  return rootDir
}

export function createSeamRepoPort(repoDir: string): SeamCodingSwarmRuntime['repo'] {
  const rootDir = requireReadableRepoRoot(repoDir)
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
      return loaded.lines.slice(startLine - 1, endLine).join('\n')
    },
    async listFiles(prefix) {
      const rel = buildRepoTopologyDigest(rootDir).repoFiles.split('\n').filter(Boolean)
      return (prefix ? rel.filter(p => p.startsWith(prefix)) : rel).sort()
    },
  }
}
