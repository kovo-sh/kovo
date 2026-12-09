/**
 * The coding swarm's host-side `repo` port over the seam's resolved checkout (`seam.v9RepoDir`), split from
 * `seam-runtime-bridge.ts`: jailed `readSlice` (`loadJailedSourceLines`), `listFiles`, and `search` — the ONE bounded
 * repository scanner (`search_repo` host-compute task: skip-list + sensitive-file hygiene, registered
 * `searchRepoMaxBytes` / `searchRepoDeadlineMs`), run off the host event loop, so sandboxless runs still search code.
 * `search` is a literal (fixed-string) match; `glob` narrows it to a jailed repo-relative path prefix.
 */
import { realpathSync } from 'node:fs'
import { relative } from 'node:path'
import { mintScopedRepoPath } from '../../core/fs/scoped-path.ts'
import type {
  RuntimeRepoSearchOptions,
  RuntimeRepoSearchResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import { walkRepoFiles } from '../../discovery/providers/phase0/repo-files.ts'
import { runUntrustedTask } from '../../runtime/sandbox/untrusted-compute-pool.ts'
import type {
  SearchRepoWorkerRequest,
  SearchRepoWorkerResult,
} from '../../runtime/sandbox/untrusted-compute-pool-search-repo.ts'
import { isSecretWorkspacePath } from '../../static-workspace-snapshot.ts'
import { loadJailedSourceLines } from '../source-tools.ts'
import type { SeamCodingSwarmRuntime } from './seam-runtime-bridge.ts'

const SCANNER_ROOT = '/repos/'
const GLOB_TAIL = ['/**/*', '/**', '/*'] as const
const GLOB_META = ['*', '?', '[', ']', '{', '}'] as const

/** `glob` -> jailed repo-relative prefix (`src/api/**` -> `src/api`); any other wildcard is refused, never guessed. */
function globPrefix(glob: string | undefined): string {
  let prefix = (glob ?? '').trim()
  for (const tail of GLOB_TAIL) if (prefix.endsWith(tail)) prefix = prefix.slice(0, -tail.length)
  if (prefix === '**' || prefix === '*') prefix = ''
  if (GLOB_META.some(m => prefix.includes(m))) {
    throw new Error(
      `repo.search: glob '${glob}' must be a repo-relative path prefix (optionally ending in /**)`,
    )
  }
  return prefix.replace(/^\.?\/+/, '')
}

export function createSeamRepoPort(
  repoDir: string | null | undefined,
  onRead: (relPath: string) => void,
  bump: (name: string, delta?: number) => void,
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
    async search(
      pattern: string,
      opts: RuntimeRepoSearchOptions = {},
    ): Promise<RuntimeRepoSearchResult> {
      const relPosix = globPrefix(opts.glob)
      const root = realpathSync(rootDir)
      const realTarget = mintScopedRepoPath(root, relPosix, { isSecretPath: isSecretWorkspacePath })
      if (realTarget === null)
        throw new Error(`repo.search: path outside the repository: ${relPosix}`)
      bump('repo.search.calls')
      // An omitted `maxMatches` takes the scanner's own registered default (never a second literal here).
      const req: Omit<SearchRepoWorkerRequest, 'maxMatches'> & { maxMatches?: number } = {
        realTarget,
        relPosix,
        query: pattern,
        regex: false,
        caseSensitive: true,
        ...(opts.maxMatches !== undefined ? { maxMatches: opts.maxMatches } : {}),
      }
      const res = await runUntrustedTask<SearchRepoWorkerResult>('search_repo', req)
      if (res.truncated) bump(`repo.search.truncated.${res.truncationReason ?? 'unknown'}`)
      // The scanner reports container paths (`/repos/<rel>`); the port speaks repo-relative paths.
      const matches = res.matches.map(m => ({
        path: m.path.startsWith(SCANNER_ROOT) ? m.path.slice(SCANNER_ROOT.length) : m.path,
        line: m.line,
        text: m.text,
      }))
      for (const m of matches) onRead(m.path)
      return { matches, truncated: res.truncated }
    },
  }
}
