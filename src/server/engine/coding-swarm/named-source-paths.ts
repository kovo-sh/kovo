/**
 * The checkout paths one shell command names, as raw text facts: each word under `/repos`, where a relative word resolves
 * from the last `cd`, or from `/repos` itself, where every command starts (`resolveCwd`, `worker/shell-exec.ts`). A word
 * that is no source file is simply never counted (`CodeGraphFrontier.dirRows` intersects them with the indexed files), so
 * nothing here judges a command: a file only a search or a glob touched is not named.
 */
import { posix } from 'node:path'
import { parseRepoRelativePath } from '../../core/path/repo-relative-path.ts'

const REPOS_ROOT = '/repos'

const isUnderRepos = (path: string): boolean =>
  path === REPOS_ROOT || path.startsWith(`${REPOS_ROOT}/`)

/** The repo-relative paths `words` (quote-removed, operators included) name, in order. */
export function namedSourcePathsOf(words: readonly string[]): string[] {
  const named: string[] = []
  let cwd: string | null = REPOS_ROOT
  for (const [i, word] of words.entries()) {
    if (!posix.isAbsolute(word) && cwd === null) continue
    const path = posix.resolve(cwd ?? '/', word)
    if (words[i - 1] === 'cd') {
      cwd = isUnderRepos(path) ? path : null
      continue
    }
    const read = isUnderRepos(path) ? parseRepoRelativePath(path) : null
    if (read !== null && read.kind !== 'rejected') named.push(read.path)
  }
  return named
}
