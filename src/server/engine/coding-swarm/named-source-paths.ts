/**
 * The checkout paths one shell command names, as raw text facts: each word under `/repos`, where a relative word resolves
 * from the last `cd`, or from `/repos` itself, where every command starts (`resolveCwd`, `worker/shell-exec.ts`). A word
 * that is no source file is simply never counted (`CodeGraphFrontier.dirRows` intersects them with the indexed files). A
 * command that prints only names, sizes or counts (`ls`, `find`, `stat`, `wc`) read no source, so its words name nothing;
 * a file only a search or a glob touched is not named either.
 */
import { posix } from 'node:path'
import { parseRepoRelativePath } from '../../core/path/repo-relative-path.ts'

const REPOS_ROOT = '/repos'

const isUnderRepos = (path: string): boolean =>
  path === REPOS_ROOT || path.startsWith(`${REPOS_ROOT}/`)

/** Commands that never print a file's text. */
const METADATA_COMMANDS: ReadonlySet<string> = new Set(['ls', 'find', 'stat', 'wc'])

/** Words after which the shell reads a command name: its control operators, and the reserved words that open a list. */
const COMMAND_OPENERS: ReadonlySet<string> = new Set([
  ...['\n', ';', '&', '&&', '|', '|&', '||'],
  ...['{', '!', 'if', 'then', 'elif', 'else', 'while', 'until', 'do'],
])

/** The repo-relative paths `words` (quote-removed, operators included) name, in order. */
export function namedSourcePathsOf(words: readonly string[]): string[] {
  const named: string[] = []
  let cwd: string | null = REPOS_ROOT
  let isCommandNext = true
  let isMetadataOnly = false
  for (const [i, word] of words.entries()) {
    if (COMMAND_OPENERS.has(word)) isCommandNext = true
    else if (isCommandNext) {
      isCommandNext = false
      isMetadataOnly = METADATA_COMMANDS.has(posix.basename(word))
    }
    if (!posix.isAbsolute(word) && cwd === null) continue
    const path = posix.resolve(cwd ?? '/', word)
    if (words[i - 1] === 'cd') {
      cwd = isUnderRepos(path) ? path : null
      continue
    }
    if (isMetadataOnly) continue
    const read = isUnderRepos(path) ? parseRepoRelativePath(path) : null
    if (read !== null && read.kind !== 'rejected') named.push(read.path)
  }
  return named
}
