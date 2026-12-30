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

/** The POSIX utilities that print a file's name, metadata or size and never its text. */
type MetadataUtility = 'ls' | 'find' | 'stat' | 'wc'
const METADATA_UTILITIES: ReadonlySet<string> = new Set<MetadataUtility>([
  'ls',
  'find',
  'stat',
  'wc',
])

/** The shell tokens a command name follows (POSIX shell grammar, XCU 2.10): control operators and list openers. */
type CommandOpener =
  | ('\n' | ';' | '&' | '&&' | '|' | '|&' | '||')
  | ('{' | '!' | 'if' | 'then' | 'elif' | 'else' | 'while' | 'until' | 'do')
const COMMAND_OPENERS: ReadonlySet<string> = new Set<CommandOpener>([
  '\n',
  ';',
  '&',
  '&&',
  '|',
  '|&',
  '||',
  '{',
  '!',
  'if',
  'then',
  'elif',
  'else',
  'while',
  'until',
  'do',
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
      isMetadataOnly = METADATA_UTILITIES.has(posix.basename(word))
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
