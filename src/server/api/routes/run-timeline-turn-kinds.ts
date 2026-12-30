/**
 * What one turn of a post-loop reviewer did, told by where its commands read: the frozen source or the recorded requests.
 * The folders decide it, never the names of the commands.
 */
import { posix } from 'node:path'
import { parseCodingSwarmCommand } from '../../engine/coding-swarm/builtin-command-parser.ts'
import type { ReviewTurnKind } from '../../observability/post-loop-review-pieces.ts'
import { MOUNTS } from '../../runtime/sandbox/mount-manifest.ts'
import type { SessionToolCall } from '../../session-query/index.ts'
import { PRIOR_EXCHANGES_DIRNAME } from '../../verify/policy-corroboration/prior-exchange-bodies.ts'
import { SUBMIT_VERDICT_TOOL_NAME } from '../../verify/policy-corroboration/submit-verdict.ts'

type Place = 'code' | 'requests' | 'elsewhere'

/**
 * Where every command of a reviewer starts: its shell names no folder (`judged-attorney-sandbox.ts`), and the worker then
 * takes the mounted repository (`resolveCwd`, `worker/shell-exec.ts`).
 */
const STARTS_IN = MOUNTS.repos.target
const SHARED = MOUNTS.shared.target
const REQUESTS = `${SHARED}/${PRIOR_EXCHANGES_DIRNAME}`

const isIn = (folder: string, path: string): boolean =>
  path === folder || path.startsWith(`${folder}/`)
const placeOf = (path: string): Place =>
  isIn(STARTS_IN, path) ? 'code' : isIn(REQUESTS, path) ? 'requests' : 'elsewhere'

/** How often `text` spells `folder`, also inside a quoted script; `/repos` is not in `/repository` or `/api/repos`. */
function mentions(text: string, folder: string): number {
  // @syntactic-regex: lexer `mentions` — a character that continues a file name
  const isPathChar = (char: string | undefined) => char !== undefined && /[\w.-]/.test(char)
  let count = 0
  for (let at = text.indexOf(folder); at >= 0; at = text.indexOf(folder, at + 1))
    if (!isPathChar(text[at - 1]) && !isPathChar(text[at + folder.length])) count += 1
  return count
}
const READ_PLACES = [
  ['code', STARTS_IN],
  ['requests', REQUESTS],
] as const

/** Folders a command can read that hold neither. Any other absolute word is as likely a route it searches for. */
const isElsewhere = (word: string): boolean =>
  isIn('/tmp', word) || (isIn(SHARED, word) && !isIn(REQUESTS, word))

/** The commands of a line, each with all it pipes into. */
function pipelinesOf(words: readonly string[]): string[][] {
  const pipelines: string[][] = [[]]
  for (const word of words)
    switch (word) {
      case '|':
      case '|&':
        break
      case '\n':
      case ';':
      case '&':
      case '&&':
      case '||':
        pipelines.push([])
        break
      default:
        pipelines.at(-1)!.push(word)
    }
  return pipelines.filter(({ length }) => length > 0)
}

/** Quote-removed words, operators included, heredoc bodies not. Null: bash could not run the line. */
function wordsOf(command: string): readonly string[] | null {
  const parsed = parseCodingSwarmCommand(command, undefined)
  switch (parsed.kind) {
    case 'builtin':
      return [parsed.builtin, ...parsed.argv]
    case 'relay':
    case 'shell':
      return parsed.lineArgv
    case 'error':
      return null
  }
}

/** The places `words` name; a file they write is not one they read. */
function namedIn(words: readonly string[], cwd: string, written: Set<string>): Set<Place> {
  const named = new Set<Place>()
  for (const [index, word] of words.entries()) {
    for (const [place, folder] of READ_PLACES) if (mentions(word, folder)) named.add(place)
    const target = word.slice(word.lastIndexOf('>') + 1)
    if (target !== word && target) written.add(target)
    else if (words[index - 1]?.endsWith('>')) written.add(word)
    else if (isElsewhere(word) && !written.has(word)) named.add('elsewhere')
  }
  if (named.size) return named
  // Only a word with a slash is surely a path: the others may be a pattern, or text to print.
  for (const word of words)
    if (word.includes('/') && !posix.isAbsolute(word)) named.add(placeOf(posix.resolve(cwd, word)))
  return named
}

/**
 * The places one command line reads. A command that names none reads the folder it runs in: always after a `cd`, and where
 * the line starts only when the whole line names no place, because an `echo` between two reads names none either.
 */
function placesRead(command: string): ReadonlySet<Place> {
  const words = wordsOf(command)
  const read = new Set<Place>()
  if (words === null) return read
  const written = new Set<string>()
  let cwd: string = STARTS_IN
  let isMoved = false
  /** Whether a command ran in `cwd`, and whether one there named a place. */
  let [hasRun, hasNamed] = [false, false]
  const leave = () => {
    if (isMoved && hasRun && !hasNamed) read.add(placeOf(cwd))
  }
  for (const pipeline of pipelinesOf(words)) {
    const [head, folder] = pipeline
    if ((head === 'cd' || head === '(cd') && folder !== undefined) {
      leave()
      cwd = posix.resolve(cwd, folder)
      isMoved = true
      hasRun = hasNamed = false
      continue
    }
    const named = namedIn(pipeline, cwd, written)
    for (const place of named) read.add(place)
    hasNamed ||= named.size > 0
    hasRun = true
  }
  leave()
  // A script on stdin is not among the words.
  const line = words.join(' ')
  for (const [place, folder] of READ_PLACES)
    if (mentions(command, folder) > mentions(line, folder)) read.add(place)
  if (read.size === 0) read.add(placeOf(cwd))
  return read
}

function commandOf({ arguments: args }: Pick<SessionToolCall, 'arguments'>): string | null {
  if (args === null || typeof args !== 'object' || !('command' in args)) return null
  return typeof args.command === 'string' ? args.command : null
}

/** `calls`: every tool call of the turn, as the transcript saved it. */
export function reviewTurnKindOf(
  calls: readonly Pick<SessionToolCall, 'name' | 'arguments'>[],
): ReviewTurnKind {
  if (!calls.length) return 'thinking'
  if (calls.some(({ name }) => name === SUBMIT_VERDICT_TOOL_NAME)) return 'verdict'
  const read = new Set(
    calls.flatMap(call => {
      const command = commandOf(call)
      return command === null ? [] : [...placesRead(command)]
    }),
  )
  if (read.has('code')) return read.has('requests') ? 'reading_code_and_requests' : 'reading_code'
  return read.has('requests') ? 'reading_requests' : 'other'
}
