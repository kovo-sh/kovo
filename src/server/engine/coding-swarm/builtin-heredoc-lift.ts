/**
 * Reflex #19: a host builtin's multi-line script passed as ONE command-substitution argument over a `cat` heredoc
 *
 *   kovo-run --prove <oracle> "$(cat <<'EOF'
 *   ...script...
 *   EOF
 *   )"
 *
 * is the same script as a plain heredoc on the builtin's stdin. No shell runs host-side (nothing would execute `cat`),
 * so `parseCodingSwarmCommand` lifts the word into the builtin's own heredoc (`kovo-run --prove <oracle> <<'EOF'`) and
 * re-parses the rewritten command through the SAME fail-closed grammar: chaining, redirection, substitution and pipe
 * guards are unchanged, and a command the grammar refuses stays refused. Only the exact `$(cat <<DELIM` word shape is
 * lifted (optionally double-quoted, a whole word); the body is kept verbatim (never expanded).
 */

const OPENER = '$(cat <<'
const DELIMITER = /^[A-Za-z0-9_]+$/
const isBlank = (ch: string | undefined): boolean => ch === ' ' || ch === '\t'
const endsWord = (ch: string | undefined): boolean =>
  ch === undefined ||
  isBlank(ch) ||
  ch === '\n' ||
  ch === '\r' ||
  ch === '|' ||
  ch === '&' ||
  ch === ';'

/** `[delimiter, next offset]` of the heredoc word at `i` (`'D'`, `"D"` or bare `D`), else `null`. */
function readDelimiter(command: string, i: number): readonly [string, number] | null {
  const q = command[i]
  if (q === "'" || q === '"') {
    const end = command.indexOf(q, i + 1)
    return end < 0 ? null : [command.slice(i + 1, end), end + 1]
  }
  let end = i
  while (end < command.length && /[A-Za-z0-9_]/.test(command[end]!)) end += 1
  return [command.slice(i, end), end]
}

/** `[body lines, offset just past the closing ")"]` of the substitution, else `null` (unterminated / malformed). */
function readBody(
  command: string,
  from: number,
  delimiter: string,
): readonly [string[], number] | null {
  const body: string[] = []
  let pos = from
  while (pos < command.length) {
    const nl = command.indexOf('\n', pos)
    const line = command.slice(pos, nl < 0 ? command.length : nl).replace(/\r$/, '')
    const close = line.trim()
    if (close === delimiter || close.startsWith(`${delimiter})`)) {
      // The `)` closes on the delimiter line (`EOF)`) or after blank lines that follow it.
      let at = close === delimiter ? (nl < 0 ? command.length : nl + 1) : pos + line.indexOf(')')
      while (at < command.length && /\s/.test(command[at]!)) at += 1
      return command[at] === ')' ? [body, at + 1] : null
    }
    body.push(line)
    if (nl < 0) return null
    pos = nl + 1
  }
  return null
}

/**
 * `command` with its first `$(cat <<DELIM ... DELIM)` argument word lifted to a plain trailing heredoc of the same
 * command line, or `null` when the command holds no such whole word.
 */
export function liftCatHeredocArgument(command: string): string | null {
  const at = command.indexOf(OPENER)
  if (at < 0) return null
  const quoted = command[at - 1] === '"'
  const wordStart = quoted ? at - 1 : at
  if (wordStart > 0 && !isBlank(command[wordStart - 1])) return null
  let i = at + OPENER.length
  const stripTabs = command[i] === '-'
  if (stripTabs) i += 1
  while (isBlank(command[i])) i += 1
  const delim = readDelimiter(command, i)
  if (delim === null || !DELIMITER.test(delim[0])) return null
  const [delimiter, afterDelim] = delim
  const nl = command.indexOf('\n', afterDelim)
  if (nl < 0 || command.slice(afterDelim, nl).trim() !== '') return null
  const read = readBody(command, nl + 1, delimiter)
  if (read === null) return null
  const [body, afterParen] = read
  if (quoted && command[afterParen] !== '"') return null
  const wordEnd = quoted ? afterParen + 1 : afterParen
  if (!endsWord(command[wordEnd])) return null
  const before = command.slice(0, wordStart).replace(/[ \t]+$/, '')
  const after = command.slice(wordEnd)
  const lineEnd = after.indexOf('\n')
  const sameLine = lineEnd < 0 ? after : after.slice(0, lineEnd)
  const rest = lineEnd < 0 ? '' : after.slice(lineEnd)
  const lines = body.map(l => `${l}\n`).join('')
  return `${before} <<${stripTabs ? '-' : ''}'${delimiter}'${sameLine}\n${lines}${delimiter}${rest}`
}
