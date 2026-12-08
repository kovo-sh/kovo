/**
 * Coding swarm `bash` command parser for host builtins (`kovo-run`, `kovo-board`, `kovo-http`, `kovo-prove`).
 *
 * Host builtins are served host-side (broker / confirmation kernel / board), never by a real shell, so they cannot
 * take part in shell pipelines or command lists. This parser is pure and fail-closed:
 *
 *   - Heredocs (`<<'EOF'`, `<<"EOF"`, `<<EOF`, `<<-EOF`) are extracted BEFORE argv splitting, so apostrophes and
 *     quotes inside a heredoc body (e.g. JS comments in a verification script) never surface as `unbalanced quotes`.
 *     The body is taken literally (no `$var` expansion: there is no shell on the host side).
 *   - A host builtin that is piped (`|`) or chained (`&&`, `||`, `;`, `&`, newline) with any other command is refused
 *     with `exit=2` and an actionable message: emit each command as its own `bash` call.
 *   - A heredoc together with a non-empty `stdin` argument is refused (`exit=2`): the script source is ambiguous.
 *
 * Non-builtin commands are classified `shell` and passed through untouched (the real shell parses them).
 */

/** Host builtins served by the coding swarm host (never by the sandbox shell). */
export const CODING_SWARM_HOST_BUILTINS: ReadonlySet<string> = new Set([
  'kovo-run',
  'kovo-board',
  'kovo-http',
  'kovo-prove',
])

export type ParsedCodingSwarmCommand =
  | {
      readonly kind: 'builtin'
      readonly builtin: string
      /** Arguments after the builtin name (quote-removed). */
      readonly argv: readonly string[]
      /** Heredoc body when present, otherwise the `stdin` argument. */
      readonly stdin: string | undefined
    }
  | { readonly kind: 'shell'; readonly command: string }
  | { readonly kind: 'error'; readonly exit: 2; readonly message: string }

type Operator = '|' | '||' | '&&' | ';' | '&' | '\n'

interface Segment {
  words: string[]
  heredocs: string[]
}

interface PendingHeredoc {
  delimiter: string
  stripTabs: boolean
  segment: Segment
}

const usage = (message: string): ParsedCodingSwarmCommand => ({ kind: 'error', exit: 2, message })

const chainRefusal = (builtin: string): ParsedCodingSwarmCommand =>
  usage(
    `bash: ${builtin} is a host builtin and cannot be piped (|) or chained (&&, ||, ;, &, newline) with other ` +
      `commands. Emit each command as a separate bash call; pass a verification script to ${builtin} through a ` +
      `heredoc (${builtin} ... <<'EOF') or the "stdin" argument.`,
  )

const isOpChar = (ch: string): boolean => ch === '|' || ch === '&' || ch === ';' || ch === '\n'
const isBlank = (ch: string): boolean => ch === ' ' || ch === '\t' || ch === '\r'

/**
 * Lex `command` into command segments separated by shell list/pipeline operators, collecting heredoc bodies per
 * segment. Returns an error result on unbalanced quotes, malformed heredoc operators, or unterminated heredocs.
 */
function lex(command: string): { segments: Segment[]; operators: Operator[] } | { error: string } {
  const segments: Segment[] = [{ words: [], heredocs: [] }]
  const operators: Operator[] = []
  const pending: PendingHeredoc[] = []
  let cur = ''
  let has = false
  let i = 0
  const seg = (): Segment => segments[segments.length - 1]!
  const flush = (): void => {
    if (has) seg().words.push(cur)
    cur = ''
    has = false
  }
  const pushOp = (op: Operator): void => {
    flush()
    operators.push(op)
    segments.push({ words: [], heredocs: [] })
  }
  /** Read one shell word (quote-removed) starting at `i`; used for heredoc delimiters. */
  const readWord = (): string | null => {
    let w = ''
    let got = false
    while (i < command.length) {
      const ch = command[i]!
      if (isBlank(ch) || isOpChar(ch) || ch === '<' || ch === '>') break
      if (ch === "'" || ch === '"') {
        const end = command.indexOf(ch, i + 1)
        if (end < 0) return null
        w += command.slice(i + 1, end)
        i = end + 1
      } else if (ch === '\\' && i + 1 < command.length) {
        w += command[i + 1]
        i += 2
      } else {
        w += ch
        i += 1
      }
      got = true
    }
    return got && w !== '' ? w : null
  }
  /** At a newline: consume the bodies of every heredoc opened on the line that just ended. */
  const consumeBodies = (): string | undefined => {
    while (pending.length) {
      const h = pending.shift()!
      const body: string[] = []
      let closed = false
      while (i < command.length) {
        const nl = command.indexOf('\n', i)
        const raw = nl < 0 ? command.slice(i) : command.slice(i, nl)
        i = nl < 0 ? command.length : nl + 1
        const line = h.stripTabs ? raw.replace(/^\t+/, '') : raw
        if (line.replace(/[ \t\r]+$/, '') === h.delimiter) {
          closed = true
          break
        }
        body.push(line)
      }
      if (!closed) return `bash: unterminated heredoc (missing closing ${h.delimiter} line)`
      h.segment.heredocs.push(body.map(l => `${l}\n`).join(''))
    }
    return undefined
  }

  while (i < command.length) {
    const ch = command[i]!
    if (ch === "'" || ch === '"') {
      const end = ch === "'" ? command.indexOf("'", i + 1) : closingDoubleQuote(command, i + 1)
      if (end < 0) return { error: 'bash: unbalanced quotes' }
      const inner = command.slice(i + 1, end)
      cur += ch === "'" ? inner : inner.replace(/\\(["\\$`])/g, '$1')
      has = true
      i = end + 1
    } else if (ch === '\\' && i + 1 < command.length) {
      if (command[i + 1] !== '\n') cur += command[i + 1] // backslash-newline is a line continuation
      has = has || command[i + 1] !== '\n'
      i += 2
    } else if (ch === '#' && !has) {
      while (i < command.length && command[i] !== '\n') i += 1 // comment to end of line
    } else if (ch === '<' && command.startsWith('<<', i) && !command.startsWith('<<<', i)) {
      flush()
      i += 2
      const stripTabs = command[i] === '-'
      if (stripTabs) i += 1
      while (i < command.length && isBlank(command[i]!)) i += 1
      const delimiter = readWord()
      if (delimiter === null)
        return { error: "bash: malformed heredoc operator (expected <<'EOF')" }
      pending.push({ delimiter, stripTabs, segment: seg() })
    } else if (ch === '\n') {
      pushOp('\n')
      i += 1
      const err = consumeBodies()
      if (err) return { error: err }
    } else if (ch === '|') {
      if (cur.endsWith('>')) {
        cur += ch // `>|` clobber redirection
        i += 1
      } else if (command[i + 1] === '|') {
        pushOp('||')
        i += 2
      } else {
        pushOp('|')
        i += command[i + 1] === '&' ? 2 : 1 // `|&`
      }
    } else if (ch === '&') {
      if (cur.endsWith('>') || cur.endsWith('<') || command[i + 1] === '>') {
        cur += ch // `2>&1`, `<&0`, `&>file` redirections
        has = true
        i += 1
      } else if (command[i + 1] === '&') {
        pushOp('&&')
        i += 2
      } else {
        pushOp('&')
        i += 1
      }
    } else if (ch === ';') {
      pushOp(';')
      i += command[i + 1] === ';' ? 2 : 1
    } else if (isBlank(ch)) {
      flush()
      i += 1
    } else {
      cur += ch
      has = true
      i += 1
    }
  }
  flush()
  if (pending.length)
    return { error: `bash: unterminated heredoc (missing closing ${pending[0]!.delimiter} line)` }
  // Trailing blank lines / separators leave empty segments: they are not extra commands.
  while (
    segments.length > 1 &&
    isEmpty(segments[segments.length - 1]!) &&
    operators[operators.length - 1] === '\n'
  ) {
    segments.pop()
    operators.pop()
  }
  return { segments, operators }
}

const isEmpty = (s: Segment): boolean => s.words.length === 0 && s.heredocs.length === 0

/** Index of the closing `"` (honouring backslash escapes), or -1. */
function closingDoubleQuote(s: string, from: number): number {
  for (let j = from; j < s.length; j++) {
    if (s[j] === '\\') j += 1
    else if (s[j] === '"') return j
  }
  return -1
}

/**
 * Parse one coding swarm `bash` call. Pure; never throws. `stdin === ''` is treated as absent (models routinely
 * send empty optional fields), any other `stdin` together with a heredoc is a conflict.
 */
export function parseCodingSwarmCommand(
  command: string,
  stdin: string | undefined,
): ParsedCodingSwarmCommand {
  const trimmed = command.trim()
  if (!trimmed) return usage('bash: empty command')
  const lexed = lex(trimmed)
  const builtinHeads = (segs: readonly Segment[]): string | undefined =>
    segs
      .map(s => s.words[0])
      .find((w): w is string => w !== undefined && CODING_SWARM_HOST_BUILTINS.has(w))
  if ('error' in lexed) {
    // A malformed command whose first word is not a host builtin is the real shell's job to report.
    const head = trimmed.split(/[\s|&;<>]/, 1)[0] ?? ''
    return CODING_SWARM_HOST_BUILTINS.has(head) ? usage(lexed.error) : { kind: 'shell', command }
  }
  const { segments, operators } = lexed
  const builtin = builtinHeads(segments)
  if (builtin === undefined) return { kind: 'shell', command }
  if (operators.length > 0) return chainRefusal(builtin)
  const only = segments[0]!
  if (only.heredocs.length > 1) return usage(`bash: ${builtin} accepts at most one heredoc`)
  const heredoc = only.heredocs[0]
  const stdinArg = stdin === '' ? undefined : stdin
  if (heredoc !== undefined && stdinArg !== undefined) {
    return usage(
      `bash: ${builtin} received both a heredoc and the "stdin" argument; pass the script through exactly one of them`,
    )
  }
  return {
    kind: 'builtin',
    builtin,
    argv: only.words.slice(1),
    stdin: heredoc ?? stdinArg,
  }
}
