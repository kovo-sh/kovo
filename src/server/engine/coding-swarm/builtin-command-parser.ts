/**
 * Coding swarm `bash` command parser for host builtins (`kovo-run`, `kovo-board`).
 *
 * Host builtins are served host-side (broker / confirmation kernel / board). This parser is pure and fail-closed:
 *
 *   - Heredocs (`<<'EOF'`, `<<"EOF"`, `<<EOF`, `<<-EOF`) are extracted BEFORE argv splitting, so apostrophes and
 *     quotes inside a heredoc body (e.g. JS comments in a verification script) never surface as `unbalanced quotes`.
 *     The body is taken literally (no `$var` expansion: there is no shell on the host side).
 *   - A single `|` may send builtin output to a read-only sandbox filter. Chaining, redirections and shell
 *     substitutions are refused with `exit=2`.
 *   - A heredoc together with a non-empty `stdin` argument is refused (`exit=2`): the script source is ambiguous.
 *
 * Non-builtin commands are classified `shell` and passed through untouched (the real shell parses them).
 */

/** Host builtins served by the coding swarm host (never by the sandbox shell). */
export const CODING_SWARM_HOST_BUILTINS: ReadonlySet<string> = new Set(['kovo-run', 'kovo-board'])

const TRANSCRIPT_BUILTINS: ReadonlySet<string> = new Set([
  ...CODING_SWARM_HOST_BUILTINS,
  'kovo-http',
  'kovo-prove',
])

type BuiltinPipe =
  | { readonly pipeTail?: undefined }
  | { readonly pipeTail: string; readonly pipeArgv: readonly [string, ...string[]] }

export type ParsedCodingSwarmCommand =
  | ({
      readonly kind: 'builtin'
      readonly builtin: string
      /** Arguments after the builtin name (quote-removed). */
      readonly argv: readonly string[]
      /** Heredoc body when present, otherwise the `stdin` argument. */
      readonly stdin: string | undefined
    } & BuiltinPipe)
  | { readonly kind: 'shell'; readonly command: string }
  | { readonly kind: 'error'; readonly exit: 2; readonly message: string }

type Operator = '|' | '|&' | '||' | '&&' | ';' | '&' | '\n'

interface Segment {
  words: string[]
  heredocs: string[]
  start: number
  end: number
  unsafeSyntax: boolean
}

interface PendingHeredoc {
  delimiter: string
  stripTabs: boolean
  segment: Segment
}

const usage = (message: string): ParsedCodingSwarmCommand => ({ kind: 'error', exit: 2, message })

const chainRefusal = (builtin: string): ParsedCodingSwarmCommand =>
  usage(
    `bash: ${builtin} is a host builtin and cannot be piped except to one stdin-only jq or rg filter. ` +
      'Chaining, redirection and shell substitution are unsupported. Emit each command as a separate bash call.',
  )

const isOpChar = (ch: string): boolean => ch === '|' || ch === '&' || ch === ';' || ch === '\n'
const isBlank = (ch: string): boolean => ch === ' ' || ch === '\t' || ch === '\r'

/**
 * Lex `command` into command segments separated by shell list/pipeline operators, collecting heredoc bodies per
 * segment. Returns an error result on unbalanced quotes, malformed heredoc operators, or unterminated heredocs.
 */
function lex(
  command: string,
  builtins: ReadonlySet<string>,
):
  | { segments: Segment[]; operators: Operator[]; bodySpans: Array<readonly [number, number]> }
  | { error: string } {
  const segment = (start: number): Segment => ({
    words: [],
    heredocs: [],
    start,
    end: command.length,
    unsafeSyntax: false,
  })
  const segments = [segment(0)]
  const operators: Operator[] = []
  const pending: PendingHeredoc[] = []
  /** `[start, end)` offsets of every consumed heredoc body (through its closing delimiter line). */
  const bodySpans: Array<readonly [number, number]> = []
  let cur = ''
  let has = false
  let i = 0
  const seg = (): Segment => segments[segments.length - 1]!
  const flush = (): void => {
    if (has) seg().words.push(cur)
    cur = ''
    has = false
  }
  const markUnsafe = (): void => {
    // A redirection or substitution immediately after a builtin name still belongs to that invocation.
    if (seg().words.length === 0 && builtins.has(cur)) flush()
    seg().unsafeSyntax = true
  }
  const pushOp = (op: Operator, offset = i): void => {
    flush()
    seg().end = offset
    operators.push(op)
    segments.push(segment(offset + op.length))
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
  const consumeBodies = (): { error: string } | { pipeFollows: boolean } => {
    let pipeFollows = false
    while (pending.length) {
      const h = pending.shift()!
      const bodyStart = i
      const body: string[] = []
      let closed = false
      while (i < command.length) {
        const lineStart = i
        const nl = command.indexOf('\n', i)
        const raw = nl < 0 ? command.slice(i) : command.slice(i, nl)
        i = nl < 0 ? command.length : nl + 1
        const line = h.stripTabs ? raw.replace(/^\t+/, '') : raw
        if (line.replace(/[ \t\r]+$/, '') === h.delimiter) {
          closed = true
          break
        }
        // The builtin shorthand permits a pipe on the closing delimiter line as well as on the opening line.
        if (
          pending.length === 0 &&
          h.segment === segments[0] &&
          CODING_SWARM_HOST_BUILTINS.has(h.segment.words[0] ?? '') &&
          line.startsWith(h.delimiter) &&
          /^[ \t]*\|/.test(line.slice(h.delimiter.length))
        ) {
          i = lineStart + raw.length - line.length + h.delimiter.length
          closed = true
          pipeFollows = true
          break
        }
        body.push(line)
      }
      if (!closed)
        return { error: `bash: unterminated heredoc (missing closing ${h.delimiter} line)` }
      h.segment.heredocs.push(body.map(l => `${l}\n`).join(''))
      bodySpans.push([bodyStart, i])
    }
    return { pipeFollows }
  }

  while (i < command.length) {
    const ch = command[i]!
    if (ch === "'" || ch === '"') {
      const end = ch === "'" ? command.indexOf("'", i + 1) : closingDoubleQuote(command, i + 1)
      if (end < 0) return { error: 'bash: unbalanced quotes' }
      const inner = command.slice(i + 1, end)
      if (ch === '"' && /[`]|\$\(/.test(inner.replace(/\\[\s\S]/g, ''))) markUnsafe()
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
    } else if (ch === '<' || ch === '>' || command.startsWith('&>', i)) {
      markUnsafe()
      const next = command[i + 1]
      const width = next === '&' || (ch === '>' && next === '|') ? 2 : 1
      cur += command.slice(i, i + width)
      has = true
      i += width
    } else if (ch === '\n') {
      flush()
      const newline = i
      i += 1
      const bodies = consumeBodies()
      if ('error' in bodies) return bodies
      if (!bodies.pipeFollows) pushOp('\n', newline)
    } else if (ch === '|') {
      if (command[i + 1] === '|') {
        pushOp('||')
        i += 2
      } else {
        const op = command[i + 1] === '&' ? '|&' : '|'
        pushOp(op)
        i += op.length
      }
    } else if (ch === '&') {
      if (command[i + 1] === '&') {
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
      if ('()`'.includes(ch) || ch === '\0' || command.startsWith('$(', i)) markUnsafe()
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
  return { segments, operators, bodySpans }
}

/**
 * `command` with every heredoc body (through its closing delimiter line) removed, so an argv split of a shell command
 * never reads quotes inside literal heredoc text (`python3 - <<'EOF'` with `# don't`) as `unbalanced quotes`. The
 * command the shell executes is never rewritten; a command the lexer rejects is returned unchanged for the caller's
 * own quote check to report.
 */
export function stripHeredocBodies(command: string): string {
  const lexed = lex(command, NO_BUILTINS)
  if ('error' in lexed || lexed.bodySpans.length === 0) return command
  let out = ''
  let from = 0
  for (const [start, end] of lexed.bodySpans) {
    out += command.slice(from, start)
    from = end
  }
  return out + command.slice(from)
}

const NO_BUILTINS: ReadonlySet<string> = new Set()

const isEmpty = (s: Segment): boolean => s.words.length === 0 && s.heredocs.length === 0

/** These option forms take no operands and leave one filter or pattern reading stdin. */
const PIPE_FILTER_OPTIONS = {
  jq: {
    short: /^-[aCceMjRrsS]+$/,
    long: new Set([
      '--ascii-output',
      '--compact-output',
      '--exit-status',
      '--join-output',
      '--monochrome-output',
      '--raw-input',
      '--raw-output',
      '--slurp',
      '--sort-keys',
      '--stream',
      '--unbuffered',
    ]),
  },
  rg: {
    short: /^-[cFiNnPqSsvwxo]+$/,
    long: new Set([
      '--count',
      '--fixed-strings',
      '--ignore-case',
      '--invert-match',
      '--json',
      '--line-number',
      '--only-matching',
      '--passthru',
      '--smart-case',
      '--word-regexp',
    ]),
  },
} as const

function readOnlyPipeArgv(words: readonly string[]): readonly [string, ...string[]] | undefined {
  const [head, ...options] = words
  if (head !== 'jq' && head !== 'rg') return undefined
  const filter = options.pop()
  const hasSeparator = options.at(-1) === '--'
  if (hasSeparator) options.pop()
  // Debian's jq 1.6 rejects `--`, so its filter is emitted without a separator and may never lead with a dash.
  const dashSafe = head === 'rg' && hasSeparator
  if (filter === undefined || filter.includes('\0') || (!dashSafe && filter.startsWith('-')))
    return undefined
  const { short, long } = PIPE_FILTER_OPTIONS[head]
  if (!options.every(option => short.test(option) || long.has(option))) return undefined
  return head === 'rg'
    ? [head, '--no-config', ...options, '--', filter]
    : [head, ...options, filter]
}

/** `timeout` options that take no operand / one operand (GNU coreutils grammar). */
const TIMEOUT_FLAGS: ReadonlySet<string> = new Set([
  '--preserve-status',
  '--foreground',
  '-v',
  '--verbose',
])
const TIMEOUT_OPERAND_FLAGS: ReadonlySet<string> = new Set(['-k', '-s', '--kill-after', '--signal'])
const TIMEOUT_INLINE_OPTION = /^(?:--kill-after=|--signal=|-k\S|-s\S)/
const TIMEOUT_DURATION = /^\d+(?:\.\d+)?[smhd]?$/
const ENV_ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/

/** Words after one `timeout [opts] DURATION` prefix, or `null` when `words` does not start with a well-formed one. */
function afterTimeoutPrefix(words: readonly string[]): readonly string[] | null {
  let i = 1
  while (i < words.length) {
    const w = words[i]!
    if (TIMEOUT_FLAGS.has(w) || TIMEOUT_INLINE_OPTION.test(w)) i += 1
    else if (TIMEOUT_OPERAND_FLAGS.has(w)) i += 2
    else break
  }
  const duration = words[i]
  return duration !== undefined && TIMEOUT_DURATION.test(duration) ? words.slice(i + 1) : null
}

/**
 * Peel shell wrapper prefixes (`timeout [-k D] [-s SIG] D`, `env [KEY=VAL ...]`, bare `KEY=VAL ...` assignments,
 * stacked in any order) off a command
 * segment's words. A host builtin is served host-side under the host's own deadline and environment, so a wrapper
 * in front of it is inert there; without peeling, `timeout 120 kovo-run ...` reaches the sandbox shell (`exit=127`).
 * Words that are not a well-formed wrapper prefix are returned unchanged.
 */
function unwrapCommandPrefix(words: readonly string[]): readonly string[] {
  let cur = words
  for (;;) {
    if (cur[0] === 'timeout') {
      const rest = afterTimeoutPrefix(cur)
      if (rest === null) return cur
      cur = rest
    } else if (cur[0] === 'env' || ENV_ASSIGNMENT.test(cur[0] ?? '')) {
      let i = cur[0] === 'env' ? 1 : 0
      while (i < cur.length && ENV_ASSIGNMENT.test(cur[i]!)) i += 1
      cur = cur.slice(i)
    } else {
      return cur
    }
  }
}

/** Index of the closing `"` (honouring backslash escapes), or -1. */
function closingDoubleQuote(s: string, from: number): number {
  for (let j = from; j < s.length; j++) {
    if (s[j] === '\\') j += 1
    else if (s[j] === '"') return j
  }
  return -1
}

/**
 * Parse one coding swarm `bash` call. Transcript reads also recognize retired builtin names in stored calls.
 * Empty `stdin` is treated as absent. Non-empty `stdin` conflicts with a heredoc.
 */
export function parseCodingSwarmCommand(
  command: string,
  stdin: string | undefined,
  mode: 'transcript' | 'execute' = 'transcript',
): ParsedCodingSwarmCommand {
  const trimmed = command.trim()
  if (!trimmed) return usage('bash: empty command')
  const builtins = mode === 'execute' ? CODING_SWARM_HOST_BUILTINS : TRANSCRIPT_BUILTINS
  const lexed = lex(trimmed, builtins)
  const builtinHeads = (segs: readonly Segment[]): string | undefined =>
    segs
      .map(s => unwrapCommandPrefix(s.words)[0])
      .find((w): w is string => w !== undefined && builtins.has(w))
  if ('error' in lexed) {
    // A malformed command whose first word is not a host builtin is the real shell's job to report.
    const head = unwrapCommandPrefix(trimmed.split(/[\s|&;<>]+/))[0] ?? ''
    return builtins.has(head) ? usage(lexed.error) : { kind: 'shell', command }
  }
  const { segments, operators } = lexed
  const builtin = builtinHeads(segments)
  if (builtin === undefined) return { kind: 'shell', command }
  const only = segments[0]!
  const onlyWords = unwrapCommandPrefix(only.words)
  const tail = segments[1]
  if (onlyWords[0] !== builtin || only.unsafeSyntax) return chainRefusal(builtin)
  let pipe: BuiltinPipe = {}
  if (tail !== undefined) {
    if (
      !CODING_SWARM_HOST_BUILTINS.has(builtin) ||
      operators.length !== 1 ||
      operators[0] !== '|' ||
      tail.unsafeSyntax ||
      tail.heredocs.length > 0
    ) {
      return chainRefusal(builtin)
    }
    const pipeArgv = readOnlyPipeArgv(tail.words)
    if (pipeArgv === undefined) return chainRefusal(builtin)
    pipe = { pipeTail: trimmed.slice(tail.start, tail.end).trim(), pipeArgv }
  }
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
    argv: onlyWords.slice(1),
    stdin: heredoc ?? stdinArg,
    ...pipe,
  }
}
