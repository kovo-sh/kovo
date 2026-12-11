/**
 * Coding swarm `bash` command parser for host builtins (`kovo-run`, `kovo-board`).
 *
 * Host builtins are served host-side (broker / confirmation kernel / board). This parser is pure and fail-closed:
 *
 *   - Heredocs (`<<'EOF'`, `<<"EOF"`, `<<EOF`, `<<-EOF`) are extracted BEFORE argv splitting, so apostrophes and
 *     quotes inside a heredoc body (e.g. JS comments in a verification script) never surface as `unbalanced quotes`.
 *     The body is taken literally (no `$var` expansion: there is no shell on the host side).
 *   - A single `|` may send builtin output to one stdin-only sandbox filter (`jq`, `rg`, `grep`, `wc`, `head`, `tail`,
 *     `sed -n` line ranges). Chaining, redirections and shell substitutions are refused with `exit=2`, except the inert
 *     forms a host builtin never needs a shell for: a `2>&1` / `2>/dev/null` word, leading `cd <dir> &&` segments, and markdown backticks
 *     inside double-quoted `kovo-board` text (literal: no shell ever expands them).
 *   - A sequential `&&` / `;` list whose every command is a host builtin
 *     (`kovo-board note "..." ; kovo-run --prove ...`) is a `builtin_chain`: the host runs its steps in order and
 *     stops at the first non-zero exit (fail-fast for `;` too). No shell is involved, so one non-builtin command
 *     anywhere in the list refuses the whole call. Leading inert `cd <dir>` / `set <options>` segments are peeled.
 *   - Board text is literal prose: after `kovo-board note|fact` (or `kovo-board lead <targetArea>`) every word up to
 *     the next `&&`, `||`, `;`, `|` or newline is text, so parentheses, `->`, `<`, `>`, `&`, `#`, `$(`, backticks and
 *     a lone apostrophe (`it's`) are characters, never subshells, redirections or quote errors. No shell ever reads
 *     board text (the board is host-side), so nothing in it can execute.
 *   - `kovo-run --prove ... --compact` (standalone call, no explicit pipe) renders the verdict as one compact JSON
 *     line through the builtin pipe (`COMPACT_PROVE_PIPE`); non-JSON output passes through unchanged.
 *   - A heredoc together with a non-empty `stdin` argument is refused (`exit=2`): the script source is ambiguous.
 *   - A builtin heredoc's closing delimiter may be indented, and a `"$(cat <<'EOF' ... EOF)"` script argument is lifted
 *     to the builtin's own heredoc (`builtin-heredoc-lift.ts`) and re-parsed by this same grammar.
 *
 * Non-builtin commands are classified `shell` and passed through untouched (the real shell parses them). A refused
 * compound call gets a cause-specific message with one runnable `try:` line (`builtin-command-refusal.ts`).
 */
import { builtinRefusalMessage, type RefusalSegment } from './builtin-command-refusal.ts'
import { liftCatHeredocArgument } from './builtin-heredoc-lift.ts'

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

/** One host builtin invocation of a `builtin_chain`. */
export interface BuiltinChainStep {
  readonly builtin: string
  /** Arguments after the builtin name (quote-removed). */
  readonly argv: readonly string[]
  /** This step's own heredoc body; a chain never takes the `stdin` argument. */
  readonly stdin: string | undefined
}

export type ParsedCodingSwarmCommand =
  | ({
      readonly kind: 'builtin'
      readonly builtin: string
      /** Arguments after the builtin name (quote-removed). */
      readonly argv: readonly string[]
      /** Heredoc body when present, otherwise the `stdin` argument. */
      readonly stdin: string | undefined
    } & BuiltinPipe)
  | {
      readonly kind: 'builtin_chain'
      /** `&&` / `;`-joined host builtins in execution order: step N+1 runs only when step N exited 0 (fail-fast). */
      readonly steps: readonly [BuiltinChainStep, BuiltinChainStep, ...BuiltinChainStep[]]
    }
  | { readonly kind: 'shell'; readonly command: string }
  | { readonly kind: 'error'; readonly exit: 2; readonly message: string }

type Operator = '|' | '|&' | '||' | '&&' | ';' | '&' | '\n'

interface Segment {
  words: string[]
  heredocs: string[]
  start: number
  end: number
  unsafeSyntax: boolean
  /** A backtick inside double quotes: literal for `kovo-board` text, refused for every other builtin. */
  quotedBacktick: boolean
  /** Past `kovo-board note|fact` / `kovo-board lead <targetArea>`: the rest of the segment is literal board prose. */
  prose: boolean
}

interface PendingHeredoc {
  delimiter: string
  stripTabs: boolean
  segment: Segment
  /** A host builtin's heredoc: its closing delimiter line may be indented (no shell reads the body). */
  builtin: boolean
}

const usage = (message: string): ParsedCodingSwarmCommand => ({ kind: 'error', exit: 2, message })

/** `segment`'s source text with every heredoc body inside its span cut out (bodies follow the line they open on). */
function segmentText(
  command: string,
  segment: Segment,
  bodySpans: ReadonlyArray<readonly [number, number]>,
): string {
  let text = ''
  let from = segment.start
  for (const [start, end] of bodySpans) {
    if (end <= from || start >= segment.end) continue
    text += command.slice(from, Math.max(from, start))
    from = Math.min(end, segment.end)
  }
  return (text + command.slice(from, segment.end)).trim()
}

const isOpChar = (ch: string): boolean => ch === '|' || ch === '&' || ch === ';' || ch === '\n'
const isBlank = (ch: string): boolean => ch === ' ' || ch === '\t' || ch === '\r'
const isWordEnd = (s: string, at: number): boolean =>
  at >= s.length || isBlank(s[at]!) || isOpChar(s[at]!)

const DEV_NULL = '/dev/null'

/** End offset of a ` /dev/null` redirection target starting at `at` (blanks allowed before it), else -1. */
function devNullTarget(s: string, at: number): number {
  let j = at
  while (j < s.length && isBlank(s[j]!)) j += 1
  return s.startsWith(DEV_NULL, j) && isWordEnd(s, j + DEV_NULL.length) ? j + DEV_NULL.length : -1
}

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
    quotedBacktick: false,
    prose: false,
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
  const boardProse = builtins.has('kovo-board')
  const flush = (): void => {
    if (has) seg().words.push(cur)
    if (has && boardProse && !seg().prose) seg().prose = isBoardProseHead(seg().words)
    cur = ''
    has = false
  }
  /** One literal character of board prose. */
  const literal = (width = 1): void => {
    cur += command.slice(i, i + width)
    has = true
    i += width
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
        const close = line.replace(/[ \t\r]+$/, '')
        if (close === h.delimiter || (h.builtin && close.trimStart() === h.delimiter)) {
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
      if (end < 0 && seg().prose) {
        literal() // a lone apostrophe / quote in board prose (`it's`) is a character
        continue
      }
      if (end < 0) return { error: 'bash: unbalanced quotes' }
      const inner = command.slice(i + 1, end)
      const unescaped = ch === '"' ? inner.replace(/\\[\s\S]/g, '') : ''
      if (unescaped.includes('$(') && !seg().prose) markUnsafe()
      if (unescaped.includes('`')) seg().quotedBacktick = true
      cur += ch === "'" ? inner : inner.replace(/\\(["\\$`])/g, '$1')
      has = true
      i = end + 1
    } else if (ch === '\\' && i + 1 < command.length) {
      if (command[i + 1] !== '\n') cur += command[i + 1] // backslash-newline is a line continuation
      has = has || command[i + 1] !== '\n'
      i += 2
    } else if (ch === '#' && !has && !seg().prose) {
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
      const builtin = builtins.has(unwrapCommandPrefix(seg().words)[0] ?? '')
      pending.push({ delimiter, stripTabs, segment: seg(), builtin })
    } else if (
      cur === '2' &&
      command[i - 1] === '2' &&
      command.startsWith('>&1', i) &&
      isWordEnd(command, i + 3)
    ) {
      // `2>&1` merges stderr into stdout: a host builtin has one output stream, so the word is inert.
      cur = ''
      has = false
      i += 3
    } else if (
      cur === '2' &&
      command[i - 1] === '2' &&
      ch === '>' &&
      devNullTarget(command, i + 1) > 0
    ) {
      // `2>/dev/null` / `2> /dev/null` discards a stderr a host builtin never writes: inert like `2>&1`.
      i = devNullTarget(command, i + 1)
      cur = ''
      has = false
    } else if (seg().prose && (ch === '<' || ch === '>')) {
      literal()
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
      } else if (seg().prose) {
        literal() // `R&D` / `&>` in board prose: a literal ampersand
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
      if (ch === '\0' || (!seg().prose && ('()`'.includes(ch) || command.startsWith('$(', i))))
        markUnsafe()
      cur += ch
      has = true
      i += 1
    }
  }
  flush()
  if (pending.length)
    return { error: `bash: unterminated heredoc (missing closing ${pending[0]!.delimiter} line)` }
  // Trailing blank lines / `;` terminators leave empty segments: they are not extra commands.
  while (
    segments.length > 1 &&
    isEmpty(segments[segments.length - 1]!) &&
    (operators[operators.length - 1] === '\n' || operators[operators.length - 1] === ';')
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

/** `kovo-board note|fact` or `kovo-board lead <targetArea>` (after wrapper prefixes): board prose follows. */
function isBoardProseHead(words: readonly string[]): boolean {
  const [head, verb, ...rest] = unwrapCommandPrefix(words)
  if (head !== 'kovo-board') return false
  return (
    ((verb === 'note' || verb === 'fact') && rest.length === 0) ||
    (verb === 'lead' && rest.length === 1)
  )
}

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
  grep: {
    // Never `-r` / `-R` (recursive grep without a file operand walks the cwd), `-f` / `-e` (operands) or `-z`.
    short: /^-(?:[cEFHhiInoqsvwx]+|[ABCm]\d+)$/,
    long: new Set([
      '--count',
      '--extended-regexp',
      '--fixed-strings',
      '--ignore-case',
      '--invert-match',
      '--line-number',
      '--no-messages',
      '--only-matching',
      '--quiet',
      '--word-regexp',
      '--line-regexp',
    ]),
  },
} as const

/** `wc` count options (no operand); a `wc` filter never takes a file operand or `--files0-from`. */
const WC_OPTION = /^(?:-[clmwL]+|--(?:bytes|chars|lines|words|max-line-length))$/

/** `head` / `tail` count operands: `N` (tail also `+N`, counting from the start). */
const LINE_COUNT = /^\d+$/
const TAIL_COUNT = /^\+?\d+$/
const COUNT_FLAGS: ReadonlyMap<string, '-n' | '-c'> = new Map([
  ['-n', '-n'],
  ['--lines', '-n'],
  ['-c', '-c'],
  ['--bytes', '-c'],
])

/** `head` / `tail` with at most one count option and no file operand, normalized to `[head, -n|-c, N]`. */
function lineWindowPipeArgv(
  head: 'head' | 'tail',
  options: readonly string[],
): readonly [string, ...string[]] | undefined {
  const count = head === 'tail' ? TAIL_COUNT : LINE_COUNT
  if (options.length === 0) return [head]
  const [flag, value, ...rest] = options as [string, ...string[]]
  if (/^-\d+$/.test(flag) && options.length === 1) return [head, '-n', flag.slice(1)]
  const inline = /^(-[nc])(\+?\d+)$/.exec(flag) ?? /^(--lines|--bytes)=(\+?\d+)$/.exec(flag)
  const [name, n] = inline ? [inline[1]!, inline[2]!] : [flag, value]
  if (inline ? options.length !== 1 : rest.length !== 0) return undefined
  const canonical = COUNT_FLAGS.get(name)
  if (canonical === undefined || n === undefined || !count.test(n)) return undefined
  return [head, canonical, n]
}

/** One `sed -n` print script: `;`-joined `N[,M|$]p` line-range prints and `Nq` quits (never `w`, `e`, `r`, ...). */
const SED_PRINT_COMMAND = /^(?:(?:\d+|\$)(?:,(?:\d+|\$))?p|\d+q)$/

function sedPrintPipeArgv(options: readonly string[]): readonly [string, ...string[]] | undefined {
  if (options.length !== 2 || options[0] !== '-n') return undefined
  const script = options[1]!.trim()
  const commands = script.split(';').map(c => c.trim())
  return commands.every(c => SED_PRINT_COMMAND.test(c))
    ? ['sed', '-n', commands.join(';')]
    : undefined
}

function readOnlyPipeArgv(words: readonly string[]): readonly [string, ...string[]] | undefined {
  const [head, ...options] = words
  if (head === 'head' || head === 'tail') return lineWindowPipeArgv(head, options)
  if (head === 'sed') return sedPrintPipeArgv(options)
  if (head === 'wc') return options.every(o => WC_OPTION.test(o)) ? ['wc', ...options] : undefined
  if (head !== 'jq' && head !== 'rg' && head !== 'grep') return undefined
  const filter = options.pop()
  const hasSeparator = options.at(-1) === '--'
  if (hasSeparator) options.pop()
  // Debian's jq 1.6 rejects `--`, so its filter is emitted without a separator and may never lead with a dash.
  const dashSafe = head !== 'jq' && hasSeparator
  if (filter === undefined || filter.includes('\0') || (!dashSafe && filter.startsWith('-')))
    return undefined
  const { short, long } = PIPE_FILTER_OPTIONS[head]
  if (!options.every(option => short.test(option) || long.has(option))) return undefined
  if (head === 'rg') return [head, '--no-config', ...options, '--', filter]
  return head === 'grep' ? [head, ...options, '--', filter] : [head, ...options, filter]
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

/** Operand-free exec wrappers (`time [-p]`, `command`, `nohup`): inert in front of a host-side builtin. */
const BARE_WRAPPERS: ReadonlySet<string> = new Set(['time', 'command', 'nohup'])

/**
 * Peel shell wrapper prefixes (`timeout [-k D] [-s SIG] D`, `env [KEY=VAL ...]`, bare `KEY=VAL ...` assignments,
 * `time [-p]`, `command`, `nohup`, stacked in any order) off a command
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
    } else if (BARE_WRAPPERS.has(cur[0] ?? '')) {
      // `command -v X` / `time -f F` query or reformat instead of running X: only `time -p` is peeled.
      cur = cur.slice(cur[0] === 'time' && cur[1] === '-p' ? 2 : 1)
    } else {
      return cur
    }
  }
}

/**
 * Drop leading `cd <dir> &&|;` and `set <options> &&|;` segments: a host builtin runs host-side, never in the sandbox
 * cwd or shell, so both are inert. Only a plain two-word `cd` or an option-only `set` (no substitution, redirection
 * or heredoc) is peeled.
 */
function peelLeadingInert(
  segments: readonly Segment[],
  operators: readonly Operator[],
): { segments: readonly Segment[]; operators: readonly Operator[] } {
  let n = 0
  while (n < operators.length && isChainOp(operators[n]!) && isInertPrefix(segments[n]!)) n += 1
  return { segments: segments.slice(n), operators: operators.slice(n) }
}

const isChainOp = (op: Operator): boolean => op === '&&' || op === ';'

const SET_OPTION_WORD = /^(?:[-+][A-Za-z]+|[a-z]+)$/

const isInertPrefix = (s: Segment): boolean =>
  !s.unsafeSyntax &&
  !s.quotedBacktick &&
  s.heredocs.length === 0 &&
  ((s.words.length === 2 && s.words[0] === 'cd') ||
    (s.words.length >= 2 &&
      s.words[0] === 'set' &&
      s.words.slice(1).every(w => SET_OPTION_WORD.test(w))))

/** The refusal's view of one lexed segment (`builtin-command-refusal.ts`). */
function refusalSegmentOf(
  command: string,
  s: Segment,
  bodySpans: ReadonlyArray<readonly [number, number]>,
  builtins: ReadonlySet<string>,
): RefusalSegment {
  const head = unwrapCommandPrefix(s.words)[0]
  return {
    text: segmentText(command, s, bodySpans),
    builtin: head !== undefined && builtins.has(head),
    inert: isInertPrefix(s),
    unsafe: s.unsafeSyntax,
    backtick: s.quotedBacktick && head !== 'kovo-board',
    heredoc: s.heredocs.length > 0,
    filter: readOnlyPipeArgv(s.words) !== undefined,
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
  const parsed = parseCommandLine(command, stdin, mode)
  // A refused builtin call whose script rides a `"$(cat <<'EOF' ...)"` word re-parses with it lifted to a heredoc.
  const lifted = parsed.kind === 'error' ? liftCatHeredocArgument(command.trim()) : null
  return lifted === null ? parsed : parseCodingSwarmCommand(lifted, stdin, mode)
}

function parseCommandLine(
  command: string,
  stdin: string | undefined,
  mode: 'transcript' | 'execute',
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
  const builtin = builtinHeads(lexed.segments)
  if (builtin === undefined) return { kind: 'shell', command }
  const { segments, operators } = peelLeadingInert(lexed.segments, lexed.operators)
  const chainRefusal = (name: string): ParsedCodingSwarmCommand =>
    usage(
      builtinRefusalMessage(
        name,
        segments.map(s => refusalSegmentOf(trimmed, s, lexed.bodySpans, builtins)),
        operators,
      ),
    )
  if (operators.length > 0 && operators.every(isChainOp))
    return builtinChain(segments, builtins, stdin) ?? chainRefusal(builtin)
  const only = segments[0]!
  const onlyWords = unwrapCommandPrefix(only.words)
  const tail = segments[1]
  if (onlyWords[0] !== builtin || only.unsafeSyntax) return chainRefusal(builtin)
  if (only.quotedBacktick && builtin !== 'kovo-board') return chainRefusal(builtin)
  let pipe: BuiltinPipe = {}
  if (tail !== undefined) {
    if (
      !CODING_SWARM_HOST_BUILTINS.has(builtin) ||
      operators.length !== 1 ||
      operators[0] !== '|' ||
      tail.unsafeSyntax ||
      tail.quotedBacktick ||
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
  const argv = onlyWords.slice(1)
  if (!isCompactProve(builtin, argv))
    return { kind: 'builtin', builtin, argv, stdin: heredoc ?? stdinArg, ...pipe }
  // `--compact` selects the compact pipe; an explicit filter already decides the output shape and wins.
  const compactPipe = pipe.pipeTail === undefined ? COMPACT_PROVE_PIPE : pipe
  return {
    kind: 'builtin',
    builtin,
    argv: withoutCompact(argv),
    stdin: heredoc ?? stdinArg,
    ...compactPipe,
  }
}

const COMPACT_FLAG = '--compact'

/** `kovo-run --prove ... --compact`: the verdict is requested as one compact JSON line. */
const isCompactProve = (builtin: string, argv: readonly string[]): boolean =>
  builtin === 'kovo-run' && isProveArgv(argv) && argv.includes(COMPACT_FLAG)

const withoutCompact = (argv: readonly string[]): readonly string[] =>
  argv.filter(a => a !== COMPACT_FLAG)

/**
 * The `--compact` prove filter: the whole output re-serialized as one compact JSON line when it parses as JSON (every
 * verdict, rejection and prove usage error does), otherwise passed through verbatim (host error text is never lost).
 */
const COMPACT_PROVE_FILTER = '. as $raw | try (fromjson | tojson) catch $raw'
const COMPACT_PROVE_PIPE = {
  pipeTail: `jq -Rsr '${COMPACT_PROVE_FILTER}'`,
  pipeArgv: ['jq', '-Rsr', COMPACT_PROVE_FILTER],
} as const satisfies BuiltinPipe

/**
 * A sequential `&&` / `;` list of host builtins only, or `undefined` when any step is not a plain host builtin invocation
 * (non-builtin head, substitution / redirection, a backtick outside `kovo-board` text, or a second heredoc).
 * The `stdin` argument is ambiguous across steps (which one reads it?), so a chain refuses it.
 */
function builtinChain(
  segments: readonly Segment[],
  builtins: ReadonlySet<string>,
  stdin: string | undefined,
): ParsedCodingSwarmCommand | undefined {
  const steps: BuiltinChainStep[] = []
  for (const s of segments) {
    const [head, ...argv] = unwrapCommandPrefix(s.words)
    if (head === undefined || !builtins.has(head) || s.unsafeSyntax) return undefined
    if (s.quotedBacktick && head !== 'kovo-board') return undefined
    if (s.heredocs.length > 1) return usage(`bash: ${head} accepts at most one heredoc`)
    if (isCompactProve(head, argv)) {
      return usage(
        `bash: ${COMPACT_FLAG} applies to a standalone kovo-run --prove call only (a chain step's output is ` +
          'not filtered); run the prove as its own bash call',
      )
    }
    steps.push({ builtin: head, argv, stdin: s.heredocs[0] })
  }
  const [first, second, ...rest] = steps
  if (first === undefined || second === undefined) return undefined
  if (stdin !== undefined && stdin !== '') {
    return usage(
      'bash: a chain of host builtins cannot take the "stdin" argument (which step reads it is ambiguous); ' +
        "give the step that needs a script its own <<'EOF' heredoc",
    )
  }
  return { kind: 'builtin_chain', steps: [first, second, ...rest] }
}

/** `--prove` / `--prove=<oracle>` in a `kovo-run` argv: the run settles through the confirmation kernel. */
export const isProveArgv = (argv: readonly string[]): boolean =>
  argv.some(a => a === '--prove' || a.startsWith('--prove='))

/** A kernel-settled builtin step: `kovo-run --prove` (and historical `kovo-prove` rows read from transcripts). */
const isProveStep = (builtin: string, argv: readonly string[]): boolean =>
  builtin === 'kovo-prove' || (builtin === 'kovo-run' && isProveArgv(argv))

/**
 * True when any step of a parsed call is settled by the confirmation kernel. The ONE prove classifier for the
 * scheduler and the transcript reader; exhaustive, so a new parse variant fails typecheck instead of being dropped.
 */
export function hasProveStep(parsed: ParsedCodingSwarmCommand): boolean {
  switch (parsed.kind) {
    case 'builtin':
      return isProveStep(parsed.builtin, parsed.argv)
    case 'builtin_chain':
      return parsed.steps.some(s => isProveStep(s.builtin, s.argv))
    case 'shell':
    case 'error':
      return false
    default: {
      const unhandled: never = parsed
      throw new Error(`unhandled coding swarm parse variant: ${JSON.stringify(unhandled)}`)
    }
  }
}
