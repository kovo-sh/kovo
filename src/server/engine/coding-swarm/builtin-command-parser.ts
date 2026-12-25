/**
 * Coding swarm `bash` command parser for host builtins (`kovo-run`, `kovo-board`, `kovo-graph`).
 *
 * Host builtins are served host-side (broker / confirmation kernel / board). This parser is pure and fail-closed:
 *
 *   - ONE plain builtin invocation (`kovo-run --prove x <<'EOF' ... EOF`, `kovo-board note ...`) is a `builtin`: the
 *     host dispatches it directly from the tool call, with no shell. Heredocs (`<<'EOF'`, `<<"EOF"`, `<<EOF`, `<<-EOF`)
 *     are extracted BEFORE argv splitting, so apostrophes and quotes inside a heredoc body never surface as
 *     `unbalanced quotes`; the body is literal (no `$var` expansion). Inert forms a builtin never needs a shell for are
 *     dropped: a `2>&1` / `2>/dev/null` word, leading `cd <dir> &&` / `set <opts>;` segments and wrapper prefixes
 *     (`timeout D`, `env K=V`, `time -p`, `command`, `nohup`).
 *   - ANY other command line that invokes a host builtin (`|`, `;`, `&&`, `||`, newlines, redirections, substitutions,
 *     loops) is a `relay`: the workspace sandbox's real `bash` runs it verbatim and each `kovo-run` / `kovo-board` it
 *     reaches is a shim on the container `PATH` that hands argv + stdin to the host builtin over the per-worker relay
 *     socket (`builtin-sandbox-relay.ts`). `steps` are the builtin invocations visible in the command text (scheduling
 *     and transcript readers); the shell itself decides which of them run.
 *   - Board text is literal prose: after `kovo-board note|fact` (or `kovo-board lead <targetArea>`) every word up to
 *     the next `&&`, `||`, `;`, `|` or newline is text, so parentheses, `->`, `<`, `>`, `&`, `#`, `$(`, backticks and
 *     a lone apostrophe (`it's`) in a directly dispatched board call are characters, never shell syntax. The text of
 *     `kovo-board acquit <lead#> --basis ... --at|--round ...` is prose too. `kovo-board claim` takes no prose, so its
 *     redirections and substitutions stay shell syntax; the `#14` the host prints is a lead number after either verb.
 *   - A heredoc together with a non-empty `stdin` argument is refused (`exit=2`): the script source is ambiguous.
 *
 * Commands that invoke no host builtin are classified `shell` and passed through untouched (the real shell parses
 * them).
 */

import { isAsciiDigit } from '../../core/text/ascii-chars.ts'

const HOST_BUILTIN_NAMES = ['kovo-run', 'kovo-board', 'kovo-graph'] as const

/** The closed set of host builtins the coding swarm host serves (never the sandbox shell). */
export type CodingSwarmHostBuiltin = (typeof HOST_BUILTIN_NAMES)[number]

/** Host builtins served by the coding swarm host (never by the sandbox shell). */
export const CODING_SWARM_HOST_BUILTINS: ReadonlySet<string> = new Set<string>(HOST_BUILTIN_NAMES)

/** Trust-boundary guard: narrows a word (a parsed command head, a relay frame field) to a served host builtin. */
export const isCodingSwarmHostBuiltin = (word: string): word is CodingSwarmHostBuiltin =>
  CODING_SWARM_HOST_BUILTINS.has(word)

/** Builtin names a stored transcript may hold: the served host builtins plus the retired `kovo-http` / `kovo-prove`. */
const isTranscriptBuiltin = (word: string): boolean =>
  isCodingSwarmHostBuiltin(word) || word === 'kovo-http' || word === 'kovo-prove'

/**
 * One host builtin invocation visible in a `relay` command line (served through the relay when the shell runs it).
 * `B` is `CodingSwarmHostBuiltin` for an `execute` parse; transcript reads also see retired builtin names.
 */
export interface RelayedBuiltinStep<B extends string = string> {
  readonly builtin: B
  /** Arguments after the builtin name (quote-removed). */
  readonly argv: readonly string[]
  /** The step's visible heredoc body (the last one wins, as in bash), else absent: a pipe-fed stdin is invisible. */
  readonly stdin: string | undefined
}

export type ParsedCodingSwarmCommand<B extends string = string> =
  | {
      readonly kind: 'builtin'
      readonly builtin: B
      /** Arguments after the builtin name (quote-removed). */
      readonly argv: readonly string[]
      /** Heredoc body when present, otherwise the `stdin` argument. */
      readonly stdin: string | undefined
    }
  | {
      readonly kind: 'relay'
      /** The command line the sandbox `bash` runs verbatim. */
      readonly command: string
      /** Host builtin invocations in source order (a loop or branch may run one many times or never). */
      readonly steps: readonly [RelayedBuiltinStep<B>, ...RelayedBuiltinStep<B>[]]
      /** Quote-removed words of the whole line, operators included, heredoc bodies and comments not. */
      readonly lineArgv: readonly string[]
    }
  | {
      readonly kind: 'shell'
      readonly command: string
      /** As on a `relay`; `null`: the line's quotes are unbalanced. */
      readonly lineArgv: readonly string[] | null
    }
  | { readonly kind: 'error'; readonly exit: 2; readonly message: string }

type Operator = '|' | '|&' | '||' | '&&' | ';' | '&' | '\n'

interface Segment {
  words: string[]
  heredocs: string[]
  start: number
  end: number
  unsafeSyntax: boolean
  /** A backtick inside double quotes: literal for `kovo-board` text, real shell syntax for every other builtin. */
  quotedBacktick: boolean
  /** Past a {@link isBoardProseHead}: the rest of the segment is literal board prose. */
  prose: boolean
}

interface PendingHeredoc {
  delimiter: string
  stripTabs: boolean
  segment: Segment
  /** A host builtin's heredoc: its closing delimiter line may be indented (no shell reads the body). */
  builtin: boolean
}

const usage = (message: string): ParsedCodingSwarmCommand<never> => ({
  kind: 'error',
  exit: 2,
  message,
})

const isOpChar = (ch: string): boolean => ch === '|' || ch === '&' || ch === ';' || ch === '\n'
const isBlank = (ch: string): boolean => ch === ' ' || ch === '\t' || ch === '\r'
const isWordEnd = (s: string, at: number): boolean =>
  at >= s.length || isBlank(s[at]!) || isOpChar(s[at]!)

const UNBALANCED_QUOTES = 'bash: unbalanced quotes'

const DEV_NULL = '/dev/null'

/** End offset of a ` /dev/null` redirection target starting at `at` (blanks allowed before it), else -1. */
function devNullTarget(s: string, at: number): number {
  let j = at
  while (j < s.length && isBlank(s[j]!)) j += 1
  return s.startsWith(DEV_NULL, j) && isWordEnd(s, j + DEV_NULL.length) ? j + DEV_NULL.length : -1
}

interface LexedLine {
  readonly segments: Segment[]
  readonly operators: Operator[]
}

/**
 * Lex `command` into command segments separated by shell list/pipeline operators, collecting heredoc bodies per
 * segment. Returns an error result on unbalanced quotes, malformed heredoc operators, or unterminated heredocs.
 */
function lex(command: string, isBuiltin: (word: string) => boolean): LexedLine | { error: string } {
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
  let cur = ''
  let has = false
  let i = 0
  const seg = (): Segment => segments[segments.length - 1]!
  const boardProse = isBuiltin('kovo-board')
  const flush = (): void => {
    if (has) seg().words.push(cur)
    if (has && boardProse && !seg().prose) seg().prose = isBoardProseHead(seg().words)
    cur = ''
    has = false
  }
  /** `#<digits>` where `kovo-board claim|acquit` takes its lead number (never a comment there). */
  const atLeadNumber = (s: Segment, at: number): boolean => {
    let end = at + 1
    while (end < command.length && isAsciiDigit(command[end]!)) end += 1
    return end > at + 1 && isWordEnd(command, end) && isLeadNumberHead(s.words)
  }
  /** One literal character of board prose. */
  const literal = (width = 1): void => {
    cur += command.slice(i, i + width)
    has = true
    i += width
  }
  const markUnsafe = (): void => {
    // A redirection or substitution immediately after a builtin name still belongs to that invocation.
    if (seg().words.length === 0 && isBuiltin(cur)) flush()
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
  const consumeBodies = (): { error: string } | null => {
    while (pending.length) {
      const h = pending.shift()!
      const body: string[] = []
      let closed = false
      while (i < command.length) {
        const nl = command.indexOf('\n', i)
        const raw = nl < 0 ? command.slice(i) : command.slice(i, nl)
        i = nl < 0 ? command.length : nl + 1
        const line = h.stripTabs ? raw.replace(/^\t+/, '') : raw
        const close = line.replace(/[ \t\r]+$/, '')
        if (close === h.delimiter || (h.builtin && close.trimStart() === h.delimiter)) {
          closed = true
          break
        }
        body.push(line)
      }
      if (!closed)
        return { error: `bash: unterminated heredoc (missing closing ${h.delimiter} line)` }
      h.segment.heredocs.push(body.map(l => `${l}\n`).join(''))
    }
    return null
  }

  while (i < command.length) {
    const ch = command[i]!
    if (ch === "'" || ch === '"') {
      const end = ch === "'" ? command.indexOf("'", i + 1) : closingDoubleQuote(command, i + 1)
      if (end < 0 && seg().prose) {
        literal() // a lone apostrophe / quote in board prose (`it's`) is a character
        continue
      }
      if (end < 0) return { error: UNBALANCED_QUOTES }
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
    } else if (ch === '#' && !has && !seg().prose && !(boardProse && atLeadNumber(seg(), i))) {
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
      const builtin = isBuiltin(unwrapCommandPrefix(seg().words)[0] ?? '')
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
      if (bodies !== null) return bodies
      pushOp('\n', newline)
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
  return { segments, operators }
}

/**
 * Quote-removed words of every command segment of a shell line (quoted operators never split, heredoc bodies are not
 * commands), wrapper prefixes (`timeout 20`, `KEY=VAL`, ...) peeled; `null` when the lexer rejects the line.
 */
export function shellSegmentWords(command: string): readonly (readonly string[])[] | null {
  const lexed = lex(command, noBuiltin)
  return 'error' in lexed ? null : lexed.segments.map(s => unwrapCommandPrefix(s.words))
}

/** The whole line's words, each operator between two segments as its own word. */
function lineArgvOf({ segments, operators }: LexedLine): string[] {
  const out: string[] = []
  for (const [i, s] of segments.entries()) {
    if (out.length > 0) out.push(operators[i - 1]!)
    out.push(...s.words)
  }
  return out
}

const noBuiltin = (_word: string): boolean => false

const isEmpty = (s: Segment): boolean => s.words.length === 0 && s.heredocs.length === 0

/** `kovo-board claim|acquit` (after wrapper prefixes): the next word is a lead number. */
function isLeadNumberHead(words: readonly string[]): boolean {
  const [head, verb, ...rest] = unwrapCommandPrefix(words)
  return head === 'kovo-board' && (verb === 'claim' || verb === 'acquit') && rest.length === 0
}

/**
 * `kovo-board note|fact`, `kovo-board lead <targetArea>` or `kovo-board acquit <lead#>` with its two flags (after wrapper
 * prefixes): board prose follows.
 */
function isBoardProseHead(words: readonly string[]): boolean {
  const [head, verb, ...rest] = unwrapCommandPrefix(words)
  if (head !== 'kovo-board') return false
  return (
    ((verb === 'note' || verb === 'fact') && rest.length === 0) ||
    (verb === 'lead' && rest.length === 1) ||
    (verb === 'acquit' &&
      rest.length === 5 &&
      rest[1]!.startsWith('--') &&
      rest[3]!.startsWith('--'))
  )
}

const TIMEOUT_INLINE_OPTION = /^(?:--kill-after=|--signal=|-k\S|-s\S)/
const TIMEOUT_DURATION = /^\d+(?:\.\d+)?[smhd]?$/
const ENV_ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/

/** Operands one `timeout` option word consumes after itself (GNU coreutils grammar), or `null` for a non-option. */
function timeoutOptionOperands(word: string): 0 | 1 | null {
  switch (word) {
    case '--preserve-status':
    case '--foreground':
    case '-v':
    case '--verbose':
      return 0
    case '-k':
    case '-s':
    case '--kill-after':
    case '--signal':
      return 1
    default:
      return TIMEOUT_INLINE_OPTION.test(word) ? 0 : null
  }
}

/** Words after one `timeout [opts] DURATION` prefix, or `null` when `words` does not start with a well-formed one. */
function afterTimeoutPrefix(words: readonly string[]): readonly string[] | null {
  let i = 1
  while (i < words.length) {
    const operands = timeoutOptionOperands(words[i]!)
    if (operands === null) break
    i += 1 + operands
  }
  const duration = words[i]
  return duration !== undefined && TIMEOUT_DURATION.test(duration) ? words.slice(i + 1) : null
}

/** Operand-free exec wrappers (`time [-p]`, `command`, `nohup`): inert in front of a host-side builtin. */
const isBareWrapper = (word: string | undefined): boolean =>
  word === 'time' || word === 'command' || word === 'nohup'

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
    } else if (isBareWrapper(cur[0])) {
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

/** Index of the closing `"` (honouring backslash escapes), or -1. */
function closingDoubleQuote(s: string, from: number): number {
  for (let j = from; j < s.length; j++) {
    if (s[j] === '\\') j += 1
    else if (s[j] === '"') return j
  }
  return -1
}

/** The builtin names one parse mode recognizes, plus the guard narrowing a word to them. */
interface BuiltinVocabulary<B extends string> {
  readonly is: (word: string) => word is B
}

const EXECUTE_VOCABULARY: BuiltinVocabulary<CodingSwarmHostBuiltin> = {
  is: isCodingSwarmHostBuiltin,
}

const TRANSCRIPT_VOCABULARY: BuiltinVocabulary<string> = {
  is: (word): word is string => isTranscriptBuiltin(word),
}

/**
 * Parse one coding swarm `bash` call. An `execute` parse names only served host builtins (`CodingSwarmHostBuiltin`);
 * transcript reads also recognize retired builtin names in stored calls. Empty `stdin` is treated as absent. Non-empty
 * `stdin` conflicts with a heredoc.
 */
export function parseCodingSwarmCommand(
  command: string,
  stdin: string | undefined,
  mode: 'execute',
): ParsedCodingSwarmCommand<CodingSwarmHostBuiltin>
export function parseCodingSwarmCommand(
  command: string,
  stdin: string | undefined,
  mode?: 'transcript',
): ParsedCodingSwarmCommand
export function parseCodingSwarmCommand(
  command: string,
  stdin: string | undefined,
  mode: 'transcript' | 'execute' = 'transcript',
): ParsedCodingSwarmCommand {
  return mode === 'execute'
    ? parseWith(command, stdin, EXECUTE_VOCABULARY)
    : parseWith(command, stdin, TRANSCRIPT_VOCABULARY)
}

function parseWith<B extends string>(
  command: string,
  stdin: string | undefined,
  vocabulary: BuiltinVocabulary<B>,
): ParsedCodingSwarmCommand<B> {
  const trimmed = command.trim()
  if (!trimmed) return usage('bash: empty command')
  const lexed = lex(trimmed, vocabulary.is)
  if ('error' in lexed) {
    // A malformed command whose first word is not a host builtin is the real shell's job to report.
    const head = unwrapCommandPrefix(trimmed.split(/[\s|&;<>]+/))[0] ?? ''
    if (vocabulary.is(head)) return usage(lexed.error)
    const lineArgv = lexed.error === UNBALANCED_QUOTES ? null : trimmed.split(/\s+/)
    return { kind: 'shell', command, lineArgv }
  }
  const [first, ...rest] = relayedSteps(lexed.segments, vocabulary)
  if (first === undefined) return { kind: 'shell', command, lineArgv: lineArgvOf(lexed) }
  const { segments } = peelLeadingInert(lexed.segments, lexed.operators)
  const only = segments.length === 1 ? segments[0]! : undefined
  const [builtin, ...argv] = only === undefined ? [] : unwrapCommandPrefix(only.words)
  const direct =
    only !== undefined &&
    builtin !== undefined &&
    vocabulary.is(builtin) &&
    !only.unsafeSyntax &&
    (!only.quotedBacktick || builtin === 'kovo-board')
  // Anything but one plain builtin invocation is real shell syntax: the sandbox bash runs it through the relay.
  if (!direct)
    return { kind: 'relay', command, steps: [first, ...rest], lineArgv: lineArgvOf(lexed) }
  if (only.heredocs.length > 1) return usage(`bash: ${builtin} accepts at most one heredoc`)
  const heredoc = only.heredocs[0]
  const stdinArg = stdin === '' ? undefined : stdin
  if (heredoc !== undefined && stdinArg !== undefined) {
    return usage(
      `bash: ${builtin} received both a heredoc and the "stdin" argument; pass the script through exactly one of them`,
    )
  }
  return { kind: 'builtin', builtin, argv, stdin: heredoc ?? stdinArg }
}

/** Every segment whose command word (after wrapper prefixes) is a host builtin, in source order. */
function relayedSteps<B extends string>(
  segments: readonly Segment[],
  vocabulary: BuiltinVocabulary<B>,
): RelayedBuiltinStep<B>[] {
  const steps: RelayedBuiltinStep<B>[] = []
  for (const s of segments) {
    const [head, ...argv] = unwrapCommandPrefix(s.words)
    if (head !== undefined && vocabulary.is(head))
      steps.push({ builtin: head, argv, stdin: s.heredocs.at(-1) })
  }
  return steps
}

/** `--prove[=<oracle>]` / `--oracle[=]<o>` in a `kovo-run` argv: the run settles through the confirmation kernel. */
export const isProveArgv = (argv: readonly string[]): boolean =>
  argv.some(
    a =>
      a === '--prove' || a.startsWith('--prove=') || a === '--oracle' || a.startsWith('--oracle='),
  )

/**
 * A kernel-settled builtin step by its argv: `kovo-run --prove` / `--oracle <o>` (and historical `kovo-prove` rows
 * read from transcripts). A plain `kovo-run` whose script calls `kovo.prove(...)` is classified by its script AST in
 * the engine scheduler (`tool-surface.ts`): this runtime-layer parser never reads script syntax.
 */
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
    case 'relay':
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
