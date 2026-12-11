/**
 * The `exit=2` refusal text for a `bash` call that names a host builtin (`kovo-run`, `kovo-board`) in a compound shape
 * the host cannot serve without a shell (`builtin-command-parser.ts` decides WHAT is refused; this module only says
 * WHY and gives one runnable line). Pure: it reads the lexed command segments and never loosens a refusal.
 *
 * Message shape (three lines):
 *   bash: <builtin> is a host builtin (served by the host, never a shell); refused: <cause>
 *   try: <one exact runnable line rebuilt from the caller's own segments, or a single-line template>
 *   supported: <the accepted compound grammar>; emit any other command as a separate bash call
 */

/** One lexed command segment as the refusal sees it (source text with any heredoc body excised). */
export interface RefusalSegment {
  /** The segment's own source text (trimmed); a heredoc operator stays, its body does not. */
  readonly text: string
  /** True when the segment's command (after wrapper prefixes) is a host builtin. */
  readonly builtin: boolean
  /** A plain `cd <dir>` / `set <options>`: inert for a host builtin (it runs host-side, never in the sandbox cwd). */
  readonly inert: boolean
  /** Redirection or `$(...)` / backtick substitution outside literal board text. */
  readonly unsafe: boolean
  /** A backtick inside double quotes of a non-`kovo-board` builtin. */
  readonly backtick: boolean
  readonly heredoc: boolean
  /** The segment is an accepted stdin-only pipe filter (`jq`, `rg`, `grep`, `wc`, `head`, `tail`, `sed -n`). */
  readonly filter: boolean
}

export type RefusalOperator = '|' | '|&' | '||' | '&&' | ';' | '&' | '\n'

const SUPPORTED =
  'supported: `&&` / `;` chains of host builtins (kovo-run, kovo-board), and one stdin-only jq, rg, grep, wc, ' +
  "head, tail or sed -n '<N>,<M>p' filter after a builtin or after each chain step (`2>&1` / `2>/dev/null` " +
  'before the pipe are accepted and inert); emit any other command as a separate bash call'

const HEREDOC_TAIL = ' (keep the heredoc body and its closing line after this line)'

const isPipe = (op: RefusalOperator | undefined): boolean => op === '|' || op === '|&'

/** `a && b` over the builtin segments only (inert `cd` / `set` prefixes dropped: they never reach the host). */
function builtinLine(segments: readonly RefusalSegment[]): string {
  const steps = segments.filter(s => s.builtin)
  const line = steps.map(s => s.text).join(' && ')
  return steps.some(s => s.heredoc) ? `${line}${HEREDOC_TAIL}` : line
}

/** Pipelines (`a | b`) of a mixed list, each rendered as one standalone call. */
function pipelinesOf(
  segments: readonly RefusalSegment[],
  operators: readonly RefusalOperator[],
): string[] {
  const out: string[] = []
  let cur = segments[0]?.text ?? ''
  for (let i = 1; i < segments.length; i += 1) {
    if (isPipe(operators[i - 1])) cur += ` | ${segments[i]!.text}`
    else {
      out.push(cur)
      cur = segments[i]!.text
    }
  }
  out.push(cur)
  return out.filter(p => p !== '')
}

const quoted = (text: string): string => `\`${text}\``

function causeAndTry(
  builtin: string,
  segments: readonly RefusalSegment[],
  operators: readonly RefusalOperator[],
): readonly [cause: string, tryLine: string] {
  const fedIndex = segments.findIndex((s, i) => s.builtin && isPipe(operators[i - 1]))
  if (fedIndex > 0) {
    const fed = segments[fedIndex]!
    return [
      `${quoted(segments[fedIndex - 1]!.text)} is piped INTO ${builtin}; no shell runs the producer`,
      `${fed.text} <<'EOF'   (then the script / text lines, then EOF; or pass it in the "stdin" argument)`,
    ]
  }
  const unsafe = segments.find(s => s.builtin && s.unsafe)
  if (unsafe) {
    return [
      `redirection or $(...) / backtick substitution in ${quoted(unsafe.text)}; the builtin's output already ` +
        'returns in this tool result and nothing expands its arguments',
      `${builtin} <the same arguments without the redirection or substitution>`,
    ]
  }
  const backtick = segments.find(s => s.builtin && s.backtick)
  if (backtick) {
    return [
      `a backtick inside double quotes in ${quoted(backtick.text)} (literal only in kovo-board text)`,
      "the same call with that argument in single quotes ('...')",
    ]
  }
  const shellOp = operators.find(op => op === '||' || op === '&')
  if (shellOp) {
    const why =
      shellOp === '||'
        ? 'a `||` fallback; a host builtin failure already reports its exit code in this result'
        : 'a background `&`; host builtins run synchronously'
    return [why, builtinLine(segments)]
  }
  const foreign = segments.filter(s => !s.builtin && !s.inert)
  if (foreign.length > 0 && !operators.some(isPipe)) {
    return [
      `${foreign.map(s => quoted(s.text)).join(', ')} ${foreign.length === 1 ? 'is' : 'are'} not a host builtin, ` +
        'so this list would need a shell the host never runs',
      `${builtinLine(segments)}   (then run ${foreign.map(s => quoted(s.text)).join(', ')} as a separate bash call)`,
    ]
  }
  if (operators.some(isPipe)) {
    const live = segments.filter(s => !s.inert)
    const pipelines = pipelinesOf(
      live,
      operators.filter((_, i) => !segments[i]?.inert),
    )
    if (pipelines.length > 1) {
      return [
        'a pipe inside a command list that is not host builtins each followed by at most one stdin-only filter',
        `${pipelines.map(quoted).join(' and ')} as separate bash calls`,
      ]
    }
    const [source, first, ...more] = live
    const head = `${source!.text}${source!.heredoc ? HEREDOC_TAIL : ''}`
    if (first?.filter && more.length > 0) {
      return [
        `more than one pipe stage after ${builtin} (one filter only)`,
        `${head} | ${first.text}`,
      ]
    }
    const rejected = [first, ...more].find(s => s !== undefined && !s.filter)
    if (rejected) {
      return [
        `${quoted(rejected.text)} is not a stdin-only filter`,
        `${head}   (its full output returns in this tool result; narrow it with one filter: | rg -n '<pattern>')`,
      ]
    }
  }
  if (operators.includes('\n')) {
    return ['newline-separated commands (use `&&` between host builtins)', builtinLine(segments)]
  }
  return ['an unsupported compound form', builtinLine(segments)]
}

/** The actionable `exit=2` refusal text for a compound `bash` call that names host builtin `builtin`. */
export function builtinRefusalMessage(
  builtin: string,
  segments: readonly RefusalSegment[],
  operators: readonly RefusalOperator[],
): string {
  const [cause, tryLine] = causeAndTry(builtin, segments, operators)
  return [
    `bash: ${builtin} is a host builtin (served by the host, never a shell); refused: ${cause}`,
    `try: ${tryLine}`,
    SUPPORTED,
  ].join('\n')
}
