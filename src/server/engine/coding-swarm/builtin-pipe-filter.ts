/**
 * The ONE read-only pipe-filter grammar for host builtins (`builtin-command-parser.ts`): a builtin's output may flow
 * into one stdin-only sandbox filter (`jq`, `rg`, `grep`, `wc`, `head`, `tail`, `sed -n` line ranges). Every accepted
 * filter is normalized to an argv that never names a file operand, never writes, and never runs a sub-command; any
 * other shape is `undefined` (the caller refuses it with `exit=2`). Pure.
 */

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

/** `words` (a filter segment) as a normalized read-only stdin filter argv, or `undefined` when not accepted. */
export function readOnlyPipeArgv(
  words: readonly string[],
): readonly [string, ...string[]] | undefined {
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
