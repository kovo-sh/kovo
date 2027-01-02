// The command line of a program on Windows is one text of limited length. Node writes it from the arguments, and a longer one
// does not start (`spawn ENAMETOOLONG`), while Linux takes 128 KB in each argument. So a program's text and anything else that
// grows with the app goes on standard input, and a list that cannot (`docker inspect <id>...`) is split here, on every system
// alike. `tests/commands-fit-on-windows.test.mjs` holds the CLI's commands to it; nothing is refused when Kovo runs.

/** What `CreateProcessW` takes: 32,767 characters with the zero that ends them. */
const WINDOWS_COMMAND_LINE_CHARS = 32_767 - 1
/** The program itself: its full path (260 at most), and `-d kovo --exec docker` before a command for Kovo's own sandbox. */
const PROGRAM_CHARS = 300

/**
 * One argument quoted for the Microsoft C runtime / CommandLineToArgvW rules that programs parse their argv with:
 * always quoted; a run of backslashes is doubled before a quote (escaped or closing), and quotes are escaped.
 * @param {string} arg
 */
export function quoteWindowsArg(arg) {
  let quoted = '"'
  let backslashes = 0
  for (const char of arg) {
    if (char === '\\') {
      backslashes += 1
      continue
    }
    quoted += char === '"' ? `${'\\'.repeat(backslashes * 2 + 1)}"` : `${'\\'.repeat(backslashes)}${char}`
    backslashes = 0
  }
  return `${quoted}${'\\'.repeat(backslashes * 2)}"`
}

/** @param {string[]} args the characters they take, each with the space before it */
const written = args => args.reduce((sum, arg) => sum + 1 + quoteWindowsArg(arg).length, 0)

/**
 * `items` in the fewest runs, in order, that each fit on one command line behind the arguments `fixed`.
 * @param {string[]} fixed @param {string[]} items @returns {string[][]}
 */
export function splitForCommandLine(fixed, items) {
  const room = WINDOWS_COMMAND_LINE_CHARS - PROGRAM_CHARS - written(fixed)
  /** @type {string[][]} */
  const runs = []
  let left = 0
  for (const item of items) {
    const chars = written([item])
    if (runs.length === 0 || chars > left) {
      runs.push([])
      left = room
    }
    runs[runs.length - 1].push(item)
    left -= chars
  }
  return runs
}
