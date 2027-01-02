/**
 * exit-command-report.mts — how a deliverable `exit_commands` child is launched and how its failure output is reported
 * (cutover-manifest-check.mts `localCommandRunner`).
 */

/** Trailing non-empty lines always reported per stream: one `node --test` failure block (message, diff, stack). */
const REPORT_TAIL_LINES = 30

/** Lines that say which test failed and why, in node's spec and TAP reporters; kept from anywhere in the output. */
const FAILURE_LINE =
  /^\s*(?:not ok \d|✖ |test at |[\w$]*Error(?: \[\w+\])?: |error: |expected: |actual: |location: )/

/** The executable to spawn: a bare `node` is the runtime running the checker, never whichever `node` PATH finds first. */
export function exitCommandExecutable(file: string): string {
  return file === 'node' ? process.execPath : file
}

/**
 * One stream of a failed exit command on a single line (the host gate and the no-commits grader read one line per
 * failed rule): every failure line plus the tail, in order, with each dropped run counted. '-' = no output.
 */
export function exitCommandOutputReport(text: string | null): string {
  const lines = (text ?? '').split('\n').filter(l => l.trim() !== '')
  const tailStart = lines.length - REPORT_TAIL_LINES
  const out: string[] = []
  let omitted = 0
  const flush = () => {
    if (omitted > 0) out.push(`[${omitted} lines omitted]`)
    omitted = 0
  }
  lines.forEach((line, i) => {
    if (i < tailStart && !FAILURE_LINE.test(line)) {
      omitted += 1
      return
    }
    flush()
    out.push(line.trim())
  })
  return out.join(' | ') || '-'
}
