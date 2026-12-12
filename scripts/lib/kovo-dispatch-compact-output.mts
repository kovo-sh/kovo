/**
 * kovo-dispatch compact output (GEMINI-CHATTER d): a coordinator run's stdout + stderr is what lands inside the
 * calling room's background-task tool result, so a real dispatch run emits at most `DISPATCH_OUTPUT_CAP_BYTES`
 * on the terminal while the FULL, unfiltered transcript goes to an on-disk dispatch log
 * (`<worker-logs>/kovo-dispatch-<ts>-<pid>-<salt>.log`, dispatch-worker's `resolveWorkerLogPath`).
 *
 *  - ONE choke point: `main()` swaps `process.stdout.write` / `process.stderr.write` for the coordinator CLI only
 *    (never `worker-exec` / `job-done`, whose output is run-batch's parsed job log).
 *  - Pass-through until `arm()`: usage errors, brief-lint rejections, `--help`, `--dry-run` and `--append` keep
 *    their full output; `runKovoDispatch` arms right before a real run executes.
 *  - Armed terminal filter (`terminalLine`): tagged `[tool] ...` lines, bare `MARKER ...` lines and summary table
 *    rows stay (each clipped to `LINE_MAX_BYTES`); prose, indented failure tails / gate excerpts, table headers,
 *    `POOL_REPROBE` and `GATE_FILE_MS` timing lines go to the log only.
 *  - Deterministic head + tail: kept lines stream live until the head budget is spent, later ones are held; at
 *    `finish()` they are emitted whole when they fit, else an `OUTPUT_TRUNCATED` notice + the newest suffix that
 *    fits. The first `DAG_RUN` line and the LAST summary block (`DONE exit=` / `DAG_DONE exit=` plus the per-job
 *    table rows that follow it on stdout) are pinned (never dropped, even past the cap: callers and rooms parse
 *    them); a clipped summary row keeps its last `| LOG` field whole. `[kovo-dispatch] LOG path=<log>` is always
 *    the final line.
 *  - Opt out: `--verbose` (stripped before parsing) or `KOVO_DISPATCH_VERBOSE=1`. A log that cannot be opened
 *    keeps full pass-through and says so (no transcript is ever lost).
 */

export const DISPATCH_OUTPUT_CAP_BYTES = 2048
/** kovo-cap: physical: one terminal line; the log keeps the full line. */
export const LINE_MAX_BYTES = 256
export const VERBOSE_FLAG = '--verbose'
export const VERBOSE_ENV = 'KOVO_DISPATCH_VERBOSE'

const PRE = '[kovo-dispatch]'
/** Pass-through invocations: nothing executes, so their full output is the answer. */
const PASSTHROUGH_ARGS = new Set(['--help', '-h', '--dry-run', '--append'])
const LOG_ONLY = /^\[run-batch\] POOL_REPROBE |^GATE_FILE_MS /
const TABLE_HEADER = /^(?:STREAM \| MODE|ID \| KIND) \|/
const KEPT = /^\[[\w.-]+\] \S|^[A-Z][A-Z0-9_]{2,}(?: |$)|^\S+ \| \S/
const DAG_RUN = /^\[kovo-dispatch\] DAG_RUN /
const FINAL = /^\[kovo-dispatch\] (?:DAG_)?DONE exit=/
const ROW = /^\S+ \| \S/
const LAST_FIELD = ' | '

type Stream = 'out' | 'err'
interface Line {
  seq: number
  stream: Stream
  text: string
  bytes: number
  /** Member of a DONE / DAG_DONE summary block (only the newest block is pinned). */
  summary?: boolean
}
export interface ByteSink {
  write(chunk: string): unknown
}
export interface LogSink {
  path: string | null
  write(chunk: string | Uint8Array): unknown
  close(): void
}

const byteLen = (s: string): number => Buffer.byteLength(s, 'utf8')

/** `line` clipped to `max` UTF-8 bytes (an ellipsis marks the cut). */
export function clipBytes(line: string, max: number = LINE_MAX_BYTES): string {
  if (byteLen(line) <= max) return line
  let cut = line.slice(0, max)
  while (byteLen(`${cut}…`) > max) cut = cut.slice(0, -1)
  return `${cut}…`
}

/** The terminal form of one transcript line, or null when it belongs in the dispatch log only. */
export function terminalLine(line: string): string | null {
  if (LOG_ONLY.test(line) || TABLE_HEADER.test(line) || !KEPT.test(line)) return null
  return clipBytes(line)
}

/** A summary table row clipped in its middle so the trailing `| LOG` field (a parsed path) is never cut. */
export function clipSummaryRow(line: string, max: number = LINE_MAX_BYTES): string {
  const at = line.lastIndexOf(LAST_FIELD)
  if (byteLen(line) <= max || at < 0) return clipBytes(line, max)
  const tail = line.slice(at)
  const head = line.slice(0, at)
  // A tail longer than the line budget still ships whole; the head keeps at least its leading identity fields.
  const room = Math.max(max - byteLen(tail), Math.min(byteLen(head), LINE_MAX_BYTES / 4))
  return `${clipBytes(head, room)}${tail}`
}

/** Strip `--verbose` and decide whether this coordinator invocation gets compact output. */
export function compactOutputMode(
  argv: readonly string[],
  env: Record<string, string | undefined>,
): { argv: string[]; compact: boolean } {
  const rest = argv.filter(a => a !== VERBOSE_FLAG)
  const verbose = rest.length !== argv.length || env[VERBOSE_ENV] === '1'
  const passthrough = rest.some(a => PASSTHROUGH_ARGS.has(a.split('=')[0] ?? a))
  return { argv: rest, compact: !verbose && !passthrough }
}

export interface CompactConsole {
  readonly stdout: ByteSink
  readonly stderr: ByteSink
  arm(): void
  /** Flush held lines + the LOG footer; returns the terminal byte total. */
  finish(): number
}

/**
 * Pure capped console over `out` / `err` (the real terminal streams) + `log` (full transcript). Each write is
 * logged verbatim; armed, complete lines go through `terminalLine` and the head/tail budget.
 */
export function createCompactConsole(o: {
  out: ByteSink
  err: ByteSink
  log: LogSink & { path: string }
  capBytes?: number
}): CompactConsole {
  const cap = o.capBytes ?? DISPATCH_OUTPUT_CAP_BYTES
  const footer = `${PRE} LOG path=${o.log.path}`
  const sinks = { out: o.out, err: o.err }
  // Reserve: the pinned DAG_RUN + final lines, the truncation notice and the footer, each at most one clipped line.
  const headLimit = cap - 3 * LINE_MAX_BYTES - byteLen(clipBytes(footer)) - 4
  const partial = { out: '', err: '' }
  const held: Line[] = []
  const rescued: Line[] = []
  let heldBytes = 0
  let armed = false
  let finished = false
  let seq = 0
  let used = 0
  let holding = false
  let omitted = 0
  let dagRun: Line | null = null
  let dagRunShown = false
  let finalBlock: Line[] = []
  let inSummary = false
  const emit = (l: Line): void => {
    sinks[l.stream].write(`${l.text}\n`)
    used += l.bytes
  }
  const onLine = (stream: Stream, raw: string): void => {
    let text = terminalLine(raw)
    if (text === null) return
    const isFinal = FINAL.test(text)
    // Summary rows follow their DONE line on stdout; any other kept stdout line closes the block.
    if (stream === 'out' && !isFinal) inSummary = inSummary && ROW.test(raw)
    const summary = isFinal || (stream === 'out' && inSummary)
    if (summary && !isFinal) text = clipSummaryRow(raw)
    const l: Line = { seq: seq++, stream, text, bytes: byteLen(text) + 1, summary }
    if (DAG_RUN.test(text) && !dagRun) dagRun = l
    if (isFinal) {
      // A newer block supersedes the older one: its rescued lines are now ordinary omissions.
      for (let i = rescued.length - 1; i >= 0; i--)
        if (rescued[i]!.summary && rescued[i] !== dagRun) {
          rescued.splice(i, 1)
          omitted++
        }
      finalBlock = [l]
      inSummary = stream === 'out'
    } else if (summary) finalBlock.push(l)
    if (!holding && used + l.bytes <= headLimit) {
      if (l === dagRun) dagRunShown = true
      return emit(l)
    }
    holding = true
    held.push(l)
    heldBytes += l.bytes
    // Bounded memory: never hold more than one terminal's worth; older lines are counted, not kept.
    while (heldBytes > cap && held.length > 1) {
      const gone = held.shift()!
      heldBytes -= gone.bytes
      if (gone === dagRun || finalBlock.includes(gone)) rescued.push(gone) // pinned: survives eviction
      else omitted++
    }
  }
  const write = (stream: Stream, chunk: string): boolean => {
    o.log.write(chunk)
    if (finished) return true
    if (!armed) {
      sinks[stream].write(chunk)
      used += byteLen(chunk)
      return true
    }
    const parts = `${partial[stream]}${chunk}`.split('\n')
    partial[stream] = parts.pop() ?? ''
    for (const p of parts) onLine(stream, p)
    return true
  }
  return {
    stdout: { write: (c: string) => write('out', c) },
    stderr: { write: (c: string) => write('err', c) },
    arm() {
      armed = true
    },
    finish() {
      if (finished) return used
      finished = true
      if (!armed) return used
      for (const s of ['out', 'err'] as const) if (partial[s]) onLine(s, partial[s])
      const foot = { seq: seq++, stream: 'out' as const, text: clipBytes(footer), bytes: 0 }
      foot.bytes = byteLen(foot.text) + 1
      const pinned = [dagRunShown ? null : dagRun, ...finalBlock].filter(
        (l): l is Line => l !== null,
      )
      const stale = rescued.filter(l => !pinned.includes(l)) // an older final, superseded
      const pool = [...rescued.filter(l => pinned.includes(l)), ...held].sort(
        (a, b) => a.seq - b.seq,
      )
      const poolBytes = pool.reduce((n, l) => n + l.bytes, 0)
      const lost = omitted + stale.length
      let tail = pool
      let notice: Line | null = null
      if (lost > 0 || used + poolBytes + foot.bytes > cap) {
        const draft = (n: number): string =>
          clipBytes(`${PRE} OUTPUT_TRUNCATED omitted_lines=${n} log=${o.log.path}`)
        const noticeBytes = byteLen(draft(lost + pool.length)) + 1 // upper bound: the real count is never larger
        const pinnedBytes = pool.filter(l => pinned.includes(l)).reduce((n, l) => n + l.bytes, 0)
        let budget = cap - used - foot.bytes - noticeBytes - pinnedBytes
        let start = pool.length
        for (; start > 0; start--) {
          const l = pool[start - 1]!
          const cost = pinned.includes(l) ? 0 : l.bytes
          if (cost > budget) break
          budget -= cost
        }
        tail = [...pool.slice(0, start).filter(l => pinned.includes(l)), ...pool.slice(start)]
        const text = draft(lost + pool.length - tail.length)
        notice = { seq: -1, stream: 'err', text, bytes: byteLen(text) + 1 }
      }
      if (notice) emit(notice)
      for (const l of tail) emit(l)
      emit(foot)
      return used
    },
  }
}

export interface InstalledCompactOutput {
  argv: string[]
  arm(): void
  finish(): void
}

type WriteFn = (chunk: string | Uint8Array, ...rest: unknown[]) => boolean
interface ProcStreams {
  stdout: { write: WriteFn }
  stderr: { write: WriteFn }
}

/**
 * The CLI choke point: when `compactOutputMode` says so, route every `proc.stdout` / `proc.stderr` write of this
 * coordinator process through a capped console logging to `openLog()`. `finish()` flushes and restores.
 */
export function installCompactDispatchOutput(
  argvIn: readonly string[],
  deps: { env: Record<string, string | undefined>; proc: ProcStreams; openLog: () => LogSink },
): InstalledCompactOutput {
  const { argv, compact } = compactOutputMode(argvIn, deps.env)
  const noop = { argv, arm() {}, finish() {} }
  if (!compact) return noop
  const log = deps.openLog()
  const { stdout, stderr } = deps.proc
  if (!log.path) {
    stderr.write(`${PRE} COMPACT_OUTPUT_OFF reason=log-open-failed (full output follows)\n`)
    return noop
  }
  const origOut = stdout.write
  const origErr = stderr.write
  const real = (w: WriteFn, s: { write: WriteFn }): ByteSink => ({
    write: (c: string) => w.call(s, c),
  })
  const con = createCompactConsole({
    out: real(origOut, stdout),
    err: real(origErr, stderr),
    log: { ...log, path: log.path },
  })
  const wrap =
    (sink: ByteSink): WriteFn =>
    (chunk, ...rest) => {
      sink.write(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'))
      const cb = rest.find(r => typeof r === 'function') as (() => void) | undefined
      cb?.()
      return true
    }
  stdout.write = wrap(con.stdout)
  stderr.write = wrap(con.stderr)
  return {
    argv,
    arm: () => con.arm(),
    finish() {
      con.finish()
      stdout.write = origOut
      stderr.write = origErr
      log.close()
    },
  }
}
