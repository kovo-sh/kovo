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
 *    `POOL_REPROBE` and `GATE_FILE_MS` / `GATE_FILE_CPU_MS` timing lines go to the log only.
 *  - Deterministic head + tail: kept lines stream live until the head budget is spent, later ones are held; at
 *    `finish()` they are emitted whole when they fit, else an `OUTPUT_TRUNCATED` notice + the newest suffix that
 *    fits. The first `DAG_RUN` line and the LAST summary block (`DONE exit=` / `DAG_DONE exit=` plus the per-job
 *    table rows that follow it on stdout) are pinned (never dropped, even past the cap: callers and rooms parse
 *    them); a clipped summary row keeps its last `| LOG` field whole. Every already-on-main settlement line is
 *    pinned too: the CI heal reads it from this stderr (no-commits-outcome.mts `alreadyOnMainLine`).
 *    `[kovo-dispatch] LOG path=<log>` is always the final line.
 *  - Opt out: `--verbose` (stripped before parsing) or `KOVO_DISPATCH_VERBOSE=1`. A log that cannot be opened
 *    keeps full pass-through and says so (no transcript is ever lost).
 *  - Inline root cause (TURN-KILLER-WAVE2 d): `rootCauseField` gives a failed summary row a 1-line
 *    `cause="<tag>"` (failing test, `TS<code> <file>`, missing Fixes trailer, unwired export, lease violation,
 *    kernel-review stop, ...) right after its status word, so the 256-byte row clip keeps it and a coordinator
 *    never needs to open the log to learn why a job failed.
 */

import { redMainVerdict } from './kovo-dispatch-red-main.mts'
import { parseFailedPhases } from './merge-gate-phases.mts'

export const DISPATCH_OUTPUT_CAP_BYTES = 2048
/** kovo-cap: physical: one terminal line; the log keeps the full line. */
export const LINE_MAX_BYTES = 256
export const VERBOSE_FLAG = '--verbose'
export const VERBOSE_ENV = 'KOVO_DISPATCH_VERBOSE'

const PRE = '[kovo-dispatch]'
/** Pass-through invocations: nothing executes, so their full output is the answer. */
const PASSTHROUGH_ARGS = new Set(['--help', '-h', '--dry-run', '--append'])
const LOG_ONLY = /^\[run-batch\] POOL_REPROBE |^GATE_FILE_(?:CPU_MS|MS|PLAN|VERDICT) /
const TABLE_HEADER = /^(?:STREAM \| MODE|ID \| KIND) \|/
const KEPT = /^\[[\w.-]+\] \S|^[A-Z][A-Z0-9_]{2,}(?: |$)|^\S+ \| \S/
const DAG_RUN = /^\[kovo-dispatch\] DAG_RUN /
/** `formatNoCommitsLine` of a proven settlement (no-commits-outcome.mts). */
const SETTLED = /^\[kovo-dispatch\] NO_COMMITS_OUTCOME job=\S+ kind=already_on_main exit=0 /
const FINAL = /^\[kovo-dispatch\] (?:DAG_)?DONE exit=/
const ROW = /^\S+ \| \S/
const LAST_FIELD = ' | '
/** The inline root-cause field of a summary row (`rootCauseField`; its tag never holds a `"`). */
const CAUSE_FIELD = / cause="[^"]*"/
/** `clipBytes` needs room for its `…` marker. */
const ELLIPSIS_BYTES = 3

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

/**
 * A summary table row clipped in its middle so the trailing `| LOG` field (a parsed path) is never cut; a
 * `cause="..."` field outranks the status facts after it (merge / checks / branch / sha are cut first).
 */
export function clipSummaryRow(line: string, max: number = LINE_MAX_BYTES): string {
  const at = line.lastIndexOf(LAST_FIELD)
  if (byteLen(line) <= max || at < 0) return clipBytes(line, max)
  const tail = line.slice(at)
  const head = line.slice(0, at)
  // A tail longer than the line budget still ships whole; the head keeps at least its leading identity fields.
  const room = Math.max(max - byteLen(tail), Math.min(byteLen(head), LINE_MAX_BYTES / 4))
  const cause = CAUSE_FIELD.exec(head)
  const keep = cause ? head.slice(0, cause.index + cause[0].length) : ''
  const left = room - byteLen(keep)
  if (!cause || left < 0) return `${clipBytes(head, room)}${tail}`
  const rest = head.slice(keep.length)
  return `${keep}${left >= ELLIPSIS_BYTES ? clipBytes(rest, left) : ''}${tail}`
}

/** Strip `--verbose` and decide whether this coordinator invocation gets compact output. */
export function compactOutputMode(
  argv: readonly string[],
  env: Record<string, string | undefined>,
): { argv: string[]; compact: boolean } {
  const rest = argv.filter(a => a !== VERBOSE_FLAG)
  const verbose = rest.length !== argv.length || env[VERBOSE_ENV] === '1'
  return { argv: rest, compact: !verbose && !startsNoRun(rest) }
}

/** An invocation that starts no run (`--help`, `--dry-run`, `--append`): it never waits for a place. */
export const startsNoRun = (argv: readonly string[]): boolean =>
  argv.some(a => PASSTHROUGH_ARGS.has(a.split('=')[0] ?? a))

/** What a dispatcher that starts itself again hands to its next image: the same log, the terminal budget spent so far. */
export interface CarriedOutput {
  readonly log: string
  readonly used: number
  readonly omitted: number
}

export interface CompactConsole {
  readonly stdout: ByteSink
  readonly stderr: ByteSink
  arm(): void
  /** Flush held lines + the LOG footer; returns the terminal byte total. */
  finish(): number
  /** The state the next image goes on with; lines still held stay in the log and count as omitted. */
  carry(): CarriedOutput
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
  carried?: CarriedOutput | null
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
  let used = o.carried?.used ?? 0
  let holding = false
  let omitted = o.carried?.omitted ?? 0
  let dagRun: Line | null = null
  let dagRunShown = false
  const settled: Line[] = []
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
    if (SETTLED.test(text)) settled.push(l)
    held.push(l)
    heldBytes += l.bytes
    // Bounded memory: never hold more than one terminal's worth; older lines are counted, not kept.
    while (heldBytes > cap && held.length > 1) {
      const gone = held.shift()!
      heldBytes -= gone.bytes
      const pinned = gone === dagRun || settled.includes(gone) || finalBlock.includes(gone)
      if (pinned) rescued.push(gone) // survives eviction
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
    carry: () => ({ log: o.log.path, used, omitted: omitted + rescued.length + held.length }),
    finish() {
      if (finished) return used
      finished = true
      if (!armed) return used
      for (const s of ['out', 'err'] as const) if (partial[s]) onLine(s, partial[s])
      const foot = { seq: seq++, stream: 'out' as const, text: clipBytes(footer), bytes: 0 }
      foot.bytes = byteLen(foot.text) + 1
      const pinned = [dagRunShown ? null : dagRun, ...settled, ...finalBlock].filter(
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
  /** Null when this invocation has no dispatch log. */
  carry(): CarriedOutput | null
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
  deps: {
    env: Record<string, string | undefined>
    proc: ProcStreams
    openLog: () => LogSink
    carried?: CarriedOutput | null
  },
): InstalledCompactOutput {
  const { argv, compact } = compactOutputMode(argvIn, deps.env)
  const noop = { argv, arm() {}, finish() {}, carry: () => null }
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
    carried: deps.carried ?? null,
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
    carry: () => con.carry(),
    finish() {
      con.finish()
      stdout.write = origOut
      stderr.write = origErr
      log.close()
    },
  }
}

/** kovo-cap: physical: the `cause=` tag inside one LINE_MAX_BYTES summary row; the log keeps the full failure. */
export const ROOT_CAUSE_MAX_BYTES = 72

/** The fields of a summary row that carry failure text (formatSummary's job row). */
export interface RootCauseRow {
  exit: number
  merge?: {
    exit?: number
    status?: string
    mainRed?: string | null
    line?: string
    summary?: string
  } | null
  /** The job log tail, already stripped of RESULT / RESCUE marker lines. */
  tail?: string | null
}

type RootCauseRule = readonly [RegExp, (m: RegExpExecArray) => string]
/**
 * One line each, priority order (the first rule with a hit wins): hard stops, then the lease /
 * wiring checks, then compile errors, then failing tests. Tokens are the producers' own wire markers
 * (check-unwired, kovo-dispatch-dag-lease, pre-enqueue-check, merge-stream, tsc).
 */
const ROOT_CAUSE_RULES: readonly RootCauseRule[] = [
  [/\b(KERNEL_REVIEW_(?:REJECT|FAILED|REQUIRED)|BLOCKED_[A-Z_]+)\b/, m => m[1]!],
  // dispatch-worker's own exit reason (formatDispatchSummary) beats errors quoted in its result body.
  [/^(?:handoff: \S+ reason=|reason: )(\S.*)$/, m => m[1]!],
  [/\blease-violation \(\d+ file\(s\) outside lease\): (\S+)/, m => `lease-violation: ${m[1]}`],
  [/\bLEASE_VIOLATION\b/, () => 'lease-violation'],
  [/\[new-unwired-export\]: (\S+)/, m => `new-unwired-export: ${m[1]}`],
  [/(?:^|\s)([^\s(]+)\(\d+,\d+\): error (TS\d+)/, m => `${m[2]} ${m[1]}`],
  [/\berror (TS\d+)/, m => m[1]!],
  [/\bfirst-failing-test: (\S+)/, m => `failed=${m[1]}`],
  [/\bPRE_ENQUEUE_FAIL\b.*?\bfailed=(\S+)/, m => `failed=${m[1]}`],
  [/^\s*(?:not ok \d+|✖|FAIL)\b.*?(tests\/\S+?\.test\.[cm]?[jt]s)/, m => `failed=${m[1]}`],
  [/\bPRE_ENQUEUE_FAIL\b.*?\breason=(\S+)/, m => `pre-enqueue: ${m[1]}`],
]
/** Last resort after the gate phases: a merge conflict, then a thrown error / `fatal:` line. */
const ROOT_CAUSE_FALLBACKS: readonly RootCauseRule[] = [
  [/\bCONFLICT \([^)]*\): .*? in (\S+)/, m => `conflict ${m[1]}`],
  [/(?:^|\s)((?:(?:[A-Z]\w*)?Error|fatal|FATAL): \S.*)$/, m => m[1]!],
]

function firstHit(rules: readonly RootCauseRule[], lines: readonly string[]): string | null {
  for (const [re, tag] of rules)
    for (const l of lines) {
      const m = re.exec(l)
      if (m) return tag(m)
    }
  return null
}

/**
 * The deterministic 1-line root cause of a failed row, or null (a clean row, or no recognised marker). A failed
 * merge reads ONLY its gate text (the worker's own log may hold errors it later fixed); otherwise the job log
 * tail is scanned newest line first.
 */
export function failureRootCause(r: RootCauseRow): string | null {
  const mergeFailed = Boolean(r.merge && r.merge.exit !== 0)
  if (r.exit === 0 && !mergeFailed) return null
  const text = mergeFailed
    ? `${r.merge?.line ?? ''}\n${r.merge?.summary ?? ''}`
    : String(r.tail ?? '')
  // A red / unknown main wins over every other cause; decided only from the merge result's structured fields.
  const red = redMainVerdict(mergeFailed ? r.merge : null)
  if (red.red) return red.token
  const lines = text.split('\n').filter(l => l.trim())
  if (!mergeFailed) lines.reverse()
  const phases = () => {
    const failed = parseFailedPhases(text)
    const real = failed.filter(p => p.status === 'FAIL')
    const shown = (real.length ? real : failed).map(p => p.label)
    return shown.length ? `phase=${shown.join(';')}` : null
  }
  return firstHit(ROOT_CAUSE_RULES, lines) ?? phases() ?? firstHit(ROOT_CAUSE_FALLBACKS, lines)
}

/**
 * The summary-row field `cause="<tag>"` ('' when there is none): whitespace collapsed, quote / column
 * separators neutralised, `redact` (the merge-summary secret scrubber) applied BEFORE the byte clip so a
 * clipped secret can never slip past it. A clipped tag ends in `…`; the full line stays in the dispatch log.
 */
export function rootCauseField(r: RootCauseRow, redact: (line: string) => string): string {
  const cause = failureRootCause(r)
  if (cause === null) return ''
  const flat = cause.replace(/\s+/g, ' ').replaceAll('"', "'").replaceAll('|', '/').trim()
  return `cause="${clipBytes(redact(flat), ROOT_CAUSE_MAX_BYTES)}"`
}
