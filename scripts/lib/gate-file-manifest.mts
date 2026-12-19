/**
 * Per-file verdict manifest of a fast-test run, written into the gate log by `scripts/run-fast-tests.sh`:
 *
 *   GATE_FILE_PLAN {"files":["tests/a.test.ts","tests/b.test.ts"]}     every file the run will execute
 *   GATE_FILE_VERDICT {"file":"tests/a.test.ts","verdict":"pass"}       one line per file as it settles
 *
 * A file can settle more than once (an isolated flake retry turns `fail` into `pass`; the quarantine verification
 * pass can turn `pass` into `fail`): the LAST verdict line of a file wins. A file still unsettled when the runner is
 * signalled (fail-fast `kill -TERM -- -<pgid>`) or exits is written `aborted` by the runner's own teardown; a file the
 * teardown could not write (SIGKILL) has no verdict at all and reads back as `unrun` (planned − settled).
 *
 * One log may hold several runs (shards, fast + fast-late lanes): plans union, verdicts fold in log order. Lines are
 * read only at line start (ANSI stripped), like `GATE_FILE_MS`; a marker line whose JSON does not parse is a
 * truncated or corrupt manifest and throws (fail closed: the caller re-runs the whole lane, never guesses).
 */

export type GateFileVerdict = 'pass' | 'fail' | 'timeout' | 'aborted'

const SETTLED_VERDICTS: readonly GateFileVerdict[] = ['pass', 'fail', 'timeout', 'aborted']
const VERDICTS: ReadonlySet<string> = new Set<string>(SETTLED_VERDICTS)
const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
const MANIFEST_LINE_RE = /^GATE_FILE_(PLAN|VERDICT) (.*)$/

function formatGateFilePlan(files: readonly string[]): string {
  return `GATE_FILE_PLAN ${JSON.stringify({ files })}`
}

function formatGateFileVerdict(file: string, verdict: GateFileVerdict): string {
  return `GATE_FILE_VERDICT ${JSON.stringify({ file, verdict })}`
}

/** A settled runner result -> its manifest verdict (a wall-cap kill is `timeout`, any other red is `fail`). */
export function gateFileVerdictOf(result: {
  readonly ok: boolean
  readonly timedOut: boolean
}): GateFileVerdict {
  if (result.ok) return 'pass'
  return result.timedOut ? 'timeout' : 'fail'
}

export interface GateFileManifestWriter {
  /** Announce files this run will execute (the selection, or one streamed batch). */
  plan(files: readonly string[]): void
  /** Record a file's verdict; repeats of the file's current verdict are not re-written. */
  settle(file: string, verdict: GateFileVerdict): void
  /** Settle every verdict a child run (pool shard) wrote into `log`; throws on an unreadable manifest. */
  adopt(log: string): void
  /** Write `aborted` for every planned file without a verdict (idempotent). */
  abortUnsettled(): void
}

export function createGateFileManifest(write: (line: string) => void): GateFileManifestWriter {
  const planned = new Set<string>()
  const last = new Map<string, GateFileVerdict>()
  const settle = (file: string, verdict: GateFileVerdict): void => {
    if (last.get(file) === verdict) return
    last.set(file, verdict)
    write(formatGateFileVerdict(file, verdict))
  }
  return {
    plan(files) {
      for (const f of files) planned.add(f)
      write(formatGateFilePlan(files))
    },
    settle,
    adopt(log) {
      const m = readGateFileManifest(log)
      for (const verdict of SETTLED_VERDICTS) for (const f of m[verdict]) settle(f, verdict)
    },
    abortUnsettled() {
      for (const f of planned) if (!last.has(f)) settle(f, 'aborted')
    },
  }
}

type TeardownSignal = 'SIGTERM' | 'SIGINT' | 'SIGHUP'
const TEARDOWN_SIGNALS: readonly TeardownSignal[] = ['SIGTERM', 'SIGINT', 'SIGHUP']

interface TeardownProcess {
  readonly pid: number
  on(event: 'exit', fn: () => void): unknown
  once(event: TeardownSignal, fn: () => void): unknown
  kill(pid: number, signal: TeardownSignal): unknown
}

/**
 * Runner teardown: on exit, and on SIGTERM / SIGINT / SIGHUP, write `aborted` for every unsettled planned file. A
 * signal then re-raises itself with the default disposition (the `once` listener is gone), so the process still
 * dies by that signal exactly as before.
 */
export function installGateFileManifestTeardown(
  manifest: GateFileManifestWriter,
  proc: TeardownProcess,
): void {
  proc.on('exit', () => manifest.abortUnsettled())
  for (const signal of TEARDOWN_SIGNALS) {
    proc.once(signal, () => {
      manifest.abortUnsettled()
      proc.kill(proc.pid, signal)
    })
  }
}

export interface GateFileManifest {
  readonly planned: readonly string[]
  readonly pass: readonly string[]
  readonly fail: readonly string[]
  readonly timeout: readonly string[]
  readonly aborted: readonly string[]
  /** Planned files with no verdict line at all (the runner died before its teardown could write them). */
  readonly unrun: readonly string[]
}

function parseManifestJson(kind: string, body: string, lineNo: number): unknown {
  try {
    return JSON.parse(body)
  } catch (err) {
    throw new Error(
      `gate log line ${lineNo}: unparseable GATE_FILE_${kind} (${(err as Error).message})`,
    )
  }
}

function isFileList(v: unknown): v is string[] {
  return Array.isArray(v) && v.every(f => typeof f === 'string' && f !== '')
}

/** Gate log -> per-file manifest: planned files, each file's last verdict, and planned files never settled. Pure. */
export function readGateFileManifest(log: string): GateFileManifest {
  const planned = new Set<string>()
  const verdicts = new Map<string, GateFileVerdict>()
  const lines = log.split('\n')
  for (let i = 0; i < lines.length; i += 1) {
    const m = MANIFEST_LINE_RE.exec(lines[i].replace(ANSI_RE, '').trimEnd())
    if (!m) continue
    const v = parseManifestJson(m[1], m[2], i + 1) as Record<string, unknown> | null
    if (m[1] === 'PLAN') {
      if (!isFileList(v?.files))
        throw new Error(`gate log line ${i + 1}: GATE_FILE_PLAN without a files list`)
      for (const f of v.files) planned.add(f)
      continue
    }
    const { file, verdict } = v ?? {}
    if (
      typeof file !== 'string' ||
      file === '' ||
      typeof verdict !== 'string' ||
      !VERDICTS.has(verdict)
    )
      throw new Error(
        `gate log line ${i + 1}: GATE_FILE_VERDICT without a file and pass|fail|timeout|aborted verdict`,
      )
    verdicts.set(file, verdict as GateFileVerdict)
  }
  const sorted = (files: Iterable<string>): string[] => [...files].sort()
  const withVerdict = (want: GateFileVerdict): string[] =>
    sorted([...verdicts].filter(([, v]) => v === want).map(([f]) => f))
  return {
    planned: sorted(planned),
    pass: withVerdict('pass'),
    fail: withVerdict('fail'),
    timeout: withVerdict('timeout'),
    aborted: withVerdict('aborted'),
    unrun: sorted([...planned].filter(f => !verdicts.has(f))),
  }
}
