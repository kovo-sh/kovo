/**
 * Non-fatal `SIGUSR2` diagnostic dump for `kovo scan`: `kill -USR2 <pid>` writes ONE structured JSON line to stderr
 * (run id, CLI stage, last observed run phase / status, uptime, memory, active libuv resource kinds and the main-thread
 * JS stack from `process.report`) and the scan keeps running. A stalled close step (SQLite lock, hung Tier 2) is then
 * attributable before an outer timeout kills the process with exit 124. Secret-free: ids, kinds and frames only.
 */

/** Where the scan is, as last recorded by `runCli` (mutated in place; the handler only reads it — no store I/O). */
export interface CliDiagnosticState {
  runId: string | null
  stage: 'setup' | 'scan' | 'export'
  runPhase: string | null
  runStatus: string | null
}

interface CliDiagnosticSnapshot {
  readonly kind: 'kovo.cli.diagnostic'
  readonly signal: 'SIGUSR2'
  readonly pid: number
  readonly runId: string | null
  readonly stage: CliDiagnosticState['stage']
  readonly runPhase: string | null
  readonly runStatus: string | null
  readonly uptimeMs: number
  readonly rssBytes: number
  readonly heapUsedBytes: number
  /** `process.getActiveResourcesInfo()` folded into per-kind counts. */
  readonly activeResources: Readonly<Record<string, number>>
  /** Main-thread JS stack frames from `process.report.getReport()`; `null` when the report API is unavailable. */
  readonly jsStack: readonly string[] | null
}

function reportJsStack(): readonly string[] | null {
  const report = process.report?.getReport() as
    | { javascriptStack?: { stack?: unknown } }
    | undefined
  const stack = report?.javascriptStack?.stack
  return Array.isArray(stack)
    ? stack.filter((frame): frame is string => typeof frame === 'string')
    : null
}

function buildCliDiagnosticSnapshot(state: Readonly<CliDiagnosticState>): CliDiagnosticSnapshot {
  const activeResources: Record<string, number> = {}
  for (const kind of process.getActiveResourcesInfo())
    activeResources[kind] = (activeResources[kind] ?? 0) + 1
  const mem = process.memoryUsage()
  return {
    kind: 'kovo.cli.diagnostic',
    signal: 'SIGUSR2',
    pid: process.pid,
    runId: state.runId,
    stage: state.stage,
    runPhase: state.runPhase,
    runStatus: state.runStatus,
    uptimeMs: Math.round(process.uptime() * 1000),
    rssBytes: mem.rss,
    heapUsedBytes: mem.heapUsed,
    activeResources,
    jsStack: reportJsStack(),
  }
}

/**
 * Install the `SIGUSR2` handler for the scan's lifetime; returns the uninstaller (`runCli`'s `finally`). A listener
 * replaces Node's default terminate-on-`SIGUSR2`, so the dump never exits the process.
 */
export function installCliSignalReport(
  state: Readonly<CliDiagnosticState>,
  write: (line: string) => void = line => process.stderr.write(line),
): () => void {
  const onSignal = (): void => {
    write(`[kovo] diagnostic ${JSON.stringify(buildCliDiagnosticSnapshot(state))}\n`)
  }
  process.on('SIGUSR2', onSignal)
  return () => {
    process.off('SIGUSR2', onSignal)
  }
}
