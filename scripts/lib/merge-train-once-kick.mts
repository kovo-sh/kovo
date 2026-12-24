/**
 * One `merge-queue-daemon.mjs --once --queued-only --json` drain kicked by a DAG landing wait (merge-train-queue.mjs
 * `createDagMergeTrain` `kick`), its output streamed, never buffered.
 *
 * The drain's stderr is its progress log (gate output, per-ticket lines) and has no size bound: a buffered capture
 * (`execFile`'s default 1 MiB `maxBuffer`) SIGTERMs the daemon mid-drain once the log outgrows the buffer — a
 * half-settled batch for a reason no gate produced. Here stderr is piped and written to the caller's log line by line
 * as it arrives (`say`), and stdout — the one `--json` summary line — is read whole and parsed. A child with no
 * parseable summary is `CYCLE_FAILED`, naming its exit and last stderr line.
 */
import { spawn } from 'node:child_process'
import { createInterface } from 'node:readline'
import { assertNever, closeExit, type ChildExit } from './merge-infra-verdict.mts'

/** The drain's `--json` summary (merge-queue-daemon.mjs), or this kick's own failure record. */
export type OnceDrainSummary =
  | Record<string, unknown>
  | { readonly status: 'CYCLE_FAILED'; readonly error: string }

const exitText = (exit: ChildExit): string => {
  switch (exit.kind) {
    case 'exited':
      return `exit ${exit.code}`
    case 'spawn_error':
      return `spawn error: ${exit.message}`
    case 'signaled':
      return `signal ${exit.signal}`
    case 'timed_out':
      return `timed out: ${exit.detail}`
    default:
      return assertNever(exit)
  }
}

function summaryOf(out: string, exit: ChildExit, lastErr: string): OnceDrainSummary {
  if (!out.trim()) {
    const tail = lastErr ? `: ${lastErr}` : ''
    return { status: 'CYCLE_FAILED', error: `merge-queue-daemon --once ${exitText(exit)}${tail}` }
  }
  try {
    return JSON.parse(out) as Record<string, unknown>
  } catch (err) {
    return { status: 'CYCLE_FAILED', error: `unparseable sweep summary: ${(err as Error).message}` }
  }
}

export function runOnceDrain(
  cmd: string,
  args: readonly string[],
  o: {
    readonly cwd: string
    readonly env: NodeJS.ProcessEnv
    readonly say: (line: string) => void
  },
): Promise<OnceDrainSummary> {
  return new Promise(resolve => {
    const child = spawn(cmd, [...args], {
      cwd: o.cwd,
      env: o.env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    const stdout: Buffer[] = []
    let lastErr = ''
    let spawnError = ''
    child.stdout.on('data', (c: Buffer) => stdout.push(c))
    const lines = createInterface({ input: child.stderr, crlfDelay: Infinity })
    lines.on('line', line => {
      if (line.trim()) lastErr = line.trim()
      o.say(line)
    })
    child.on('error', err => {
      spawnError ||= err.message
    })
    // Settles once the child closed AND its last stderr line reached the log (readline emits after the pipe's end).
    const logged = new Promise<void>(done => lines.once('close', done))
    child.on('close', (code, signal) => {
      const exit: ChildExit = spawnError
        ? { kind: 'spawn_error', message: spawnError }
        : closeExit(code, signal, '')
      void logged.then(() =>
        resolve(summaryOf(Buffer.concat(stdout).toString('utf8'), exit, lastErr)),
      )
    })
  })
}
