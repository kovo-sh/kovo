/**
 * Pre-spawn rejection ledger writer for `kovo-dispatch`: every dispatch refused before a worker spawns (brief lint,
 * usage / lease guard, unreadable prompt, repo/target-branch setup, pool registry, pool unavailable) appends ONE JSON
 * line to `<state>/dispatch-rejections.jsonl` (state = KOVO_GATE_STATE_DIR, default ~/.config/kovo) and prints one
 * `[kovo-dispatch] DISPATCH_REJECTED stream=<s> reason=<r>` stderr line. The reader is `readDispatchRejections` in
 * merge-queue-silent-failures.mts (`merge-queue-daemon.mjs --status`), which owns the file-name constant.
 *
 * Records never carry prompt text or credentials: streams, prompt-file PATHS, rule ids, the error message, and the
 * argv flag names only (flag values are dropped).
 */
import { appendFileSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { DISPATCH_REJECTIONS_FILE } from './merge-queue-silent-failures.mts'
import { resolveStateDir } from './post-merge-review-ledger.mts'

export interface DispatchRejectionInput {
  readonly reason: string
  readonly streams: readonly string[]
  readonly promptFiles: readonly string[]
  readonly ruleIds: readonly string[]
  readonly message: string | null
  readonly argv: readonly string[]
}
export interface DispatchRejectionRecord {
  ts: string
  stream: string
  streams: string[]
  reason: string
  ruleIds: string[]
  message: string | null
  promptFiles: string[]
  pid: number
  cwd: string
  argvSummary: string
}
export interface RecordDeps {
  readonly env: NodeJS.ProcessEnv
  readonly cwd: string
  readonly stderr: { write(s: string): unknown }
  readonly now: () => Date
}

/** Flag names only: values (paths, stream names, model ids) are already in dedicated fields or not needed. */
export const argvSummary = (argv: readonly string[]): string =>
  argv
    .filter(a => a.startsWith('-'))
    .map(a => a.split('=')[0])
    .join(' ')

export function buildRejectionRecord(
  input: DispatchRejectionInput,
  deps: RecordDeps,
): DispatchRejectionRecord {
  const streams = [...new Set(input.streams)]
  return {
    ts: deps.now().toISOString(),
    stream: streams.join(',') || '-',
    streams,
    reason: input.reason,
    ruleIds: [...new Set(input.ruleIds)],
    message: input.message,
    promptFiles: [...new Set(input.promptFiles)],
    pid: process.pid,
    cwd: deps.cwd,
    argvSummary: argvSummary(input.argv),
  }
}

/**
 * Append the record (dir 0700, file 0600) and announce it. A ledger write failure is printed, never thrown: the
 * caller still returns its rejection exit code, and the stderr line keeps the rejection visible.
 */
export function recordDispatchRejection(
  input: DispatchRejectionInput,
  deps: RecordDeps,
): DispatchRejectionRecord {
  const rec = buildRejectionRecord(input, deps)
  deps.stderr.write(`[kovo-dispatch] DISPATCH_REJECTED stream=${rec.stream} reason=${rec.reason}\n`)
  const dir = resolveStateDir(deps.env)
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    appendFileSync(join(dir, DISPATCH_REJECTIONS_FILE), `${JSON.stringify(rec)}\n`, { mode: 0o600 })
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code ?? String(err)
    deps.stderr.write(
      `[kovo-dispatch] DISPATCH_REJECTION_LEDGER_WRITE_FAILED dir=${dir} error=${code}\n`,
    )
  }
  return rec
}

/** `--stream <s>` / `--stream=<s>` values, for usage errors raised before the job list parsed. */
export function streamsFromArgv(argv: readonly string[]): string[] {
  const out: string[] = []
  argv.forEach((a, i) => {
    if (a === '--stream' && typeof argv[i + 1] === 'string') out.push(argv[i + 1] as string)
    else if (a.startsWith('--stream=')) out.push(a.slice('--stream='.length))
  })
  return out
}
