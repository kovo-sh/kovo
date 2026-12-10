/**
 * Shared git-read primitive for the governance gates (`check-verdict-flip`, `check-contract-change`,
 * `check-kernel-review`).
 *
 * A read the verdict depends on goes through `gateGitRead`: it returns the FULL stdout or throws
 * `GateGitReadError` (non-zero git exit, spawn failure, or stdout past `GATE_GIT_MAX_BUFFER_BYTES`).
 * It never degrades to an empty string, so an oversized or failed diff can no longer scan as "no edits".
 * `gateGitProbe` is the soft variant, only for optional existence probes ("does main resolve?") whose
 * caller explicitly treats absence as "no base" and never as an empty diff.
 */
import { execFileSync } from 'node:child_process'

/** stdout ceiling per git read (scripts-side module constant); exceeding it fails the gate closed. */
export const GATE_GIT_MAX_BUFFER_BYTES = 16 * 1024 * 1024

/** Process exit code for a gate whose verdict-bearing git read failed (1 = violations, 2 = usage). */
export const GATE_GIT_READ_FAILED_EXIT = 3

export class GateGitReadError extends Error {
  readonly gitArgs: readonly string[]
  readonly reason: string

  constructor(gitArgs: readonly string[], reason: string) {
    super(`git read failed: git ${gitArgs.join(' ')}: ${reason}`)
    this.name = 'GateGitReadError'
    this.gitArgs = gitArgs
    this.reason = reason
  }
}

function describeGitFailure(err: unknown): string {
  const e = err as { code?: unknown; status?: unknown; stderr?: unknown; message?: unknown }
  if (e.code === 'ENOBUFS') {
    return `stdout exceeded GATE_GIT_MAX_BUFFER_BYTES (${GATE_GIT_MAX_BUFFER_BYTES} bytes)`
  }
  const stderr = typeof e.stderr === 'string' ? (e.stderr.trim().split(/\r?\n/)[0] ?? '') : ''
  if (typeof e.status === 'number') return `exit ${e.status}${stderr ? ` (${stderr})` : ''}`
  return typeof e.message === 'string' && e.message ? e.message : String(err)
}

/** Verdict-bearing git read: full stdout or `GateGitReadError`. */
export function gateGitRead(rootDir: string, args: readonly string[]): string {
  try {
    return execFileSync('git', args, {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: GATE_GIT_MAX_BUFFER_BYTES,
    })
  } catch (err) {
    throw new GateGitReadError(args, describeGitFailure(err))
  }
}

/** Optional existence probe: `ok: false` means "absent", never "empty diff". */
export function gateGitProbe(
  rootDir: string,
  args: readonly string[],
): { ok: boolean; stdout: string } {
  try {
    return { ok: true, stdout: gateGitRead(rootDir, args) }
  } catch (err) {
    if (err instanceof GateGitReadError) return { ok: false, stdout: '' }
    throw err
  }
}

/** Runs a gate CLI body; a `GateGitReadError` becomes a clear FAIL line + `GATE_GIT_READ_FAILED_EXIT`. */
export function runGateFailingClosedOnGitRead(
  gate: string,
  json: boolean,
  body: () => number,
): number {
  try {
    return body()
  } catch (err) {
    if (!(err instanceof GateGitReadError)) throw err
    if (json)
      process.stdout.write(`${JSON.stringify({ ok: false, error: err.message }, null, 2)}\n`)
    process.stderr.write(
      `${gate}: FAIL ${err.message} (the verdict depends on this read; gate fails closed)\n`,
    )
    return GATE_GIT_READ_FAILED_EXIT
  }
}
