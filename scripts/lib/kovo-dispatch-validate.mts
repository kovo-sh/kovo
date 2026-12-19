/**
 * kovo-dispatch `--validate` wiring (KILL-USELESS-WAKEUPS c-wire): the dispatcher runs the synchronous pre-spawn
 * validator (`kovo-dispatch-preflight.mts`) at startup, before any lease, lock, queue claim or worker exists.
 *
 *   --validate   print the structured `DispatchPreflightResult` as one JSON line on stdout and exit 0 (valid) or
 *                the dispatcher's usage exit (errors, each with its `fixHint`); nothing is planned or spawned.
 *   (default)    an invalid invocation prints one `PREFLIGHT_FAIL` line + `fixHint` per error on stderr, then the
 *                dispatcher's own parse / brief-lint path rejects it (same parser + linter ports, so they agree) and
 *                records the rejection exactly as before. An error only the preflight decides
 *                (`isPreflightOnlyError`: a devbox-only path in a remote-eligible brief) exits here instead.
 *   --allow-devbox-brief-paths  preflight-only opt-out, stripped from the argv handed back to the dispatcher.
 */
import {
  ALLOW_DEVBOX_BRIEF_PATHS_FLAG,
  isPreflightOnlyError,
  validateDispatchInvocation,
} from './kovo-dispatch-preflight.mts'
import type {
  DispatchPreflightPorts,
  DispatchPreflightResult,
  PreflightError,
} from './kovo-dispatch-preflight.mts'

export const VALIDATE_FLAG = '--validate'

export type DispatchValidateStep =
  | { readonly kind: 'exit'; readonly code: number }
  | { readonly kind: 'continue'; readonly argv: readonly string[] }

interface Writable {
  write(chunk: string): unknown
}

export interface DispatchValidateHost {
  readonly cwd: string
  readonly env: Readonly<Record<string, string | undefined>>
  readonly ports: DispatchPreflightPorts
  readonly stdout: Writable
  readonly stderr: Writable
  /** kovo-dispatch USAGE_EXIT_CODE (the exit of every pre-spawn rejection). */
  readonly usageExitCode: number
}

export function formatPreflightErrors(errors: readonly PreflightError[]): string {
  return errors
    .map(
      e =>
        `[kovo-dispatch] PREFLIGHT_FAIL code=${e.code} field=${e.field} ${e.message}\n` +
        `  fixHint: ${e.fixHint}\n`,
    )
    .join('')
}

/** Run the preflight on `argv` (minus `--validate`): exit now under `--validate`, else continue with the stripped argv. */
export function runDispatchValidate(
  argv: readonly string[],
  host: DispatchValidateHost,
): DispatchValidateStep {
  const validateOnly = argv.includes(VALIDATE_FLAG)
  const own = argv.filter(a => a !== VALIDATE_FLAG)
  const rest = own.filter(a => a !== ALLOW_DEVBOX_BRIEF_PATHS_FLAG)
  const result: DispatchPreflightResult = validateDispatchInvocation({
    argv: own,
    cwd: host.cwd,
    env: host.env,
    ports: host.ports,
  })
  if (!result.ok) host.stderr.write(formatPreflightErrors(result.errors))
  const preflightOnly = !result.ok && result.errors.some(isPreflightOnlyError)
  if (!validateOnly && preflightOnly) return { kind: 'exit', code: host.usageExitCode }
  if (!validateOnly) return { kind: 'continue', argv: rest }
  host.stdout.write(`${JSON.stringify(result)}\n`)
  return { kind: 'exit', code: result.ok ? 0 : host.usageExitCode }
}
