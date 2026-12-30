#!/usr/bin/env node
/**
 * Fail-closed local-compute choke point: a heavy compute entrypoint (worker-gate.sh, run-fast-tests.sh, the C103
 * recall fuzzer, the clean-twin fuzzer, the repo-guard CLI) refuses to start on a host whose compute-pool
 * registry parks `local` (host-parked.mts `hostParked`: `KOVO_COMPUTE_POOL`, then
 * `${KOVO_STATE_DIR:-~/.config/kovo}/compute-pool.json`; `KOVO_POOL_OFF=1` never re-opens a parked host).
 *
 * Refusal = exit 75 (merge-infra-verdict `INFRA_FAULT_EXIT`: no verdict, run it elsewhere) + one
 * `LOCAL_DISABLED_FORBID_HEAVY` stderr line. Allowed when ANY of:
 *  - `local` is enabled,
 *  - `KOVO_POOL_REMOTE=1`: the job already runs on a placed pool node (kovo-paths `remotePrelude` exports it),
 *  - `KOVO_ALLOW_LOCAL_HEAVY=1`: operator break-glass only (no daemon sets it),
 *  - under `node --test` (`NODE_TEST_CONTEXT`),
 *  - the invocation only introspects: `--help` / `-h` / `--list` / `--dry-run` / any `--print-*`, or
 *    `--check-only` (run-fast-tests.sh validates the selection / tests/QUARANTINE.json and spawns no test child).
 * A malformed registry throws (pool-registry `PoolConfigError`): that is a refusal too, never a silent local run.
 *
 *   node scripts/lib/forbid-local-heavy.mts <scriptName> [script args...]   # exit 0 allowed, 75 refused
 */
import { hostParked } from './host-parked.mts'
import { assertNever, INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'

type Env = Readonly<Record<string, string | undefined>>

const LOCAL_DISABLED_FORBID_HEAVY = 'LOCAL_DISABLED_FORBID_HEAVY'

const introspectOnly = (argv: readonly string[]): boolean =>
  argv.some(
    a =>
      a === '--help' ||
      a === '-h' ||
      a === '--list' ||
      a === '--dry-run' ||
      a === '--check-only' ||
      a.startsWith('--print-'),
  )

/** Why `scriptName` may not run here, or null when it may. */
function localHeavyRefusal(scriptName: string, argv: readonly string[], env: Env): string | null {
  if (env.NODE_TEST_CONTEXT || introspectOnly(argv)) return null
  const host = hostParked(env)
  switch (host.kind) {
    case 'open':
      return null
    case 'unreadable':
      return `compute-pool registry unreadable (${host.why})`
    case 'parked':
      return `the compute-pool registry parks \`local\`; ${scriptName} must run on a pool node`
    default:
      return assertNever(host)
  }
}

/** Exit the process with 75 when `scriptName` may not run on this host (see the module doc). */
export function assertLocalHeavyAllowed(
  scriptName: string,
  argv: readonly string[] = process.argv.slice(2),
  env: Env = process.env,
): void {
  const why = localHeavyRefusal(scriptName, argv, env)
  if (why === null) return
  process.stderr.write(
    `${LOCAL_DISABLED_FORBID_HEAVY} script=${scriptName}: ${why} ` +
      '(dispatch it through the pool; KOVO_ALLOW_LOCAL_HEAVY=1 is operator break-glass only)\n',
  )
  process.exit(INFRA_FAULT_EXIT)
}

if (import.meta.main) {
  const [scriptName, ...rest] = process.argv.slice(2)
  if (!scriptName) {
    process.stderr.write(
      'usage: node scripts/lib/forbid-local-heavy.mts <scriptName> [script args...]\n',
    )
    process.exit(2)
  }
  assertLocalHeavyAllowed(scriptName, rest)
}
