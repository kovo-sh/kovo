/**
 * NO-DEVBOX-WORK a: a compute-pool registry that parks `local` (`disabled: true`, or no `local` entry) is a hard
 * lock for scripts/kovo-dispatch.mjs. `--pool local`, `KOVO_POOL_OFF=1` / CI (both resolve to pool `local`), and any
 * job whose placement resolves to local-only (a dirty resume, a `--target-mirror` / `--audit-branch` mirror, a local
 * CLI pin) fail closed with LOCAL_POOL_DISABLED (exit 2) before any lease, lock, or worker exists.
 *
 * The registry alone decides, through post-job-remote-offload `isLocalNodeDisabled` (the one owner of that answer),
 * read with the pool-off env stripped so `KOVO_POOL_OFF=1` / `CI` can never re-open a parked `local`. The only
 * opening is the human emergency env `KOVO_ALLOW_DEVBOX_LOCAL_EMERGENCY=1`: no CLI flag reaches it.
 */
import { isLocalNodeDisabled } from './post-job-remote-offload.mts'

type Env = Readonly<Record<string, string | undefined>>

export const LOCAL_POOL_DISABLED = 'LOCAL_POOL_DISABLED'
export const LOCAL_EMERGENCY_ENV = 'KOVO_ALLOW_DEVBOX_LOCAL_EMERGENCY'
export const LOCAL_POOL_DISABLED_FIX_HINT =
  'local is disabled in compute-pool.json; use --pool remote (or auto) and --attach <file> for read-only input files.'

export type LocalPoolLock =
  | { readonly kind: 'open' }
  | { readonly kind: 'locked' }
  /** Parked, but the human emergency env opened it for this run (logged by the caller). */
  | { readonly kind: 'emergency' }

/** The registry's `local` lock for this env (`parked` is injectable for in-process tests). */
export function readLocalPoolLock(
  env: Env,
  parked: (registryEnv: Record<string, string | undefined>) => boolean = e =>
    isLocalNodeDisabled(undefined, e),
): LocalPoolLock {
  if (!parked({ ...env, KOVO_POOL_OFF: undefined, CI: undefined })) return { kind: 'open' }
  return env[LOCAL_EMERGENCY_ENV] === '1' ? { kind: 'emergency' } : { kind: 'locked' }
}

/** The one LOCAL_POOL_DISABLED message; `what` names the local placement that was refused. */
export function localPoolDisabledMessage(what: string): string {
  return (
    `${LOCAL_POOL_DISABLED}: ${what}, but the compute-pool registry disables \`local\` ` +
    `(only the human ${LOCAL_EMERGENCY_ENV}=1 env opens it)`
  )
}

/** The emergency-override audit line (stderr) for a run that placed work on a parked `local`. */
export function localEmergencyLine(what: string): string {
  return `[kovo-dispatch] LOCAL_POOL_EMERGENCY_OVERRIDE ${LOCAL_EMERGENCY_ENV}=1 ${what}`
}

interface PlannedJob {
  readonly stream: string
  readonly placement: {
    readonly candidates: readonly string[]
    readonly pinnedLocal: string | null
  }
}

/** `<stream> (<why>)` for every planned job that may only run on `local`. */
export function localOnlyJobs(jobs: readonly PlannedJob[]): string[] {
  return jobs
    .filter(j => j.placement.candidates.every(c => c === 'local'))
    .map(j => `${j.stream} (${j.placement.pinnedLocal ?? 'local-only placement'})`)
}
