/**
 * Whether work that needs the installed npm packages may run on this host. The merge host only orchestrates: its
 * compute-pool registry parks `local` and its checkout holds no `node_modules`, so parsing, formatting and gates run on
 * a pool node (`KOVO_POOL_REMOTE=1`, exported by kovo-paths `remotePrelude`).
 *
 * `registryParked` is what the registry alone says. It is read with the pool-off override stripped (as
 * dispatch-local-lock.mts): `KOVO_POOL_OFF=1` never re-opens a parked host, whose tools could only crash and be read as a
 * fault of the branch. `KOVO_ALLOW_LOCAL_HEAVY=1` is the operator break-glass. Under `node --test` without an explicit
 * `KOVO_COMPUTE_POOL` the operator's registry is never read (as remote-sharded-gate `tipExecutor`).
 */
import { underTestRunner } from './pool-leases.mjs'
import { isLocalNodeDisabled } from './post-job-remote-offload.mts'

type Env = Readonly<Record<string, string | undefined>>

export type HostParked =
  | { readonly kind: 'open' }
  | { readonly kind: 'parked' }
  /** The registry could not be read: callers fail closed (no local run, no verdict). */
  | { readonly kind: 'unreadable'; readonly why: string }

/** The registry's own answer, whatever `KOVO_POOL_OFF` says. */
export function registryParked(env: Env): HostParked {
  try {
    return isLocalNodeDisabled(undefined, { ...env, KOVO_POOL_OFF: undefined })
      ? { kind: 'parked' }
      : { kind: 'open' }
  } catch (err) {
    return { kind: 'unreadable', why: err instanceof Error ? err.message : String(err) }
  }
}

/** `registryParked`, but open on a placed pool node, under the operator break-glass, and in a test without a registry. */
export function hostParked(env: Env): HostParked {
  if (env.KOVO_POOL_REMOTE === '1' || env.KOVO_ALLOW_LOCAL_HEAVY === '1') return { kind: 'open' }
  if (underTestRunner(env as NodeJS.ProcessEnv) && !env.KOVO_COMPUTE_POOL?.trim())
    return { kind: 'open' }
  return registryParked(env)
}
