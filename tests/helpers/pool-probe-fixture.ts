/**
 * Fixed pool probes for real-process tests: the value of `KOVO_POOL_PROBE_FIXTURE` (scripts/pool-scheduler.mjs
 * header), so a spawned scheduler never probes the runner host (load, /proc, PATH `claude`, orphan reap) and never
 * needs an ssh shim probe branch. Lines are remote probe lines (`parseRemoteProbe`):
 * `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker hasKvm heavy`.
 */

/** A 100%-idle 64-core / 256 GiB node with claude, docker and kvm. */
export const IDLE_PROBE = '0.00 0.00 64 268435456 268435456 1 1 1 0'
/** A healthy 16-core host at half load: admissible, but an idle remote outranks it. */
export const HALF_LOADED_PROBE = '8.00 8.00 16 33554432 16777216 1 1 0 0'
/** Load 60 on 64 cores, past the 15% reserve: pool-headroom saturates it (`pool_saturated`). */
export const SATURATED_PROBE = '60.00 60.00 64 268435456 268435456 1 1 1 0'

/** `KOVO_POOL_PROBE_FIXTURE` for node name -> probe line; `null` = an offline (unreachable) node. */
export const probeFixture = (lines: Readonly<Record<string, string | null>>): string =>
  JSON.stringify(lines)
