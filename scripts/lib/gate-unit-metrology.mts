/**
 * Harness metrology through the gate unit tracer's pre-patch handles (`gate-unit-cache-tracer-hooks.mts` `captureRaw`)
 * when it is installed: a runner's or shared test helper's own measurement of the process it runs in
 * (`/proc/self/stat` CPU ticks, `getconf CLK_TCK`) is never a unit input or taint. Only the named harness helpers
 * measure through it (the warm runner driver, the isolated CPU preload, `tests/helpers/cpu-time.ts`,
 * `tests/helpers/shard-cpu-budget.ts`): a test that itself reads `/proc` or spawns `getconf` / `flock` / `uname`
 * stays traced (`outside_tree` / `untraced_child`). Resolved per call, so a module loaded before the tracer
 * installs still measures through the raw handles once it has.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'

export interface Metrology {
  readonly existsSync: typeof existsSync
  readonly readFileSync: typeof readFileSync
  readonly execFileSync: typeof execFileSync
}

const RAW_HANDLES = Symbol.for('kovo.gate-unit-trace.raw')

export function metrology(): Metrology {
  return (
    (Reflect.get(globalThis, RAW_HANDLES) as Metrology | undefined) ?? {
      existsSync,
      readFileSync,
      execFileSync,
    }
  )
}
