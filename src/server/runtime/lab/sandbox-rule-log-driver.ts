/**
 * SANDBOX-RULE `--log-driver` (`layer: runtime`). An engine logs a container's output unless told not to, and rootless
 * Podman's default is the system journal: whatever a container prints (a volume streamed as `tar`, the rows of a query)
 * would stay on the host after the run. So every `run` and `create` names its driver, and no builder can forget it:
 *   - {@link UNLOGGED}: a container whose output only its attached CLI, or nobody, reads;
 *   - {@link LOGGED}: a container whose log Kovo reads on purpose (a target, a clone of its servers).
 */

/** The engine keeps no copy of the output; an attached CLI still streams it. */
export const UNLOGGED: readonly string[] = ['--log-driver', 'none']
/** A log file the engine removes with its container (Podman takes the name for its own `k8s-file`). */
export const LOGGED: readonly string[] = ['--log-driver', 'json-file']

/** Why `value` is no admitted driver, or `null`. A relay forwards traffic: it is never logged. */
export function checkLogDriver(value: string, role: 'lab' | 'relay' | 'worker'): string | null {
  if (role === 'relay')
    return value === 'none' ? null : 'relay containers require --log-driver none'
  return ['none', 'json-file', 'local'].includes(value)
    ? null
    : `log driver "${value}" is not allowlisted`
}
