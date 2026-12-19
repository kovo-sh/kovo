/**
 * Per-job dispatch env rule: every env variable a dispatcher sets for ONE job (session, resume tip, deadline,
 * display labels, logical stream, ...) is named `KOVO_JOB_*`. The job's own host processes (kovo-dispatch
 * worker-exec, dispatch-worker, the agy / codex runners) read them in-process; every worker child spawn drops the
 * whole prefix, so a nested `kovo-dispatch` run by the worker never inherits the outer job's facts.
 *
 * The prefix IS the registry: a new per-job variable is covered by its name, never by editing a strip list.
 */

export const JOB_ENV_PREFIX = 'KOVO_JOB_'

/** Env copy without any per-job dispatch variable (`KOVO_JOB_*`); every other variable passes through untouched. */
export function withoutJobEnv<V>(env: Readonly<Record<string, V>>): Record<string, V> {
  return Object.fromEntries(Object.entries(env).filter(([k]) => !k.startsWith(JOB_ENV_PREFIX)))
}
