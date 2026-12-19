/**
 * pool-run-tag: what a `KOVO_RUN_TAG`-scoped remote abort sweep (scripts/run-babysitter.mjs) needs from the pool:
 *   - `runTagEnv(env)`: the tag forwarded into every remote job environment (pool-scheduler remote-exec, pool-exec),
 *     so the remote sweep's `/proc/<pid>/environ` match finds and terminates the remote cells of the run;
 *   - `resolveSweepNodes(names, pool)`: `--nodes` entries (logical compute-pool node names, or a node's ssh host)
 *     mapped to the ssh hosts of the pool config; an entry that is not a pool node fails closed.
 *
 * Zero dependencies.
 */

import type { PoolNodeConfig } from './pool-registry.mts'

/** Babysitter run tag charset (also the remote sweep's exact `KOVO_RUN_TAG=<tag>` environ match). */
export const RUN_TAG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/

/** `{ KOVO_RUN_TAG }` when the caller runs under a babysitter tag, else `{}`; an invalid tag throws (fail closed). */
export function runTagEnv(env: Readonly<Record<string, string | undefined>>): {
  readonly KOVO_RUN_TAG?: string
} {
  const tag = env.KOVO_RUN_TAG
  if (tag === undefined || tag === '') return {}
  if (!RUN_TAG_RE.test(tag))
    throw new Error(`invalid KOVO_RUN_TAG ${JSON.stringify(tag)} (must match ${RUN_TAG_RE})`)
  return { KOVO_RUN_TAG: tag }
}

/**
 * `[{ node, host }]` ssh targets for `names` (`local` and the pool's local node are swept in-process, never over
 * ssh). `pool`: the loaded compute-pool config (`loadPoolConfig()`); unknown entries throw.
 */
export function resolveSweepNodes(
  names: readonly string[],
  pool: readonly PoolNodeConfig[],
): { readonly node: string; readonly host: string }[] {
  const targets: { readonly node: string; readonly host: string }[] = []
  for (const name of names) {
    if (name === 'local') continue
    const entry = pool.find(n => n.name === name) ?? pool.find(n => !n.local && n.host === name)
    if (!entry) {
      const known = pool.map(n => n.name).join(', ')
      throw new Error(
        `--nodes entry ${JSON.stringify(name)} is not a compute-pool node (pool: ${known})`,
      )
    }
    if (!entry.local && entry.host && !targets.some(t => t.node === entry.name))
      targets.push({ node: entry.name, host: entry.host })
  }
  return targets
}
