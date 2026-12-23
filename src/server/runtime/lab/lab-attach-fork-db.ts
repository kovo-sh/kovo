/**
 * How one attach fork reaches its own copy of the live SQLite DB (`layer: runtime`): where the forked file lives and the
 * env the fork launches with. One decision for a checked-out fork and for the `S_0` survey, which asks it about a fork
 * file that does not exist yet (`s0ForkDbPairs`), so a target attested forkable is one every checkout can rewrite.
 */
import { liveDirOf } from './lab-attach-fork-launch.ts'
import type { AttachForkTemplate } from './lab-attach-fork-launch.ts'
import {
  ATTACH_SQLITE_FORK_MOUNT,
  attachDbPlacement,
  attachSqliteForkFile,
} from './lab-attach-sqlite-stage.ts'
import type { AttachDbPlacement } from './lab-attach-sqlite-stage.ts'
import { rewriteForkDbEnv } from './lab-fork-db-env.ts'
import type { LabForkDbEnvRewrite, LabForkDbPair } from './lab-fork-db-env.ts'
import type { LabPrimaryData } from './lab-runner-base.ts'

export function planAttachForkDb(
  started: { readonly template: AttachForkTemplate; readonly primaryData: LabPrimaryData },
  pairs: readonly [LabForkDbPair, ...LabForkDbPair[]],
  stateDir: string,
  forkId: string,
): { readonly placement: AttachDbPlacement; readonly rewrite: LabForkDbEnvRewrite } {
  const { template, primaryData } = started
  const placement = attachDbPlacement(started, pairs, stateDir, forkId)
  const [head] = pairs
  const { env, primaryContainer } = template
  const base = { env, extraEnv: {}, primaryContainer }
  if (placement.kind === 'host_staged' && head.fork.engine === 'sqlite') {
    const fork = { ...head.fork, file: attachSqliteForkFile(head.fork.file) }
    const rewrite = rewriteForkDbEnv({
      ...base,
      pairs: [{ live: head.live, fork }],
      primaryData: {
        kind: 'host_staged',
        mountDir: ATTACH_SQLITE_FORK_MOUNT,
        liveDir: liveDirOf(template, head.live),
      },
    })
    return { placement, rewrite }
  }
  const data =
    primaryData.kind === 'volume'
      ? ({ kind: 'volume_clone', volume: primaryData } as const)
      : primaryData
  return { placement, rewrite: rewriteForkDbEnv({ ...base, pairs, primaryData: data }) }
}
