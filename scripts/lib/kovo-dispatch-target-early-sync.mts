/**
 * Early target sync: right after a job lands on an integration branch, merge main in when a main landing since the last
 * sync touched a file the branch changed too, instead of leaving that conflict to grow until the next sync that some
 * job needs. Landings on main run in the merge train's own process, which knows no live targets, so the trigger is the
 * target's own landing (a DAG wave settling), before the landed row releases its dependents.
 *
 *   - No overlap (`overlappingUpstreamFiles`): nothing runs; an unrelated main landing never costs a merge or a resolver.
 *   - `--no-target-sync` never syncs early. A resolver job runs under that flag, so it never starts a second one.
 *   - A failed early sync holds the ref for the rest of the run: the landed job stays green, the next sync a job needs
 *     decides, and later landings do not each pay for another resolver.
 */
import {
  bothSidesChanged,
  type Git,
  NO_TARGET_SYNC_FLAG,
  pendingUpstreams,
} from './kovo-dispatch-target-branch.mts'
import { splitTrainOwned } from './merge-train-owned-paths.mts'

type Overlap =
  | { readonly kind: 'files'; readonly files: readonly string[] }
  | { readonly kind: 'unreadable' }

/** Files changed by both `ref` and the main landings it lacks, minus the generated JSONs a sync always waives. */
function overlappingUpstreamFiles(git: Git, repoRoot: string, ref: string): Overlap {
  const files = new Set<string>()
  for (const u of pendingUpstreams(git, repoRoot, `refs/heads/${ref}`)) {
    const both = bothSidesChanged(repoRoot, ref, u.sha)
    if (!both) return { kind: 'unreadable' }
    for (const f of splitTrainOwned(both).others) files.add(f)
  }
  return { kind: 'files', files: [...files].sort() }
}

export interface EarlySyncOpts {
  readonly targetBranch: string | null
  readonly noTargetSync?: boolean
}

/** The run-scoped early sync over the host's one target primitive (`ensure`: sync, and resolve a conflict). */
export function createEarlyTargetSync<O extends EarlySyncOpts>(deps: {
  readonly git: Git
  readonly repoRoot: string
  readonly ensure: (opts: O) => Promise<{ readonly ok: boolean }>
  readonly say: (line: string) => void
}): (opts: O) => Promise<void> {
  const { git, repoRoot, ensure, say } = deps
  const held = new Set<string>()
  return async opts => {
    const ref = opts.targetBranch
    if (ref === null || opts.noTargetSync || held.has(ref)) return
    const overlap = overlappingUpstreamFiles(git, repoRoot, ref)
    switch (overlap.kind) {
      case 'unreadable':
        say(`[kovo-dispatch] TARGET_EARLY_SYNC_SKIPPED target=${ref} reason=git-diff-failed`)
        return
      case 'files': {
        if (!overlap.files.length) return
        say(`[kovo-dispatch] TARGET_EARLY_SYNC target=${ref} files=${overlap.files.join(',')}`)
        if ((await ensure(opts)).ok) return
        held.add(ref)
        say(
          `[kovo-dispatch] TARGET_EARLY_SYNC_HELD target=${ref} (no more early syncs this run; the next job that ` +
            `needs ${ref} syncs it again unless ${NO_TARGET_SYNC_FLAG})`,
        )
        return
      }
      default: {
        const never: never = overlap
        throw new Error(`unknown overlap ${JSON.stringify(never)}`)
      }
    }
  }
}
