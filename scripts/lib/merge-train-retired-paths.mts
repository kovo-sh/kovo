/**
 * Conflicts on `RETIRED_GENERATED_PATHS` (merge-train-regen-registry.mts): the retired-file rule of the ONE train
 * conflict resolver (merge-train-manifest-conflict.mts `resolveManifestConflict`). Nothing reads such a file any more, so
 * main's side (ours: the base the branch merges onto) always wins: its copy while it still has the file, the deletion
 * once it does not. A branch that edited the file therefore never conflicts on it.
 */
import { gitOut, gitStepFault, trainGit } from './merge-infra-git.mts'
import type { FaultOutcome } from './merge-infra-verdict.mts'

type Env = Record<string, string | undefined>

/**
 * Stage main's side of every conflicted retired path in the in-progress merge in `wt`, logging `RETIRED_PATH_KEPT
 * path=<p>` (main's copy) or `RETIRED_PATH_DELETED path=<p>` per file. Null on success, else why it stopped (the caller
 * resets the merge). Throws on a faulted listing.
 */
export function resolveRetiredPaths(
  wt: string,
  paths: readonly string[],
  env: Env,
): FaultOutcome | null {
  for (const path of paths) {
    // `<mode> <oid> <stage>\t<path>`: stage 2 = ours, 3 = theirs
    const entries = gitOut(wt, ['ls-files', '-u', '-z', '--', path], env).split('\0')
    const stages = new Set(entries.filter(Boolean).map(e => e.split('\t')[0]!.split(' ')[2]))
    const kept = stages.has('2')
    const steps = kept
      ? [
          ['checkout', '--ours', '--', path],
          ['add', '--', path],
        ]
      : [['rm', '-q', '-f', '--', path]]
    for (const args of steps) {
      const fault = gitStepFault(trainGit(wt, args, env), `${path}: git ${args[0]}`)
      if (fault) return fault
    }
    process.stderr.write(`RETIRED_PATH_${kept ? 'KEPT' : 'DELETED'} path=${path}\n`)
  }
  return null
}
