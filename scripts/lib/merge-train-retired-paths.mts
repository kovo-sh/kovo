/**
 * Modify/delete conflicts on `RETIRED_GENERATED_PATHS` (merge-train-regen-registry.mts): the retired-file rule of the
 * ONE train conflict resolver (merge-train-manifest-conflict.mts `resolveManifestConflict`). A branch forked before a
 * generated file was deleted may still carry an edit of it; the deletion wins, whichever side made it. A conflict where
 * both sides still hold the file (a target that has not taken the deletion) is refused: it stays a conflict.
 */
import { gitOut, gitStepFault, trainGit } from './merge-infra-git.mts'
import type { FaultOutcome } from './merge-infra-verdict.mts'

type Env = Record<string, string | undefined>

/**
 * Stage the deletion of every conflicted retired path in the in-progress merge in `wt`, logging `RETIRED_PATH_DELETED
 * path=<p>` per file. Null on success, else why it stopped (the caller resets the merge). Throws on a faulted listing.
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
    if (stages.has('2') && stages.has('3'))
      return { kind: 'violation', note: `${path}: retired, but neither side deleted it` }
    const removed = trainGit(wt, ['rm', '-q', '-f', '--', path], env)
    const fault = gitStepFault(removed, `${path}: git rm`)
    if (fault) return fault
    process.stderr.write(`RETIRED_PATH_DELETED path=${path}\n`)
  }
  return null
}
