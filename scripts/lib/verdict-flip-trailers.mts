/**
 * The cases that the `Verdict-flip:` trailers of a range of commits name: the one reader for the flip gate
 * (`scripts/check-verdict-flip.ts`) and for the pre-enqueue Proof-GT replay. A module of its own, so that the replay
 * does not depend on the whole gate.
 */
import { gateGitRead } from './gate-git.mts'
import { COMMIT_BODY_LOG_ARGS, parseCommitTrailerLog } from './git-commit-trailers.mts'

/** A `Verdict-flip:` trailer VALUE: `<case>[,<case>...] <reason>` (the key is read by the one trailer grammar). */
const VERDICT_FLIP_VALUE_RE = /^(\S{2,})[ \t]+(\S.{5,})$/

/**
 * Every case id named by a `Verdict-flip:` git trailer over `range` (comma-separated lists split), read with the one
 * trailer grammar (`git-commit-trailers.mts`): subject lines, indented lines and body prose never authorize, and every
 * trailer paragraph counts (not only git's last one). An unreadable log names no case (fail closed: unauthorized).
 */
export function verdictFlipCaseIds(rootDir: string, range: string): Set<string> {
  const ids = new Set<string>()
  const commits = parseCommitTrailerLog(
    gateGitRead(rootDir, ['log', ...COMMIT_BODY_LOG_ARGS, range]),
    'Verdict-flip',
  )
  for (const value of (commits ?? []).flatMap(c => c.values)) {
    const m = VERDICT_FLIP_VALUE_RE.exec(value)
    if (m) for (const id of m[1]!.split(',')) if (id) ids.add(id)
  }
  return ids
}
