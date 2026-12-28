/**
 * The one question a no-group acquittal still owes: a reviewer that acquits because the application shows records assigned
 * to no group must have read the other access helpers of the file that states the rule, since one of them may withhold the
 * records of higher-ranked owners. The reviewer states the outcome itself (`unassignedRecordRule`); the host only checks
 * that its citations cover that file, and asks ONCE when they do not (`verdict-submissions.ts`). It never convicts: an
 * acquittal repeated after the question stands.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { RepoRelativePath } from '../../core/path/repo-relative-path.ts'
import type { DefenseAttorneyReply } from './reviewer-reply.ts'
import {
  liveLinesAt,
  verifyCitedSpans,
  type PinnedRepo,
  type SourceLiveness,
} from './span-attestor.ts'
import { SUBMIT_VERDICT_TOOL_NAME } from './submit-verdict.ts'

/** The executable lines no citation covers, as `start-end` ranges (blank and comment lines never split one). */
function uncitedRangesOf(live: readonly boolean[], cited: ReadonlySet<number>): readonly string[] {
  const ranges: [number, number][] = []
  let isOpen = false
  for (const [i, isLive] of live.entries()) {
    const line = i + 1
    if (cited.has(line)) isOpen = false
    else if (isLive) {
      const last = ranges.at(-1)
      if (isOpen && last !== undefined) last[1] = line
      else ranges.push([line, line])
      isOpen = true
    }
  }
  return ranges.map(([start, end]) => (start === end ? `${start}` : `${start}-${end}`))
}

/** Per cited file, the executable lines the reply leaves uncited. */
function uncitedByFileOf(
  { citations }: DefenseAttorneyReply,
  source: { readonly repo: PinnedRepo; readonly liveness: SourceLiveness },
): ReadonlyMap<string, readonly string[]> {
  const cited = new Map<RepoRelativePath, Set<number>>()
  for (const check of verifyCitedSpans(source.liveness, source.repo, citations)) {
    if (check.kind === 'rejected') continue
    const { path, startLine, endLine } = check.span
    const lines = cited.get(path) ?? new Set<number>()
    for (let line = startLine; line <= endLine; line++) lines.add(line)
    cited.set(path, lines)
  }
  return new Map(
    [...cited].map(([path, lines]) => [
      path,
      uncitedRangesOf(liveLinesAt(source.liveness, source.repo, path), lines),
    ]),
  )
}

const ASKED_ONCE =
  `Call ${SUBMIT_VERDICT_TOOL_NAME} again with the label the source supports. This is asked once: your next valid ` +
  'verdict is final.'

/** The question an acquittal under the unassigned-record rule is asked once; `null`: it owes none. */
export function unassignedRecordQuestionOf(
  reply: DefenseAttorneyReply,
  source: { readonly repo: PinnedRepo; readonly liveness: SourceLiveness },
): string | null {
  if (reply.label !== 'INTENTIONALLY_OPEN_OR_UNSPECIFIED') return null
  const head = `${SUBMIT_VERDICT_TOOL_NAME} held (unassigned_record_rule):`
  switch (reply.unassignedRecordRule) {
    case 'unstated':
    case 'not_relied_on':
      return null
    case 'relied_on_sibling_restricts':
      return [
        `${head} you acquit under the rule that unassigned records are visible, and state that another access helper of ` +
          'that file withholds the records of higher-ranked owners from this actor class.',
        'Check which owner this record had before the exchange. If that helper withholds the records of such an owner, the ' +
          'unassigned branch is no grant for this one; if it does not, the acquittal stands.',
        ASKED_ONCE,
      ].join('\n')
    case 'relied_on_no_sibling_restricts': {
      const files = [...uncitedByFileOf(reply, source)]
      // One file cited whole is the policy file with every helper addressed; the handler beside it need not be.
      if (files.some(([, ranges]) => ranges.length === 0)) return null
      return [
        `${head} you acquit under the rule that unassigned records are visible, and state that no other access helper of ` +
          'the file that states it withholds the records of higher-ranked owners. ' +
          (files.length === 0
            ? 'No citation of yours resolves to that file.'
            : 'Your citations leave these executable lines out:'),
        ...files.map(([path, ranges]) => `  ${path}: ${ranges.join(', ')}`),
        'Read the other access helpers of the policy file for the same owner or entity, answer unassignedRecordRule from ' +
          'them, and cite the lines that show it. When none restricts that class, the acquittal stands.',
        ASKED_ONCE,
      ].join('\n')
    }
    default:
      return assertNever(reply.unassignedRecordRule, 'UnassignedRecordRule')
  }
}
