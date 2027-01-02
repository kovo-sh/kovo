/**
 * The `N failure(s) [causes: ...]` head of a `SwarmRunFailedError` message: its one writer and its one reader.
 * A leaf module: the recorded-run reports read the head without loading the swarm worker loop.
 */

/** The head naming `count` failures and their code-shaped `Name[:code]` cause tokens. */
export const failureCausesHead = (count: number, codes: readonly string[]): string =>
  `${count} failure(s) [causes: ${codes.join(' ')}]`

const CAUSE_CODES_RE = / \d+ failure\(s\) \[causes: ([^\]\n]*)\]/

/** The `Name[:code]` cause tokens a `SwarmRunFailedError` message heads with (`[]` for any other message). */
export function failureCauseCodesOf(message: string): readonly string[] {
  const codes = CAUSE_CODES_RE.exec(message)?.[1]
  return codes === undefined ? [] : codes.split(' ').filter(t => t.length > 0)
}
