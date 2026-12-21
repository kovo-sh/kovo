/**
 * Shrink-only freeze on `scripts/unwired-baseline.json` `ticketedAdditions` relative to the merge base.
 *
 * A branch may never self-park a new unwired export by appending a `{ key, owner, ticket, expires }` row: a
 * `ticketedAdditions` row whose `key` is absent from the base copy is admitted only when a commit in `base..head`
 * carries an `Allow-unwired-ticket: <ticket>` trailer naming that row's `ticket` (or, for manual human maintenance
 * only, check-unwired's `--allow-new-ticketed-addition`; the merge train and worker gate never pass it). Rows already
 * on base, and every prune, pass untouched.
 *
 * Consumers: check-unwired.ts (base-relative ratchet comparator) and merge-train-generated-reset.mts (a refused row is
 * never carried onto the base copy). Trailers parse with the one trailer grammar (git-commit-trailers.mts); a git
 * fault throws (`MergeInfraFault`), never reads as "no trailer".
 */
import { COMMIT_BODY_LOG_ARGS, parseCommitTrailerLog } from './git-commit-trailers.mts'
import { gitOut } from './merge-infra-git.mts'
import { MergeInfraFault } from './merge-train-thrown-fail.mts'

export const ALLOW_UNWIRED_TICKET_TRAILER = 'Allow-unwired-ticket'
export const TICKETED_ADDITIONS_FIELD = 'ticketedAdditions'

type Env = Record<string, string | undefined>

/** Every `Allow-unwired-ticket:` value in `base..head` commit bodies. Throws `MergeInfraFault` on a git fault or an unreadable log. */
export function allowedUnwiredTickets(
  repo: string,
  base: string,
  head: string,
  env: Env,
): ReadonlySet<string> {
  const out = gitOut(repo, ['log', ...COMMIT_BODY_LOG_ARGS, `${base}..${head}`], env)
  const commits = parseCommitTrailerLog(out, ALLOW_UNWIRED_TICKET_TRAILER)
  if (commits === null)
    throw new MergeInfraFault(
      'no_verdict',
      `unreadable git log ${base}..${head} (record without a commit sha)`,
    )
  return new Set(commits.flatMap(c => c.values).filter(v => v !== ''))
}

/** A row whose `ticket` the given trailer set authorizes. */
export function ticketAuthorized(
  row: { readonly ticket?: unknown },
  allowed: ReadonlySet<string>,
): boolean {
  return typeof row.ticket === 'string' && allowed.has(row.ticket.trim())
}

/**
 * One reason per candidate `ticketedAdditions` row new over base (`inBase(key)` false) whose ticket no
 * `Allow-unwired-ticket` trailer authorizes. `allowed` is read lazily, only when a new row exists.
 */
export function unauthorizedTicketedAdditions(
  candidate: readonly { readonly key: string; readonly ticket: string }[],
  inBase: (key: string) => boolean,
  allowed: () => ReadonlySet<string>,
): string[] {
  const added = candidate.filter(row => !inBase(row.key))
  if (added.length === 0) return []
  const ok = allowed()
  return added
    .filter(row => !ticketAuthorized(row, ok))
    .map(
      row =>
        `${TICKETED_ADDITIONS_FIELD} + ${row.key} (ticket ${row.ticket}: no '${ALLOW_UNWIRED_TICKET_TRAILER}: ` +
        `${row.ticket}' commit trailer; ticketedAdditions is shrink-only)`,
    )
}
