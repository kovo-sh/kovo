/**
 * Shrink-only freeze on `scripts/unwired-baseline.json` `ticketedAdditions` and `keepUnwired` relative to the merge base.
 *
 * A branch may never self-park a new unwired export by appending a `{ key, owner, ticket, expires }` row: a
 * `ticketedAdditions` row whose `key` is absent from the base copy is admitted only when a commit in `base..head`
 * carries an `Allow-unwired-ticket: <ticket>` trailer naming that row's `ticket` (or, for manual human maintenance
 * only, check-unwired's `--allow-new-ticketed-addition`; the merge train and worker gate never pass it). A base row
 * the branch WIDENS (a later `expires`, or a swapped `ticket`) is a new admission too and needs the same trailer.
 * `keepUnwired` rows are shrink-only on the same terms: a key new over base needs a trailer naming its `ticket`.
 * Rows unchanged from base (or narrowed), and every prune, pass untouched.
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
export const KEEP_UNWIRED_FIELD = 'keepUnwired'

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

/** The base copy of a `ticketedAdditions` row (resolved by key, ledger aliases included). */
export type BaseTicketedRow = { readonly ticket: string; readonly expires: string }

/** Why a candidate row admits more than its base copy (`null` = unchanged or narrowed). */
function widening(
  row: { readonly ticket: string; readonly expires: string },
  base: BaseTicketedRow | undefined,
): string | null {
  if (base === undefined) return 'new'
  if (row.ticket.trim() !== base.ticket.trim()) return `ticket ${base.ticket} -> ${row.ticket}`
  if (row.expires > base.expires) return `expires ${base.expires} -> ${row.expires}`
  return null
}

/**
 * One reason per candidate `ticketedAdditions` row that is new over base or widens its base copy (`baseRow(key)`)
 * and whose ticket no `Allow-unwired-ticket` trailer authorizes. `allowed` is read lazily, only when such a row exists.
 */
export function unauthorizedTicketedAdditions(
  candidate: readonly { readonly key: string; readonly ticket: string; readonly expires: string }[],
  baseRow: (key: string) => BaseTicketedRow | undefined,
  allowed: () => ReadonlySet<string>,
): string[] {
  const raised = candidate.flatMap(row => {
    const why = widening(row, baseRow(row.key))
    return why === null ? [] : [{ row, why }]
  })
  if (raised.length === 0) return []
  const ok = allowed()
  return raised
    .filter(({ row }) => !ticketAuthorized(row, ok))
    .map(
      ({ row, why }) =>
        `${TICKETED_ADDITIONS_FIELD} + ${row.key} (${why === 'new' ? '' : `widened ${why}; `}ticket ${row.ticket}: ` +
        `no '${ALLOW_UNWIRED_TICKET_TRAILER}: ${row.ticket}' commit trailer; ticketedAdditions is shrink-only)`,
    )
}

/**
 * One reason per candidate `keepUnwired` row new over base (`inBase(key)` false) whose ticket no
 * `Allow-unwired-ticket` trailer authorizes: a branch never self-parks an unwired export as keep-unwired.
 */
export function unauthorizedKeepUnwiredAdditions(
  candidate: readonly { readonly key: string; readonly ticket?: string }[],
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
        `${KEEP_UNWIRED_FIELD} + ${row.key} (ticket ${row.ticket ?? '(none)'}: no '${ALLOW_UNWIRED_TICKET_TRAILER}: ` +
        `${row.ticket ?? '<ticket>'}' commit trailer; keepUnwired is shrink-only)`,
    )
}
