/**
 * Red-revert fast-forward split: which first-parent commits a fast-forward landing actually landed.
 *
 * A fast-forward landing (merge-batch `buildTip` moves the tip onto a branch head that already contains the base)
 * lands every first-parent commit between the base it was composed on and its ticket head. Ticketless first-parent
 * commits before it (a direct push, e.g. a ci-auto-heal landing) look the same on main's first-parent line, so commit
 * shape cannot separate them from the ticket's own commits. The host fact that does is `<base>`'s reflog: the train's
 * CAS fast-forward (merge-batch-landing.mts `fastForward`: `update-ref <base> <tip> <old>`, or `merge --ff-only` in the
 * base worktree) records `<old> <tip>`, i.e. where `<base>` stood right before this landing. Commits up to that old
 * value were already on `<base>` (direct steps); only the commits after it are the ticket's. No entry, two different
 * old values, or an old value that is not a boundary of the landing's own range (a coarse sync moved `<base>` across
 * other landings / direct commits in one jump) cannot be separated: `unmapped`, never a guess.
 */

const SHA_RE = /^[0-9a-f]{40}$/

/** A step already mapped before the fast-forward landing: its post commit + recorded landing tip (null: direct,
 *  undefined: a landing without a tip record, which never matches). */
export interface PriorStep {
  readonly post: string
  readonly tip: string | null | undefined
}

export type FastForwardSplit =
  /** `direct`: pending commits that were on `<base>` before the landing; `own`: the ticket's own commits. */
  | { readonly kind: 'split'; readonly direct: readonly string[]; readonly own: readonly string[] }
  | { readonly kind: 'unmapped'; readonly detail: string }

/** Old values of every reflog entry (`<old> <new> <ident>\t<msg>` lines) that moved the ref to `tip`. */
function oldValuesMovingTo(reflog: string, tip: string): Set<string> {
  const olds = new Set<string>()
  for (const line of reflog.split('\n')) {
    const [prev, next] = line.split(' ', 2)
    if (next === tip && prev !== undefined && SHA_RE.test(prev)) olds.add(prev)
  }
  return olds
}

/**
 * Split the ticketless first-parent commits `pending` (oldest first, after `pre`) that precede a fast-forward landing
 * whose recorded landing tip is `tip`. `reflog` is `<base>`'s raw reflog (null: none kept), `prior` the steps mapped
 * so far (oldest first), `green` the bisect's green bound.
 */
export function splitFastForwardPending(o: {
  readonly reflog: string | null
  readonly base: string
  readonly tip: string
  readonly green: string
  readonly pre: string
  readonly pending: readonly string[]
  readonly prior: readonly PriorStep[]
}): FastForwardSplit {
  const s = (sha: string) => sha.slice(0, 8)
  if (o.reflog === null)
    return {
      kind: 'unmapped',
      detail: `${o.base} keeps no reflog: its base before ${s(o.tip)} is unknown`,
    }
  const olds = [...oldValuesMovingTo(o.reflog, o.tip)]
  if (olds.length !== 1)
    return {
      kind: 'unmapped',
      detail: olds.length
        ? `${o.base}'s reflog moved it to ${s(o.tip)} from ${olds.map(s).join(' and ')}`
        : `${o.base}'s reflog never moved it to ${s(o.tip)}: its base before the landing is unknown`,
    }
  const old = olds[0] as string
  const at = o.pending.indexOf(old)
  if (at >= 0)
    return { kind: 'split', direct: o.pending.slice(0, at + 1), own: o.pending.slice(at + 1) }
  if (old === o.pre) return { kind: 'split', direct: [], own: o.pending }
  // The base sits before `pre`: only an earlier landing of this same tip (one batch) may lie between them.
  const k = o.prior.findIndex(p => p.post === old)
  const between = o.prior.slice(k + 1)
  if ((k >= 0 || old === o.green) && between.every(p => p.tip === o.tip))
    return { kind: 'split', direct: [], own: o.pending }
  return {
    kind: 'unmapped',
    detail:
      `${o.base} stood at ${s(old)} before ${s(o.tip)}, which is no boundary of the landing's own range: ` +
      'a direct commit cannot be separated from its commits',
  }
}
