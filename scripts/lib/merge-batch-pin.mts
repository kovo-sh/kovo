/**
 * merge-batch's ONE branch -> head resolution (merge-batch.mjs step 1), pinned or not. A pin (`pins[branch]`: the
 * queue consumer's claimed SHA in-process, or the CLI's `--pin <branch>=<sha>` for the lock-waiving red lanes) makes a
 * branch that moved after its claim still resolve to the claimed SHA, so a push between the claim check and the
 * child's resolve never lands an unclaimed head. A pinned SHA that is no longer on the branch (force-pushed away, or
 * the branch deleted) fails closed: `off_branch` names the head the branch now has, and nothing of it is gated.
 */

import { assertNever } from './merge-infra-verdict.mts'

type ResolvedHead =
  | { readonly kind: 'resolved'; readonly sha: string }
  | { readonly kind: 'missing' }
  /** The pinned SHA is not on the branch (`head`: the branch's current head, '' when the branch is gone). */
  | { readonly kind: 'off_branch'; readonly pin: string; readonly head: string }
  /** git named no verdict on whether the pinned SHA is on the branch. */
  | { readonly kind: 'fault'; readonly detail: string }

interface PinGit {
  /** `ref`'s commit, '' when it does not resolve. */
  readonly revParse: (ref: string) => string
  /** `git merge-base --is-ancestor a b`: true / false, null when git named no verdict. */
  readonly ancestry: (a: string, b: string) => boolean | null
}

/** Resolve `branch` to the head merge-batch gates: `pin` when given (and still on the branch), else its tip. */
function resolveBranchHead(
  io: PinGit,
  branch: string,
  pin: string | undefined,
): ResolvedHead {
  if (pin === undefined) {
    const sha = io.revParse(branch)
    return sha ? { kind: 'resolved', sha } : { kind: 'missing' }
  }
  const sha = io.revParse(pin)
  if (!sha) return { kind: 'missing' }
  const head = io.revParse(branch)
  if (!head) return { kind: 'off_branch', pin: sha, head: '' }
  const on = io.ancestry(sha, head)
  if (on === null)
    return { kind: 'fault', detail: `is-ancestor ${sha} ${branch} named no verdict` }
  return on ? { kind: 'resolved', sha } : { kind: 'off_branch', pin: sha, head }
}

/** One batch member's merge-batch row (`status`, `sha`, `note`); merge-batch's own `set` / `fault` row writers. */
interface MemberRows {
  readonly set: (name: string, status: 'MISSING' | 'NOOP', sha: string, note: string) => void
  readonly fault: (
    group: ReadonlyArray<{ readonly name: string; readonly sha: string }>,
    site: 'claim_reread',
    fault: 'setup',
    detail: string,
  ) => void
}

/**
 * merge-batch step 1: every named branch resolved (pinned: exactly the claimed SHA, or fail closed) into a row
 * (MISSING / NOOP / an infra fault) or a pending member to gate on `base`.
 */
export function resolvePending(
  names: readonly string[],
  pins: Readonly<Record<string, string>>,
  base: { readonly ref: string; readonly sha: string },
  io: PinGit & MemberRows,
): Array<{ readonly name: string; readonly sha: string }> {
  const pending: Array<{ readonly name: string; readonly sha: string }> = []
  for (const name of names) {
    const h = resolveBranchHead(io, name, Object.hasOwn(pins, name) ? pins[name] : undefined)
    switch (h.kind) {
      case 'missing':
        io.set(name, 'MISSING', '', 'branch does not resolve')
        break
      case 'off_branch': {
        const note = `pinned ${h.pin.slice(0, 8)} is not on ${name} (head ${h.head.slice(0, 8) || '-'}); not gated`
        io.set(name, 'MISSING', h.head, note)
        break
      }
      case 'fault':
        io.fault([{ name, sha: '' }], 'claim_reread', 'setup', h.detail)
        break
      case 'resolved':
        if (io.ancestry(h.sha, base.sha) === true) io.set(name, 'NOOP', h.sha, `already in ${base.ref}`)
        else pending.push({ name, sha: h.sha })
        break
      default:
        return assertNever(h)
    }
  }
  return pending
}

/** `--pin <branch>=<sha>` (the SHA is a full 40-hex commit id; a branch name may itself contain `=`). */
export function parsePinArg(value: string): readonly [string, string] {
  const at = value.lastIndexOf('=')
  const branch = at > 0 ? value.slice(0, at) : ''
  const sha = at > 0 ? value.slice(at + 1) : ''
  if (!branch || !/^[0-9a-f]{40}$/.test(sha))
    throw new Error(`invalid --pin '${value}' (expected <branch>=<40-hex sha>)`)
  return [branch, sha]
}

/**
 * The settle-side half of the pin: a merge-batch row names the head it resolved in `sha`, except a landing row
 * (MERGED / WOULD_MERGE), whose `sha` is the landing tip. A head-naming row whose `sha` is not the claimed SHA
 * describes another head, so it never settles the claim as landed: the mismatch detail (null: the row names the
 * claim, or no head at all).
 */
export function rowHeadMismatch(
  claimSha: string,
  row: { readonly status: string; readonly sha?: unknown },
): string | null {
  if (row.status === 'MERGED' || row.status === 'WOULD_MERGE') return null
  const sha = typeof row.sha === 'string' ? row.sha : ''
  if (!sha || sha === claimSha) return null
  return `HEAD_MISMATCH: merge-batch resolved ${sha.slice(0, 12)}, not the claimed ${claimSha.slice(0, 12)}`
}
