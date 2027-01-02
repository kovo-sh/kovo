/**
 * What a patch proposal can be, what can happen to it, and what follows. The verdict of its retest is part of every state.
 * `FindingsRepository` owns the stored state (`interlock/owner.ts`).
 */
import type { DynamicRetestVerdict, PatchProposalStatus } from '../../domain.ts'
import { type AnyOf, events, ignore, machine, oneOf, states, words } from '../interlock/machine.ts'
import { assertNever } from '../run-status.ts'

/** What a patch is while nobody has decided on it. */
const Undecided = words({ draft: 'Draft', withheld: 'Withheld: its retest did not prove the fix' })
/** What the checks of a patch can find. */
const Found = words({
  draft: Undecided.say('draft'),
  withheld: Undecided.say('withheld'),
  approved: 'Passed every check',
  rejected: 'Failed a check',
  export_blocked: 'Its diff contains credentials',
} satisfies Record<PatchProposalStatus, string>)
const Verdict = words({
  fixed: 'The attack no longer works',
  reproduced: 'The attack still works',
  inconclusive: 'The retest gave no clear answer',
  skipped: 'Not retested',
} satisfies Record<DynamicRetestVerdict, string>)
const undecided = oneOf(Undecided)
const found = oneOf(Found)
const verdict = oneOf(Verdict)

export const Patch = states('storage.patch.Patch', {
  Open: { undecided, verdict },
  /** By its checks or by the operator. */
  Approved: { undecided, verdict },
  Rejected: { undecided, verdict },
  /** Its diff holds placeholders for credentials, not the verified bytes. Only a new check ends this. */
  Blocked: { verdict },
})
export type Patch = AnyOf<typeof Patch>

export const OnPatch = events('storage.patch.OnPatch', {
  Check: { found, verdict },
  Approve: {},
  Reject: {},
  /** The operator takes the decision back, or only saves notes. */
  Reopen: {},
})
export type OnPatch = AnyOf<typeof OnPatch>

export const NoPatch = {
  Blocked: 'Patch proposal is export-blocked: its verified diff contains credential material.',
} as const
type NoPatch = (typeof NoPatch)[keyof typeof NoPatch]

const Check = (
  _: Patch,
  e: { readonly found: PatchProposalStatus; readonly verdict: DynamicRetestVerdict },
): Patch => {
  switch (e.found) {
    case 'draft':
    case 'withheld':
      return Patch.Open({ undecided: e.found, verdict: e.verdict })
    case 'approved':
      return Patch.Approved({ undecided: 'draft', verdict: e.verdict })
    case 'rejected':
      return Patch.Rejected({ undecided: 'draft', verdict: e.verdict })
    case 'export_blocked':
      return Patch.Blocked({ verdict: e.verdict })
    default:
      return assertNever(e.found, 'Unhandled result of the patch checks')
  }
}
type In = Parameters<typeof Patch.Open>[0]
const on = {
  Check,
  Approve: (s: In) => Patch.Approved(s),
  Reject: (s: In) => Patch.Rejected(s),
  Reopen: (s: In) => Patch.Open(s),
} as const

export const patch = machine<typeof Patch, typeof OnPatch, NoPatch>(Patch, OnPatch, {
  Open: { restarted: ignore, on },
  Approved: { restarted: ignore, on },
  Rejected: { restarted: ignore, on },
  Blocked: {
    restarted: ignore,
    on: { Check, Approve: NoPatch.Blocked, Reject: ignore, Reopen: ignore },
  },
})

// The columns of the patch's row
const statusOf = (s: Patch): PatchProposalStatus => {
  switch (s.kind) {
    case 'Open':
      return s.undecided
    case 'Approved':
      return 'approved'
    case 'Rejected':
      return 'rejected'
    case 'Blocked':
      return 'export_blocked'
    default:
      return assertNever(s, 'Unhandled patch state')
  }
}
export const savePatch = (s: Patch) =>
  [statusOf(s), s.kind === 'Blocked' ? 'draft' : s.undecided, s.verdict] as const
const KINDS: Readonly<Record<PatchProposalStatus, Patch['kind']>> = {
  draft: 'Open',
  withheld: 'Open',
  approved: 'Approved',
  rejected: 'Rejected',
  export_blocked: 'Blocked',
}
export const loadPatch = (row: Readonly<Record<string, unknown>>): unknown => ({
  kind: Reflect.get(KINDS, String(row['status'])),
  undecided: row['undecided_status'],
  verdict: row['dynamic_retest_verdict'],
  status: row['status'], // only for the message about a status we do not know
})
