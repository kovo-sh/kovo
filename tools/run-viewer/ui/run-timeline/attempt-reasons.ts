/** Why a rejected proof attempt was dropped, and what its reject code means, in plain words. */
import type {
  DropReason,
  LeadRejectClass,
  TimelineStepPage,
} from '../../../../src/actions/run-timeline.ts'

export type Attempt = Extract<
  Extract<
    NonNullable<Extract<TimelineStepPage, { about: unknown }>['detail']>,
    { kind: 'attempts_checked' }
  >['decisions'],
  { kind: 'decided' }
>['attempts'][number]

/** A new drop reason does not compile until it has its sentence here. */
const DROP_SENTENCES: Record<DropReason, string> = {
  probe_operation_unbound: 'The test request could not be matched to an operation of the app',
  probe_not_live_2xx: 'The test request never got a successful answer',
  probe_anonymous_on_access_control: 'The test request was sent without signing in, so it says nothing about access',
  reject_class_not_admissible: 'This kind of rejection is never reviewed',
  reject_code_unregistered: 'Kovo does not know this reject code',
  operation_already_confirmed: 'The flaw was already confirmed',
  operation_kernel_refuted: 'Another attempt showed that the app is safe here',
  operation_anon_2xx: 'Anyone can read this without signing in, so it is public',
  duplicate_operation: 'Another attempt on the same operation was already kept',
}

/** By the class the reject-code registry gives a code: the codes themselves are listed there alone. */
const REJECT_SENTENCES: Record<LeadRejectClass, string> = {
  refuted: 'The evidence showed safe behaviour',
  inconclusive: 'The evidence was not enough to judge the claim',
  integrity: 'The script or its evidence was not sound',
  glue: 'Kovo could not run the check',
  flash_suppliable: 'The proof left out a control the agent could have added',
  premise_gap: 'Nothing verified which role should have access',
  unseedable_custody: 'Kovo could not set up data owned by another user',
  safety_blocked_destructive: 'Kovo held the request back because it could do damage',
  taxonomy_unclassified: 'No check covers this kind of flaw',
  structural_block: 'The app gives no answer that this check could use as proof',
  control_gap: 'The effect was recorded, but a control was missing',
}

/** Null for a reason this page does not know: a newer Kovo recorded it. */
export const dropSentence = (reason: string): string | null =>
  Object.hasOwn(DROP_SENTENCES, reason) ? DROP_SENTENCES[reason as DropReason] : null

export const rejectSentence = (known: LeadRejectClass | undefined): string | null =>
  known === undefined ? null : REJECT_SENTENCES[known]

export const EVERY = 'every'

/** The group an attempt is in: its drop reason, or how it was kept. */
export const groupOf = (attempt: Attempt): string =>
  attempt.disposition === 'dropped' ? `dropped:${attempt.dropReason}` : attempt.disposition

/** What the table can be narrowed to: everything, then what was kept, then each drop reason, the most common first. */
export function attemptGroups(
  attempts: readonly Attempt[],
): { readonly key: string; readonly label: string; readonly count: number }[] {
  const groups = [...Map.groupBy(attempts, groupOf)].map(([key, own]) => {
    const [first] = own
    const label =
      first?.disposition === 'dropped'
        ? `Dropped: ${dropSentence(first.dropReason) ?? first.dropReason}`
        : first?.disposition === 'kept'
          ? 'Kept'
          : 'Alternates'
    return { key, label, count: own.length, isDrop: first?.disposition === 'dropped' }
  })
  groups.sort((a, b) => Number(a.isDrop) - Number(b.isDrop) || b.count - a.count)
  return [
    { key: EVERY, label: 'Every attempt', count: attempts.length },
    ...groups.map(({ key, label, count }) => ({ key, label, count })),
  ]
}
