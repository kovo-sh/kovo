/**
 * Who belongs to which organisation when a run starts (`layer: runtime`): one host fact per run, read from the app's own
 * membership rows after seeding. It never comes from a model claim or a request header, and it holds no credential.
 *
 * `complete` lists every account of the run with every organisation its rows place it in. Anything the host did not set
 * up, did not read, or cannot read one way only is `incomplete`, with the first reason found. A grant made during the
 * run is not in here: the check of recorded requests owns those.
 */
import { z } from 'zod'

export const accountStandingGaps = [
  /** The run has an account its operator supplied: nobody read where it belongs. */
  'account_from_operator',
  /** Nothing set up accounts for this run, or the record is not held by this process. */
  'no_set_up_record',
  /** Kovo made the accounts, but read no membership afterwards: seed data of the app may hold more. */
  'membership_not_read',
  /** A database of the app could not be read. */
  'database_unread',
  /** An account has no row of its own that the host can name. */
  'account_row_unresolved',
  /** The rows do not prove which table holds organisations, or they disagree about an account. */
  'membership_ambiguous',
] as const
export type AccountStandingGap = (typeof accountStandingGaps)[number]

const accountStandingSchema = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('complete'),
    standing: z.array(
      z.strictObject({ account: z.string().min(1), organisation: z.string().min(1) }),
    ),
  }),
  z.strictObject({ kind: z.literal('incomplete'), why: z.enum(accountStandingGaps) }),
])
export type AccountStanding = Readonly<z.infer<typeof accountStandingSchema>>

export const incompleteStanding = (why: AccountStandingGap): AccountStanding => ({
  kind: 'incomplete',
  why,
})

/** The custody file's record; a generation without one was never read. */
export const seedCustodyStandingSchema = accountStandingSchema.default({
  kind: 'incomplete',
  why: 'membership_not_read',
})

/** The record of a run: what its seeding read, unless the run also has accounts that seeding never saw. */
export function standingOfRun(input: {
  readonly seeded: AccountStanding
  readonly seededAccounts: readonly string[]
  readonly operatorAccounts: number
}): AccountStanding {
  const { seeded, seededAccounts, operatorAccounts } = input
  if (operatorAccounts > 0) return incompleteStanding('account_from_operator')
  if (seeded.kind === 'incomplete') return seeded
  const read = new Set(seeded.standing.map(s => s.account))
  return seededAccounts.every(a => read.has(a))
    ? seeded
    : incompleteStanding('account_row_unresolved')
}

const sameName = (a: string, b: string): boolean =>
  a.trim().toLowerCase() === b.trim().toLowerCase()

/** True only when a complete record places `account` in `organisation`; an incomplete one never answers yes. */
export function isKnownMember(
  record: AccountStanding,
  account: string,
  organisation: string,
): boolean {
  return (
    record.kind === 'complete' &&
    record.standing.some(s => s.account === account && sameName(s.organisation, organisation))
  )
}
