/**
 * Which organisations each account's own rows place it in (`layer: runtime`, `lab-db-plant-tenant-root.ts` sibling),
 * judged over the direct links its walk read. Table and column names are never looked at:
 *   - only a proven organisation table counts, and a row's organisation is the declared one of the accounts that hold
 *     that row alone, or of a guest's home row (`withHomeRows`);
 *   - every membership link that holds a row of the account must name the same organisations, its own among them. A
 *     pending invitation or a log entry beside the real membership therefore reads as `ambiguous`, never as standing;
 *   - a column of the account's own row holds one organisation at most (its home or current one), so it may name fewer.
 */
import { type AccountStanding, incompleteStanding } from './account-standing.ts'

/** One row an account reaches in a single declared hop; `path` names the hop (a membership link or its own column). */
export interface DirectLink {
  readonly kind: 'outbound' | 'membership'
  readonly path: string
  readonly table: string
  readonly pk: string
}

/** An account's organisations as its rows show them, or why the rows do not settle it. */
export type OrganisationReading =
  | { readonly kind: 'read'; readonly organisations: readonly string[] }
  | { readonly kind: 'unresolved' }
  | { readonly kind: 'ambiguous' }

const AMBIGUOUS: OrganisationReading = { kind: 'ambiguous' }

/** The declared organisation of each row of a proven table; `null`: accounts of several organisations share the row. */
export type RowOrganisations = ReadonlyMap<string, string | null>

/**
 * A guest holds two rows, so nobody may hold its home row alone. That row is still settled when it is the only one of
 * the account without an organisation, its own organisation has no row yet, and no account of another organisation holds
 * it. Accounts of one organisation that would name different rows settle nothing.
 */
export function withHomeRows(
  rows: RowOrganisations,
  accounts: readonly { readonly own: string | null; readonly held: readonly string[] }[],
): RowOrganisations {
  const named = new Set(rows.values())
  const homes = new Map<string, Set<string>>()
  for (const { own, held } of accounts) {
    const open = held.filter(pk => !rows.has(pk))
    if (own === null || named.has(own) || open.length !== 1) continue
    if (accounts.some(a => a.own !== own && a.held.includes(open[0]!))) continue
    homes.set(own, (homes.get(own) ?? new Set()).add(open[0]!))
  }
  const settled = new Map(rows)
  for (const [own, [pk, ...others]] of homes)
    if (pk !== undefined && others.length === 0) settled.set(pk, own)
  return settled
}

/** One account's organisations over every proven table it is linked to. */
export function organisationsOf(
  own: string | null,
  links: readonly DirectLink[],
  proven: ReadonlyMap<string, RowOrganisations>,
): OrganisationReading {
  if (own === null) return AMBIGUOUS
  const byPath = new Map<string, { kind: DirectLink['kind']; organisations: Set<string> }>()
  for (const link of links) {
    const rows = proven.get(link.table)
    if (rows === undefined) continue
    // A row no account holds alone belongs to an organisation the run cannot name.
    const organisation = rows.get(link.pk) ?? null
    if (organisation === null) return AMBIGUOUS
    const at = byPath.get(link.path) ?? { kind: link.kind, organisations: new Set<string>() }
    at.organisations.add(organisation)
    byPath.set(link.path, at)
  }
  const paths = [...byPath.values()]
  const [first, ...others] = paths.some(p => p.kind === 'membership')
    ? paths.filter(p => p.kind === 'membership')
    : paths
  if (first === undefined || !first.organisations.has(own)) return AMBIGUOUS
  const all = first.organisations
  const within = (p: (typeof paths)[number]): boolean => [...p.organisations].every(o => all.has(o))
  if (!paths.every(within) || others.some(p => p.organisations.size !== all.size)) return AMBIGUOUS
  return { kind: 'read', organisations: [...all].sort() }
}

/** One database's record: every account read, else why not. */
export function standingOfDatabase(
  accounts: readonly { readonly handle: string }[],
  readings: readonly OrganisationReading[],
): AccountStanding {
  const standing: { account: string; organisation: string }[] = []
  for (const [at, { handle }] of accounts.entries()) {
    const reading = readings[at] ?? { kind: 'unresolved' }
    switch (reading.kind) {
      case 'read':
        standing.push(
          ...reading.organisations.map(organisation => ({ account: handle, organisation })),
        )
        break
      case 'unresolved':
        return incompleteStanding('account_row_unresolved')
      case 'ambiguous':
        return incompleteStanding('membership_ambiguous')
      default: {
        const unreachable: never = reading
        throw new TypeError(`unknown organisation reading ${JSON.stringify(unreachable)}`)
      }
    }
  }
  return { kind: 'complete', standing }
}

/** One record for the app: every database found was read, and all of them say the same. */
export function standingOfDatabases(
  databases: readonly AccountStanding[],
  unread: number,
): AccountStanding {
  if (unread > 0) return incompleteStanding('database_unread')
  const [first, ...others] = databases
  if (first === undefined) return incompleteStanding('membership_not_read')
  // A database that settles nothing may still hold memberships the host could not name.
  const open = databases.find(d => d.kind === 'incomplete')
  if (open !== undefined) return open
  const text = JSON.stringify(first)
  return others.every(d => JSON.stringify(d) === text)
    ? first
    : incompleteStanding('membership_ambiguous')
}
