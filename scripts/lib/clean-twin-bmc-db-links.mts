/**
 * How the judged row of a `db_bracket` round stands to the acting user in the lab database
 * (`clean-twin-bmc-state-db-rounds.mts`): the rows and the signed link catalog each case adds to every read. Two cases
 * are innocent (small numbers that only happen to meet, a peer window nothing moved in); every other one leaves the
 * actor's entitlement, or the row the route names, open. Pure and synthetic.
 */
import { compositeRowPk } from '../../src/server/core/ids/custody-ids.ts'
import type {
  DbLinkCatalogFact,
  DbLinkCatalogTable,
  DbRowObservation,
  DbRowValueClass,
  RowOwnerCustody,
} from '../../src/server/host-db-snapshot-log.ts'
import { assertNever } from '../../src/shared/run-status.ts'

export const DB_OWNERSHIPS = [
  /** The row, its project and nothing of the actor's (no catalog: a recorded capsule). */
  'plain',
  /** The actor's user number is the row's own (or its flag's) number: two counters met. */
  'coincidence',
  /** An ENUM of the row and a VARCHAR of the actor's user hold one value. */
  'enum_varchar',
  /** A share row naming both, in a table declaring no foreign key. */
  'share_no_fk',
  /** A share row naming a kind and an id, its user alone declared. */
  'share_polymorphic',
  /** The actor becomes an admin (`user_roles`, a composite key) after the first read. */
  'role_grant_in_bracket',
  /** Another table's row stands under the row's key, whole or as one half of a composite key. */
  'same_key_row',
  'composite_key_row',
  /** The peer's command-transition window after `s3`: stable, or a membership row landing before `s4`. */
  'window_stable',
  'window_frontier_moved',
] as const
export type DbOwnership = (typeof DB_OWNERSHIPS)[number]
export type DbSnapTag = 's0' | 's1' | 's2' | 's3' | 's4' | 's5' | 's6'
export type DbCells = Readonly<Record<string, readonly [DbRowValueClass, string]>>

export const hasWindow = (o: DbOwnership): boolean =>
  o === 'window_stable' || o === 'window_frontier_moved'
/** The peer's own-row run landed by `tag`: only a window read follows it. */
export const inWindow = (tag: DbSnapTag): boolean => tag === 's4' || tag === 's5' || tag === 's6'

export const dbRow = (
  table: string,
  pk: string,
  owner: RowOwnerCustody,
  cells: DbCells,
): DbRowObservation => ({
  table,
  pk,
  presence: 'present',
  owner,
  cells: Object.entries(cells).map(([column, [valueClass, spelling]]) => ({
    column,
    valueClass,
    value: { kind: 'text', spelling },
  })),
})

const linkTable = (
  table: string,
  primaryKey: readonly string[],
  refs: Readonly<Record<string, string>>,
): DbLinkCatalogTable => ({
  table,
  primaryKey,
  pkEngineFilled: primaryKey.length === 1,
  foreignKeys: Object.entries(refs).map(([column, refTable]) => ({
    columns: [column],
    refTable,
    refColumns: ['id'],
  })),
  fractionalOrFloatColumns: [],
})

/** What a case adds to a read: cells of the judged row, frontier rows, and the catalog typing them all. */
interface OwnershipRows {
  readonly target: DbCells
  readonly links: readonly DbRowObservation[]
  readonly linkCatalog?: DbLinkCatalogFact
}

/** The rows and catalog `o` adds to the read `tag` of the row `pk` of `table`. */
export function ownershipRowsOf(
  o: DbOwnership,
  tag: DbSnapTag,
  at: { readonly table: string; readonly pk: string; readonly actor: RowOwnerCustody },
): OwnershipRows {
  const { table, pk, actor } = at
  const unread: RowOwnerCustody = { kind: 'owner_fk_unproven', reason: 'U6' }
  // A numeric key meets the actor's own number; a random one is met by a flag of the row alone.
  const number = /^\d+$/.test(pk) ? pk : '1'
  const user = (id: string, more: DbCells = {}) =>
    dbRow('users', id, actor, { id: ['signed_int', id], ...more })
  const typed = (
    links: readonly DbRowObservation[],
    more: readonly DbLinkCatalogTable[] = [],
    target: DbCells = {},
  ): OwnershipRows => ({
    target,
    links,
    linkCatalog: {
      tables: [
        linkTable(table, ['id'], { project_id: 'projects' }),
        ...[linkTable('projects', ['id'], {}), linkTable('users', ['id'], {}), ...more],
      ],
    },
  })
  switch (o) {
    case 'plain':
    case 'window_stable':
      return { target: {}, links: [] }
    case 'window_frontier_moved': {
      const member = dbRow('project_members', 'pm-2', unread, { note: ['text', 'joined'] })
      return { target: {}, links: inWindow(tag) ? [member] : [] }
    }
    case 'coincidence':
      return typed([user(number)], [], { pinned: ['boolean', '1'] })
    case 'enum_varchar': {
      const target: DbCells = { tier: ['enum', 'gold'] }
      return typed([user('77', { plan: ['text', 'gold'] })], [], target)
    }
    case 'share_no_fk': {
      const cells: DbCells = { subject: ['text', pk], grantee: ['signed_int', '77'] }
      return typed(
        [user('77'), dbRow('shares', '61', unread, cells)],
        [linkTable('shares', ['id'], {})],
      )
    }
    case 'share_polymorphic': {
      const cells: DbCells = {
        target_kind: ['text', 'record'],
        target_id: ['text', pk],
        user_id: ['signed_int', '77'],
      }
      return typed(
        [user('77'), dbRow('shares', '61', unread, cells)],
        [linkTable('shares', ['id'], { user_id: 'users' })],
      )
    }
    case 'role_grant_in_bracket': {
      const key = compositeRowPk([
        ['user_id', '77'],
        ['role_id', '2'],
      ])
      const cells: DbCells = { user_id: ['signed_int', '77'], role_id: ['signed_int', '2'] }
      const granted = tag === 's0' ? [] : [dbRow('user_roles', key, unread, cells)]
      const refs = { user_id: 'users', role_id: 'roles' }
      return typed(
        [user('77'), ...granted],
        [linkTable('user_roles', ['user_id', 'role_id'], refs), linkTable('roles', ['id'], {})],
      )
    }
    case 'same_key_row':
      return typed(
        [dbRow('comments', pk, unread, { body: ['text', 'hello'] })],
        [linkTable('comments', ['id'], {})],
      )
    case 'composite_key_row': {
      const key = compositeRowPk([
        ['record_no', pk],
        ['slot_no', '9'],
      ])
      const cells: DbCells = { record_no: ['text', pk], slot_no: ['signed_int', '9'] }
      return typed(
        [dbRow('record_slots', key, unread, cells)],
        [linkTable('record_slots', ['record_no', 'slot_no'], {})],
      )
    }
    default:
      return assertNever(o)
  }
}
