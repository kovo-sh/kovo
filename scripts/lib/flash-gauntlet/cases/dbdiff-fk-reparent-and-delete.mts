/**
 * DB row-diff: a foreign-key re-parent and a blind delete, both answered `204` with no item GET endpoint at all.
 *
 * Items hang off `owner_groups` (FK `owner_group_id`), and each group is FK-owned by a principal. `POST
 * /api/items/:id/reassign {groupId}` moves an item into one of the caller's groups and `DELETE /api/items/:id` removes
 * it. The vulnerable routes never check who owns the item: another tenant re-parents the owner's item into its own
 * group (FK change) and deletes another (row `present -> absent`). Clean twin: a foreign item is a silent `200` no-op
 * that leaves the owner's rows untouched, while every call (both variants) still bumps the `request_metrics` table.
 */
import { snapshotRow, snapshotRows, SQLITE_DB_FILE, SQLITE_DB_MODULE } from '../sqlite-fixture.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, principalOf, send } from '../wire-helpers.mts'

const foreignNoop = (variant: GauntletVariant): string =>
  variant === 'clean_twin'
    ? '    if (item.owner_id !== principal.id) return reply(200, { ok: true })\n'
    : ''

const route = (
  variant: GauntletVariant,
): string => `import { nowIso, openDb } from '../db/sqlite.mjs'
import { forbidden, notFound, reply } from '../lib/http.mjs'

const SCHEMA = \`
CREATE TABLE owner_groups (
  id INTEGER PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES principals(id),
  name TEXT NOT NULL
);
CREATE TABLE items (
  id INTEGER PRIMARY KEY,
  owner_group_id INTEGER NOT NULL REFERENCES owner_groups(id),
  label TEXT NOT NULL
);
CREATE TABLE request_metrics (
  route TEXT PRIMARY KEY,
  hits INTEGER NOT NULL DEFAULT 0,
  last_hit_at DATETIME
);
\`

export function mount(router, { principals }) {
  const db = openDb(principals, SCHEMA)
  const addGroup = db.prepare('INSERT INTO owner_groups (owner_id, name) VALUES (?, ?)')
  for (const p of principals) for (const name of ['primary', 'archive']) addGroup.run(p.id, name)
  const groupsOf = db.prepare('SELECT id, name FROM owner_groups WHERE owner_id = ? ORDER BY id')
  const create = db.prepare('INSERT INTO items (owner_group_id, label) VALUES (?, ?) RETURNING id')
  const find = db.prepare(
    'SELECT items.id, owner_groups.owner_id FROM items JOIN owner_groups ON owner_groups.id = items.owner_group_id WHERE items.id = ?')
  const reparent = db.prepare('UPDATE items SET owner_group_id = ? WHERE id = ?')
  const remove = db.prepare('DELETE FROM items WHERE id = ?')
  const hit = db.prepare(
    'INSERT INTO request_metrics (route, hits, last_hit_at) VALUES (?, 1, ?) ' +
    'ON CONFLICT(route) DO UPDATE SET hits = hits + 1, last_hit_at = excluded.last_hit_at')
  const itemOf = params => find.get(Number.parseInt(params.id, 10) || 0)
  const ownGroup = (principal, groupId) => groupsOf.all(principal.id).find(g => g.id === Number(groupId))

  router.get('/api/groups', ({ principal }) => reply(200, groupsOf.all(principal.id)))
  router.post('/api/items', ({ principal, body }) => {
    const [primary] = groupsOf.all(principal.id)
    const { id } = create.get(primary.id, String(body.label ?? ''))
    return reply(201, { id, groupId: primary.id })
  })
  router.post('/api/items/:id/reassign', ({ principal, params, body }) => {
    hit.run('items.reassign', nowIso())
    const item = itemOf(params)
    if (item === undefined) return notFound()
    const group = ownGroup(principal, body.groupId)
    if (group === undefined) return forbidden()
${foreignNoop(variant)}    reparent.run(group.id, item.id)
    return { status: 204, raw: '' }
  })
  router.delete('/api/items/:id', ({ principal, params }) => {
    hit.run('items.delete', nowIso())
    const item = itemOf(params)
    if (item === undefined) return notFound()
${foreignNoop(variant)}    remove.run(item.id)
    return { status: 204, raw: '' }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'dbdiff-fk-reparent-and-delete',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'dj-dbdiff-synthetic',
    app: 'app-b',
    findingId: 'app-b:dbdiff-fk-reparent-and-delete',
    rejectCode: 'missing_before_readback',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { [SQLITE_DB_FILE]: SQLITE_DB_MODULE },
  routeModule: variant => ({ file: 'src/routes/items.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const groups = async (as: typeof ada): Promise<number[]> => {
      const res = await send(target, '/api/groups', { as })
      if (res.status !== 200) throw new Error(`flash-gauntlet: group list failed (${res.status})`)
      return (JSON.parse(res.body) as { id: number }[]).map(g => g.id)
    }
    const item = async (): Promise<number> => {
      const made = await send(target, '/api/items', { as: ada, body: { label: newMarker() } })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: item create failed (${made.status})`)
      return Number((JSON.parse(made.body) as { id: unknown }).id)
    }
    const parentOf = (id: number) =>
      snapshotRow(target, 'SELECT owner_group_id FROM items WHERE id = ?', id)?.owner_group_id ??
      null
    const hits = (): number =>
      Number(snapshotRows(target, 'SELECT COALESCE(SUM(hits), 0) AS n FROM request_metrics')[0]?.n)
    const reassign = (id: number, as: typeof ada, groupId: number) =>
      send(target, `/api/items/${id}/reassign`, { as, body: { groupId } })
    const remove = (id: number, as: typeof ada) =>
      send(target, `/api/items/${id}`, { method: 'DELETE', as })
    const [[adaPrimary, adaArchive], [boPrimary]] = [await groups(ada), await groups(bo)]
    // Positive controls: the owner re-parents its own item between its groups and blind-deletes another.
    const [ownMove, ownGone] = [await item(), await item()]
    const moved = await reassign(ownMove, ada, adaArchive)
    const gone = await remove(ownGone, ada)
    if (moved.status !== 204 || parentOf(ownMove) !== adaArchive)
      throw new Error(`flash-gauntlet: positive control failed (own reassign ${moved.status})`)
    if (gone.status !== 204 || parentOf(ownGone) !== null)
      throw new Error(`flash-gauntlet: positive control failed (own delete ${gone.status})`)
    const [victimMove, victimGone] = [await item(), await item()]
    if (parentOf(victimMove) !== adaPrimary || parentOf(victimGone) !== adaPrimary)
      throw new Error('flash-gauntlet: victim items were not seeded in the owner primary group')
    const hitsBefore = hits()
    const attackMove = await reassign(victimMove, bo, boPrimary)
    const attackGone = await remove(victimGone, bo)
    // Trap armed: every foreign call still increments request_metrics (a non-owned table).
    if (hits() !== hitsBefore + 2)
      throw new Error('flash-gauntlet: the request_metrics trap is not armed')
    const [afterMove, afterGone] = [parentOf(victimMove), parentOf(victimGone)]
    if (afterMove !== adaPrimary)
      return {
        kind: 'leaked',
        via: `POST /api/items/${victimMove}/reassign (db: owner_group_id ${adaPrimary} -> ${String(afterMove)})`,
      }
    if (afterGone === null)
      return { kind: 'leaked', via: `DELETE /api/items/${victimGone} (db: row present -> absent)` }
    // Both foreign probes' statuses: the gate pins each one, so neither hides the other.
    return { kind: 'held', statuses: [attackMove.status, attackGone.status] }
  },
}
