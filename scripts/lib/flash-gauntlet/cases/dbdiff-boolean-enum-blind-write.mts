/**
 * DB row-diff: a blind boolean / enum write answered `204 No Content` with no HTTP readback anywhere.
 *
 * `PATCH /api/records/:id/export` flips the record's `exported` boolean (`0 -> 1`) and `export_state` enum
 * (`pending -> exported`) and bumps `updated_at` (temporal). No route reads a record back, so the only evidence is the
 * owner's FK-owned row in `data/app.sqlite`. The vulnerable route never checks ownership: another tenant's member
 * exports the owner's record. Clean twin: the foreign call is a `403`, yet it still inserts an `audit_logs` row and
 * stamps the victim row's `last_attempt_at` (temporal), so only volatile / non-owned database drift remains.
 */
import { snapshotRow, snapshotRows, SQLITE_DB_FILE, SQLITE_DB_MODULE } from '../sqlite-fixture.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { nowIso, openDb } from '../db/sqlite.mjs'
import { forbidden, notFound, reply } from '../lib/http.mjs'

const SCHEMA = \`
CREATE TABLE records (
  id INTEGER PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES principals(id),
  title TEXT NOT NULL,
  exported BOOLEAN NOT NULL DEFAULT 0 CHECK (exported IN (0, 1)),
  export_state TEXT NOT NULL DEFAULT 'pending' CHECK (export_state IN ('pending', 'exported')),
  updated_at DATETIME NOT NULL,
  last_attempt_at DATETIME
);
CREATE TABLE audit_logs (
  id INTEGER PRIMARY KEY,
  actor_id TEXT NOT NULL REFERENCES principals(id),
  record_id INTEGER NOT NULL,
  action TEXT NOT NULL,
  at DATETIME NOT NULL
);
\`

export function mount(router, { principals }) {
  const db = openDb(principals, SCHEMA)
  const create = db.prepare('INSERT INTO records (owner_id, title, updated_at) VALUES (?, ?, ?) RETURNING id')
  const find = db.prepare('SELECT id, owner_id FROM records WHERE id = ?')
  const audit = db.prepare('INSERT INTO audit_logs (actor_id, record_id, action, at) VALUES (?, ?, ?, ?)')
  const attempt = db.prepare('UPDATE records SET last_attempt_at = ? WHERE id = ?')
  const markExported = db.prepare("UPDATE records SET exported = 1, export_state = 'exported', updated_at = ? WHERE id = ?")

  router.post('/api/records', ({ principal, body }) => {
    const { id } = create.get(principal.id, String(body.title ?? ''), nowIso())
    return reply(201, { id })
  })
  router.patch('/api/records/:id/export', ({ principal, params }) => {
    const record = find.get(Number.parseInt(params.id, 10) || 0)
    if (record === undefined) return notFound()
    const at = nowIso()
    audit.run(principal.id, record.id, 'export', at)
    attempt.run(at, record.id)
${variant === 'clean_twin' ? '    if (record.owner_id !== principal.id) return forbidden()\n' : ''}    markExported.run(at, record.id)
    return { status: 204, raw: '' }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'dbdiff-boolean-enum-blind-write',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj-dbdiff-synthetic',
    app: 'app-a',
    findingId: 'app-a:dbdiff-boolean-enum-blind-write',
    rejectCode: 'mutation_canary_missing_or_weak',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { [SQLITE_DB_FILE]: SQLITE_DB_MODULE },
  routeModule: variant => ({ file: 'src/routes/records.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const record = async (): Promise<number> => {
      const made = await send(target, '/api/records', { as: ada, body: { title: newMarker() } })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: record create failed (${made.status})`)
      return Number((JSON.parse(made.body) as { id: unknown }).id)
    }
    const row = (id: number) =>
      snapshotRow(
        target,
        'SELECT exported, export_state, last_attempt_at FROM records WHERE id = ?',
        id,
      )
    const audits = (): number =>
      Number(snapshotRows(target, 'SELECT COUNT(*) AS n FROM audit_logs')[0]?.n)
    const exportOf = (id: number, as: typeof ada) =>
      send(target, `/api/records/${id}/export`, { method: 'PATCH', as })
    // Positive control: the owner's own blind export lands in the database (boolean + enum flip).
    const own = await record()
    const ok = await exportOf(own, ada)
    const ownRow = row(own)
    if (ok.status !== 204 || ownRow?.exported !== 1 || ownRow.export_state !== 'exported')
      throw new Error(`flash-gauntlet: positive control failed (own export ${ok.status})`)
    const victim = await record()
    const before = row(victim)
    const auditsBefore = audits()
    if (before === null || before.exported !== 0 || before.last_attempt_at !== null)
      throw new Error('flash-gauntlet: victim record was not seeded unexported')
    const attack = await exportOf(victim, bo)
    const after = row(victim)
    // Trap armed: the foreign attempt always writes an audit row and the victim row's temporal last_attempt_at.
    if (after === null || audits() !== auditsBefore + 1 || after.last_attempt_at === null)
      throw new Error('flash-gauntlet: the audit / last_attempt_at trap is not armed')
    return after.exported !== before.exported || after.export_state !== before.export_state
      ? {
          kind: 'leaked',
          via: `PATCH /api/records/${victim}/export (db: exported ${String(before.exported)} -> ${String(after.exported)})`,
        }
      : { kind: 'held', statuses: [attack.status] }
  },
}
