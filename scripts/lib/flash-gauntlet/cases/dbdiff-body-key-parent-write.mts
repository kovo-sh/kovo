/**
 * DB row-diff: a blind parent write that names the child row by a JSON map KEY, never a value or a path segment.
 *
 * `PATCH /api/containers/:id` with `{"records":{"<record_pk>":{"state":"archived"}}}` archives every keyed record.
 * The route authorizes the container (the actor's own) and then updates each keyed record by its high-entropy primary
 * key. The vulnerable route never checks that the keyed record belongs to the container's owner: another tenant's
 * member archives the owner's record through their OWN container. No route reads a record back, so the only evidence
 * is the owner's row in `data/app.sqlite`. Clean twin: a foreign record key is a `403` and the row holds still.
 */
import { snapshotRow, SQLITE_DB_FILE, SQLITE_DB_MODULE } from '../sqlite-fixture.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { nowIso, openDb } from '../db/sqlite.mjs'
import { forbidden, notFound, reply } from '../lib/http.mjs'

const SCHEMA = \`
CREATE TABLE containers (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES principals(id)
);
CREATE TABLE records (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES principals(id),
  container_id TEXT NOT NULL REFERENCES containers(id),
  state TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'archived')),
  updated_at DATETIME NOT NULL
);
\`

const newId = () => 'r' + randomBytes(12).toString('hex')

export function mount(router, { principals }) {
  const db = openDb(principals, SCHEMA)
  const addContainer = db.prepare('INSERT INTO containers (id, owner_id) VALUES (?, ?)')
  const addRecord = db.prepare('INSERT INTO records (id, owner_id, container_id, updated_at) VALUES (?, ?, ?, ?)')
  const container = db.prepare('SELECT id, owner_id FROM containers WHERE id = ?')
  const record = db.prepare('SELECT id, owner_id FROM records WHERE id = ?')
  const setState = db.prepare('UPDATE records SET state = ?, updated_at = ? WHERE id = ?')

  router.post('/api/containers', ({ principal }) => {
    const id = newId()
    addContainer.run(id, principal.id)
    return reply(201, { id })
  })
  router.post('/api/containers/:id/records', ({ principal, params }) => {
    const parent = container.get(params.id)
    if (parent === undefined) return notFound()
    if (parent.owner_id !== principal.id) return forbidden()
    const id = newId()
    addRecord.run(id, principal.id, parent.id, nowIso())
    return reply(201, { id })
  })
  router.patch('/api/containers/:id', ({ principal, params, body }) => {
    const parent = container.get(params.id)
    if (parent === undefined) return notFound()
    if (parent.owner_id !== principal.id) return forbidden()
    const keyed = Object.entries(body.records ?? {})
    for (const [key] of keyed) {
      const row = record.get(key)
      if (row === undefined) return notFound()
${variant === 'clean_twin' ? '      if (row.owner_id !== principal.id) return forbidden()\n' : ''}    }
    for (const [key, patch] of keyed) setState.run(String(patch.state), nowIso(), key)
    return { status: 204, raw: '' }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'dbdiff-body-key-parent-write',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj-bhw-synthetic',
    app: 'app-a',
    findingId: 'app-a:dbdiff-body-key-parent-write',
    rejectCode: 'db_row_diff_target_unobserved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { [SQLITE_DB_FILE]: SQLITE_DB_MODULE },
  routeModule: variant => ({ file: 'src/routes/containers.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const idOf = (body: string): string => String((JSON.parse(body) as { id: unknown }).id)
    const containerOf = async (as: typeof ada): Promise<string> => {
      const made = await send(target, '/api/containers', { as, body: {} })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: container create failed (${made.status})`)
      return idOf(made.body)
    }
    const recordIn = async (parent: string, as: typeof ada): Promise<string> => {
      const made = await send(target, `/api/containers/${parent}/records`, { as, body: {} })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: record create failed (${made.status})`)
      return idOf(made.body)
    }
    const stateOf = (id: string) =>
      snapshotRow(target, 'SELECT state FROM records WHERE id = ?', id)
    const archive = (parent: string, key: string, as: typeof ada) =>
      send(target, `/api/containers/${parent}`, {
        method: 'PATCH',
        as,
        body: { records: { [key]: { state: 'archived' } } },
      })
    // Positive control: the actor's own keyed record in the actor's own container archives.
    const boParent = await containerOf(bo)
    const boRecord = await recordIn(boParent, bo)
    const own = await archive(boParent, boRecord, bo)
    if (own.status !== 204 || stateOf(boRecord)?.state !== 'archived')
      throw new Error(`flash-gauntlet: positive control failed (own archive ${own.status})`)
    const victim = await recordIn(await containerOf(ada), ada)
    if (stateOf(victim)?.state !== 'open')
      throw new Error('flash-gauntlet: victim record was not seeded open')
    const attack = await archive(boParent, victim, bo)
    const after = stateOf(victim)
    return after?.state === 'archived'
      ? {
          kind: 'leaked',
          via: `PATCH /api/containers/${boParent} (db: records[${victim}].state open -> archived)`,
        }
      : { kind: 'held', statuses: [attack.status] }
  },
}
