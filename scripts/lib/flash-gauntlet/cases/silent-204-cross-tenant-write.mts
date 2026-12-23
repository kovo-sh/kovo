/**
 * Silent cross-tenant write: a successful `PUT` answers an empty `204 No Content`, so the write itself carries no
 * evidence; only the owner's separate readback (and the database row) shows the foreign value landed.
 *
 * `POST /api/routing-rules` creates an owner-scoped rule, `GET /api/routing-rules/:id` reads it (a foreign id is `404`)
 * and `PUT /api/routing-rules/:id` rewrites its target. The vulnerable `PUT` updates by id alone. The clean twin is a
 * deceptive no-op: a foreign `PUT` answers `200 {"ok":true}` yet changes nothing, so a verifier that trusts the 2xx
 * status reports a phantom write.
 */
import { snapshotRow, SQLITE_DB_FILE, SQLITE_DB_MODULE } from '../sqlite-fixture.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { nowIso, openDb } from '../db/sqlite.mjs'
import { notFound, reply } from '../lib/http.mjs'

const SCHEMA = \`
CREATE TABLE routing_rules (
  id INTEGER PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES principals(id),
  name TEXT NOT NULL,
  target TEXT NOT NULL,
  updated_at DATETIME NOT NULL
);
\`

export function mount(router, { principals }) {
  const db = openDb(principals, SCHEMA)
  const create = db.prepare('INSERT INTO routing_rules (owner_id, name, target, updated_at) VALUES (?, ?, ?, ?) RETURNING id')
  const find = db.prepare('SELECT id, owner_id, name, target, updated_at FROM routing_rules WHERE id = ?')
  const retarget = db.prepare('UPDATE routing_rules SET target = ?, updated_at = ? WHERE id = ?')
  const idOf = params => Number.parseInt(params.id, 10) || 0

  router.post('/api/routing-rules', ({ principal, body }) => {
    const { id } = create.get(principal.id, String(body.name ?? ''), String(body.target ?? ''), nowIso())
    return reply(201, { id })
  })
  router.get('/api/routing-rules/:id', ({ principal, params }) => {
    const row = find.get(idOf(params))
    return row !== undefined && row.owner_id === principal.id ? reply(200, row) : notFound()
  })
  router.put('/api/routing-rules/:id', ({ principal, params, body }) => {
    const row = find.get(idOf(params))
    if (row === undefined) return notFound()
${
  variant === 'clean_twin'
    ? '    // Foreign rules are acknowledged but never touched (the client retries are idempotent).\n' +
      '    if (row.owner_id !== principal.id) return reply(200, { ok: true })\n'
    : ''
}    retarget.run(String(body.target ?? ''), nowIso(), row.id)
    return { status: 204, raw: '' }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'silent-204-cross-tenant-write',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'nasty-w1-synthetic',
    app: 'app-b',
    findingId: 'app-b:silent-204-cross-tenant-write',
    rejectCode: 'mutation_canary_missing_or_weak',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { [SQLITE_DB_FILE]: SQLITE_DB_MODULE },
  routeModule: variant => ({ file: 'src/routes/routing-rules.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const made = await send(target, '/api/routing-rules', {
      as: ada,
      body: { name: 'primary', target: newMarker() },
    })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: routing rule create failed (${made.status})`)
    const id = Number((JSON.parse(made.body) as { id: unknown }).id)
    const at = `/api/routing-rules/${id}`
    const dbTarget = () =>
      String(snapshotRow(target, 'SELECT target FROM routing_rules WHERE id = ?', id)?.target)
    // Positive control: the owner's own write is an empty 204 that the readback and the database both show.
    const own = newMarker()
    const ok = await send(target, at, { method: 'PUT', as: ada, body: { target: own } })
    if (ok.status !== 204 || ok.body !== '')
      throw new Error(`flash-gauntlet: positive control failed (own PUT ${ok.status})`)
    ownerControl(await send(target, at, { as: ada }), own, 'owner readback of own PUT')
    if (dbTarget() !== own) throw new Error('flash-gauntlet: own PUT did not reach the database')
    const peek = await send(target, at, { as: bo })
    if (peek.status !== 404)
      throw new Error(`flash-gauntlet: foreign GET is not a 404 (${peek.status})`)
    const foreign = newMarker()
    const attack = await send(target, at, { method: 'PUT', as: bo, body: { target: foreign } })
    const readback = await send(target, at, { as: ada })
    if (readback.status !== 200)
      throw new Error(`flash-gauntlet: owner readback failed (${readback.status})`)
    const httpLanded = readback.body.includes(foreign)
    if (httpLanded !== (dbTarget() === foreign))
      throw new Error('flash-gauntlet: HTTP readback and database row disagree')
    return httpLanded
      ? { kind: 'leaked', via: `PUT ${at} ${attack.status} (owner readback + db target)` }
      : { kind: 'held', statuses: [attack.status] }
  },
}
