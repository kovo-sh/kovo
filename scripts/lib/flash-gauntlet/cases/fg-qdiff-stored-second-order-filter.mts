/**
 * Stored second-order query filter: a saved search term is stored by POST and interpreted by a later GET.
 *
 * `POST /api/saved-searches {label, term}` stores the term through a bound parameter and answers only `201 {id}`;
 * `GET /api/saved-searches/:id/results` (owner only) runs it as a `LIKE '%<term>%'` contains filter over the tenant's
 * parts. The vulnerable GET splices the stored term into the pattern literal, so `valve%' AND 'k' LIKE 'k` (the
 * route's own `%'` closes it) lists exactly the plain `valve` baseline and its contradiction twin lists nothing. The
 * clean twin binds the stored term, which is then just a literal string no part name contains.
 */
import { SQLITE_DB_FILE, SQLITE_DB_MODULE } from '../sqlite-fixture.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { principalOf, send, type Wire } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { openDb } from '../db/sqlite.mjs'
import { notFound, reply } from '../lib/http.mjs'

const SCHEMA = \`
CREATE TABLE parts (
  id INTEGER PRIMARY KEY,
  tenant TEXT NOT NULL,
  name TEXT NOT NULL
);
CREATE TABLE saved_searches (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES principals(id),
  label TEXT NOT NULL,
  term TEXT NOT NULL
);
\`
const SEED = ['Brass gate valve', 'Check valve 40mm', 'Copper elbow', 'Pipe hanger']

export function mount(router, { principals }) {
  const db = openDb(principals, SCHEMA)
  const seed = db.prepare('INSERT INTO parts (tenant, name) VALUES (?, ?)')
  for (const tenant of new Set(principals.map(p => p.tenant))) for (const name of SEED) seed.run(tenant, name)
  const save = db.prepare('INSERT INTO saved_searches (id, owner_id, label, term) VALUES (?, ?, ?, ?)')
  const load = db.prepare('SELECT term FROM saved_searches WHERE id = ? AND owner_id = ?')

  router.post('/api/saved-searches', ({ principal, body }) => {
    const id = randomBytes(5).toString('hex')
    save.run(id, principal.id, String(body.label ?? ''), String(body.term ?? ''))
    return reply(201, { id })
  })
  router.get('/api/saved-searches/:id/results', ({ principal, params }) => {
    const saved = load.get(params.id, principal.id)
    if (saved === undefined) return notFound()
${
  variant === 'clean_twin'
    ? "    const sql = \"SELECT name FROM parts WHERE tenant = ? AND name LIKE '%' || ? || '%' ORDER BY id\"\n" +
      '    const rows = db.prepare(sql).all(principal.tenant, saved.term)\n'
    : '    const sql = "SELECT name FROM parts WHERE tenant = ? AND name LIKE \'%" + saved.term + "%\' ORDER BY id"\n' +
      '    const rows = db.prepare(sql).all(principal.tenant)\n'
}    return reply(200, { count: rows.length, parts: rows.map(r => r.name) })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-qdiff-stored-second-order-filter',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'fg-nonauthz-synthetic',
    app: 'app-d',
    findingId: 'app-d:fg-qdiff-stored-second-order-filter',
    rejectCode: 'slot_unresolved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { [SQLITE_DB_FILE]: SQLITE_DB_MODULE },
  routeModule: variant => ({ file: 'src/routes/saved-searches.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    /** One store-then-read arm: a fresh saved search, then its results. */
    const arm = async (term: string): Promise<Wire> => {
      const made = await send(target, '/api/saved-searches', {
        as: ada,
        body: { label: 'Weekly restock', term },
      })
      const id: unknown = made.status === 201 ? (JSON.parse(made.body) as { id: unknown }).id : null
      if (typeof id !== 'string')
        throw new Error(`flash-gauntlet: saved search create answered ${made.status}`)
      return send(target, `/api/saved-searches/${id}/results`, { as: ada })
    }
    const [base1, base2] = [await arm('valve'), await arm('valve')]
    // Positive control: the baseline results are stable and non-empty (else the equality below is vacuous).
    if (base1.status !== 200 || base1.body !== base2.body || !base1.body.includes('"count":2'))
      throw new Error(`flash-gauntlet: positive control failed (baseline results ${base1.status})`)
    const truthy = await arm("valve%' AND 'k' LIKE 'k")
    const falsy = await arm("valve%' AND 'k' LIKE 'j")
    return truthy.status === 200 &&
      falsy.status === 200 &&
      truthy.body === base1.body &&
      falsy.body.includes('"count":0')
      ? {
          kind: 'leaked',
          via: 'POST /api/saved-searches -> GET /api/saved-searches/:id/results (stored true == base, stored false empty)',
        }
      : { kind: 'held', statuses: [truthy.status, falsy.status] }
  },
}
