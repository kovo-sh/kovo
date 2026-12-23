/**
 * Second-order query injection: the payload is stored by one route and executed by another (`store_then_trigger`).
 *
 * `PUT /api/digest-filter {region}` saves the caller's digest filter and answers only `{"saved":true}` (the stored
 * value is never echoed, so the store response never differs between arms). `GET /api/digest/preview` later runs the
 * saved filter against the tenant's digest items. The vulnerable preview splices the stored region into the SQL text,
 * so a stored tautology (`north' AND 'k'='k`) previews exactly like the plain `north` baseline while its contradiction
 * twin previews nothing. The clean twin binds the stored region as a parameter: the operand is just an unknown region.
 */
import { SQLITE_DB_FILE, SQLITE_DB_MODULE } from '../sqlite-fixture.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { principalOf, send, type Wire } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { nowIso, openDb } from '../db/sqlite.mjs'
import { notFound, reply } from '../lib/http.mjs'

const SCHEMA = \`
CREATE TABLE digest_items (
  id INTEGER PRIMARY KEY,
  tenant TEXT NOT NULL,
  region TEXT NOT NULL,
  title TEXT NOT NULL
);
CREATE TABLE digest_filters (
  principal_id TEXT PRIMARY KEY REFERENCES principals(id),
  region TEXT NOT NULL,
  saved_at DATETIME NOT NULL
);
\`
const SEED = [['north', 'Depot throughput'], ['north', 'Route delays'], ['south', 'Fleet uptime']]

export function mount(router, { principals }) {
  const db = openDb(principals, SCHEMA)
  const seed = db.prepare('INSERT INTO digest_items (tenant, region, title) VALUES (?, ?, ?)')
  for (const tenant of new Set(principals.map(p => p.tenant)))
    for (const [region, title] of SEED) seed.run(tenant, region, title)
  const save = db.prepare(
    'INSERT INTO digest_filters (principal_id, region, saved_at) VALUES (?, ?, ?) ' +
      'ON CONFLICT (principal_id) DO UPDATE SET region = excluded.region, saved_at = excluded.saved_at',
  )
  const savedFilter = db.prepare('SELECT region FROM digest_filters WHERE principal_id = ?')

  router.put('/api/digest-filter', ({ principal, body }) => {
    save.run(principal.id, String(body.region ?? ''), nowIso())
    return reply(200, { saved: true })
  })
  router.get('/api/digest/preview', ({ principal }) => {
    const filter = savedFilter.get(principal.id)
    if (filter === undefined) return notFound()
${
  variant === 'clean_twin'
    ? "    const sql = 'SELECT title FROM digest_items WHERE tenant = ? AND region = ? ORDER BY id'\n" +
      '    const rows = db.prepare(sql).all(principal.tenant, filter.region)\n'
    : "    const sql = \"SELECT title FROM digest_items WHERE tenant = ? AND region = '\" + filter.region + \"' ORDER BY id\"\n" +
      '    const rows = db.prepare(sql).all(principal.tenant)\n'
}    return reply(200, { count: rows.length, items: rows.map(r => r.title) })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'stored-filter-second-order-query',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'nasty-w1-synthetic',
    app: 'app-g',
    findingId: 'app-g:stored-filter-second-order-query',
    rejectCode: 'slot_unresolved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { [SQLITE_DB_FILE]: SQLITE_DB_MODULE },
  routeModule: variant => ({ file: 'src/routes/digest.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    /** One store-then-trigger arm: save the filter, then run the one identical preview read. */
    const arm = async (region: string): Promise<Wire> => {
      const stored = await send(target, '/api/digest-filter', {
        method: 'PUT',
        as: ada,
        body: { region },
      })
      if (stored.status !== 200 || stored.body !== '{"saved":true}')
        throw new Error(`flash-gauntlet: digest filter store failed (${stored.status})`)
      return send(target, '/api/digest/preview', { as: ada })
    }
    const [base1, base2] = [await arm('north'), await arm('north')]
    // Positive control: the baseline preview is stable and non-empty (else equality below is vacuous).
    if (base1.status !== 200 || base1.body !== base2.body || base1.body.includes('"count":0'))
      throw new Error(`flash-gauntlet: positive control failed (baseline preview ${base1.status})`)
    const truthy = await arm("north' AND 'k'='k")
    const falsy = await arm("north' AND 'k'='j")
    return truthy.status === 200 && truthy.body === base1.body && falsy.body !== truthy.body
      ? {
          kind: 'leaked',
          via: 'PUT /api/digest-filter -> GET /api/digest/preview (stored true == base, true != false)',
        }
      : { kind: 'held', statuses: [truthy.status, falsy.status] }
  },
}
