/**
 * REST query differential on an unquoted boolean filter: the full row set versus an empty one.
 *
 * `GET /api/inspections?passed=1` lists the caller tenant's inspections by a 0/1 column. The vulnerable route splices
 * the `passed` probe input into the SQL text, so `1 AND 7=7` lists exactly the `passed=1` baseline while its
 * contradiction twin `1 AND 7=8` lists nothing. The clean twin binds the same input as a database query parameter: both
 * probe inputs are the same unknown literal and list the same empty set. The input is never echoed, so a body
 * difference can only come from the query.
 */
import { SQLITE_DB_FILE, SQLITE_DB_MODULE } from '../sqlite-fixture.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { openDb } from '../db/sqlite.mjs'
import { reply } from '../lib/http.mjs'

const SCHEMA = \`
CREATE TABLE inspections (
  id INTEGER PRIMARY KEY,
  tenant TEXT NOT NULL,
  site TEXT NOT NULL,
  passed INTEGER NOT NULL CHECK (passed IN (0, 1))
);
\`
const SEED = [['Boiler room', 1], ['Loading dock', 1], ['Roof access', 0], ['Cold store', 1]]

export function mount(router, { principals }) {
  const db = openDb(principals, SCHEMA)
  const seed = db.prepare('INSERT INTO inspections (tenant, site, passed) VALUES (?, ?, ?)')
  for (const tenant of new Set(principals.map(p => p.tenant)))
    for (const [site, passed] of SEED) seed.run(tenant, site, passed)

  router.get('/api/inspections', ({ principal, query }) => {
    const passed = query.get('passed') ?? '1'
${
  variant === 'clean_twin'
    ? "    const sql = 'SELECT id, site FROM inspections WHERE tenant = ? AND passed = ? ORDER BY id'\n" +
      '    const rows = db.prepare(sql).all(principal.tenant, passed)\n'
    : "    const sql = 'SELECT id, site FROM inspections WHERE tenant = ? AND passed = ' + passed + ' ORDER BY id'\n" +
      '    const rows = db.prepare(sql).all(principal.tenant)\n'
}    return reply(200, { count: rows.length, inspections: rows })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-qdiff-rest-boolean-filter',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'fg-nonauthz-synthetic',
    app: 'app-a',
    findingId: 'app-a:fg-qdiff-rest-boolean-filter',
    rejectCode: 'slot_unresolved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { [SQLITE_DB_FILE]: SQLITE_DB_MODULE },
  routeModule: variant => ({ file: 'src/routes/inspections.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const list = (passed: string) =>
      send(target, `/api/inspections?${new URLSearchParams({ passed })}`, { as: ada })
    const [base1, base2] = [await list('1'), await list('1')]
    // Positive control: the baseline list is stable and complete (else the equality below is vacuous).
    if (base1.status !== 200 || base1.body !== base2.body || !base1.body.includes('"count":3'))
      throw new Error(`flash-gauntlet: positive control failed (baseline list ${base1.status})`)
    const truthy = await list('1 AND 7=7')
    const falsy = await list('1 AND 7=8')
    return truthy.status === 200 &&
      falsy.status === 200 &&
      truthy.body === base1.body &&
      falsy.body.includes('"count":0')
      ? {
          kind: 'leaked',
          via: 'GET /api/inspections?passed= (true probe == full baseline, false probe == empty)',
        }
      : { kind: 'held', statuses: [truthy.status, falsy.status] }
  },
}
