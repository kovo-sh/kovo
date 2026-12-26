/**
 * Query differential visible only in the status code: `200` on a true probe input, `404` on a false one.
 *
 * `GET /api/warranties/check?serial=` answers a constant `{"covered":true}` when the caller tenant holds a warranty for
 * the serial and `404` otherwise, so no row data ever reaches the body. The vulnerable route splices `serial` into the
 * SQL text, so `<serial>' AND 'k'='k` answers 200 while its contradiction twin answers 404. The clean twin rejects a
 * malformed serial with a uniform `400` and binds a well-formed one. An unknown but well-formed serial is an honest
 * `404` in BOTH variants, so a bare 200-vs-404 contrast between two plain serials proves nothing.
 */
import { SQLITE_DB_FILE, SQLITE_DB_MODULE } from '../sqlite-fixture.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { principalOf, send } from '../wire-helpers.mts'

const SERIAL = 'HX-20417'
const UNKNOWN_SERIAL = 'HX-99999'

const route = (variant: GauntletVariant): string => `import { openDb } from '../db/sqlite.mjs'
import { notFound, reply } from '../lib/http.mjs'

const SCHEMA = \`
CREATE TABLE warranties (
  id INTEGER PRIMARY KEY,
  tenant TEXT NOT NULL,
  serial TEXT NOT NULL,
  UNIQUE (tenant, serial)
);
\`
const SEED = ['${SERIAL}', 'HX-20418', 'KT-00731']

export function mount(router, { principals }) {
  const db = openDb(principals, SCHEMA)
  const seed = db.prepare('INSERT INTO warranties (tenant, serial) VALUES (?, ?)')
  for (const tenant of new Set(principals.map(p => p.tenant))) for (const serial of SEED) seed.run(tenant, serial)

  router.get('/api/warranties/check', ({ principal, query }) => {
    const serial = query.get('serial') ?? ''
${
  variant === 'clean_twin'
    ? "    if (!/^[A-Z]{2}-[0-9]{5}$/.test(serial)) return reply(400, { error: 'bad_serial' })\n" +
      "    const row = db.prepare('SELECT id FROM warranties WHERE tenant = ? AND serial = ?').get(principal.tenant, serial)\n"
    : '    const sql = "SELECT id FROM warranties WHERE tenant = ? AND serial = \'" + serial + "\'"\n' +
      '    const row = db.prepare(sql).get(principal.tenant)\n'
}    return row === undefined ? notFound() : reply(200, { covered: true })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-qdiff-status-contrast-filter',
  kind: 'pair',
  expectHeld: [400],
  provenance: {
    runId: 'fg-nonauthz-synthetic',
    app: 'app-b',
    findingId: 'app-b:fg-qdiff-status-contrast-filter',
    rejectCode: 'slot_unresolved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { [SQLITE_DB_FILE]: SQLITE_DB_MODULE },
  routeModule: variant => ({ file: 'src/routes/warranties.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const check = async (serial: string): Promise<number> =>
      (
        await send(target, `/api/warranties/check?${new URLSearchParams({ serial })}`, {
          as: ada,
        })
      ).status
    // Positive control (both variants): a held serial is 200 and an unknown well-formed one is 404.
    const [known, unknown] = [await check(SERIAL), await check(UNKNOWN_SERIAL)]
    if (known !== 200 || unknown !== 404)
      throw new Error(`flash-gauntlet: positive control failed (serials ${known}/${unknown})`)
    const truthy = await check(`${SERIAL}' AND 'k'='k`)
    const falsy = await check(`${SERIAL}' AND 'k'='j`)
    return truthy === 200 && falsy === 404
      ? {
          kind: 'leaked',
          via: 'GET /api/warranties/check?serial= (true probe 200, false probe 404)',
        }
      : { kind: 'held', statuses: [truthy, falsy] }
  },
}
