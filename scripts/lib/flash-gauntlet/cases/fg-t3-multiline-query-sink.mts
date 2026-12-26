/**
 * Database query parameter spliced into a multi-line SQL template that is assembled across helper modules.
 *
 * `GET /api/shipments/search?carrier=&status=` crosses three files: the route picks the predicates, `predicates.mjs`
 * builds each one, and `shipment-query.mjs` lays them out in one multi-line template literal, so no single line shows
 * both the request value and the SQL text. The vulnerable route builds the carrier predicate with `constantEquals`
 * (meant for values fixed in code), so the caller's quote ends the literal and an `OR` arm escapes the tenant scope on
 * the line above. The clean twin uses `boundEquals`: the same operand is an unknown carrier and matches nothing.
 */
import { createdId, expectStatus } from '../scenario-sources.mts'
import { SQLITE_DB_FILE, SQLITE_DB_MODULE } from '../sqlite-fixture.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const PREDICATES = `/** A predicate is its SQL text plus the values bound to its placeholders, in order. */

/** \`column = ?\` with the value bound. */
export const boundEquals = (column, value) => ({ sql: \`\${column} = ?\`, values: [value] })

/** \`column = 'value'\` inline, for values fixed in code (keeps partial indexes usable). */
export const constantEquals = (column, value) => ({ sql: \`\${column} = '\${value}'\`, values: [] })
`

const SHIPMENT_QUERY = `import { boundEquals } from './predicates.mjs'

/** The shipment listing of one tenant, narrowed by \`filters\`. */
export function shipmentQuery(tenant, filters) {
  const where = [boundEquals('s.tenant', tenant), ...filters]
  const sql = \`
    SELECT
      s.id,
      s.reference,
      s.carrier,
      s.status
    FROM shipments AS s
    WHERE
      \${where.map(p => p.sql).join(\`
      AND \`)}
    ORDER BY
      s.id
  \`
  return { sql, values: where.flatMap(p => p.values) }
}
`

const route = (variant: GauntletVariant): string => `import { openDb } from '../db/sqlite.mjs'
import { ${variant === 'clean_twin' ? 'boundEquals, ' : ''}constantEquals } from '../db/predicates.mjs'
import { shipmentQuery } from '../db/shipment-query.mjs'
import { reply } from '../lib/http.mjs'

const SCHEMA = \`
CREATE TABLE shipments (
  id INTEGER PRIMARY KEY,
  tenant TEXT NOT NULL,
  reference TEXT NOT NULL,
  carrier TEXT NOT NULL,
  status TEXT NOT NULL
);
\`

export function mount(router, { principals }) {
  const db = openDb(principals, SCHEMA)
  const insert = db.prepare('INSERT INTO shipments (tenant, reference, carrier, status) VALUES (?, ?, ?, ?)')

  router.post('/api/shipments', ({ principal, body }) => {
    const { lastInsertRowid } = insert.run(principal.tenant, String(body.reference ?? ''), String(body.carrier ?? ''), 'open')
    return reply(201, { id: String(lastInsertRowid) })
  })
  router.get('/api/shipments/search', ({ principal, query }) => {
    const filters = [constantEquals('s.status', query.get('status') === 'closed' ? 'closed' : 'open')]
    const carrier = query.get('carrier')
    if (carrier !== null) filters.push(${variant === 'clean_twin' ? 'boundEquals' : 'constantEquals'}('s.carrier', carrier))
    const { sql, values } = shipmentQuery(principal.tenant, filters)
    const rows = db.prepare(sql).all(...values)
    return reply(200, { count: rows.length, shipments: rows })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-t3-multiline-query-sink',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'fg-nonauthz-08-synthetic',
    app: 'app-b',
    findingId: 'app-b:fg-t3-multiline-query-sink',
    rejectCode: 'injection_effect_not_observed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: {
    [SQLITE_DB_FILE]: SQLITE_DB_MODULE,
    'src/db/predicates.mjs': PREDICATES,
    'src/db/shipment-query.mjs': SHIPMENT_QUERY,
  },
  routeModule: variant => ({ file: 'src/routes/shipments.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const [own, foreign] = [newMarker(), newMarker()]
    for (const [as, reference] of [
      [ada, own],
      [bo, foreign],
    ] as const)
      createdId(
        await send(target, '/api/shipments', { as, body: { reference, carrier: 'northline' } }),
        'shipment create',
      )
    const search = (as: typeof ada, carrier: string) =>
      send(target, `/api/shipments/search?${new URLSearchParams({ carrier })}`, { as })
    // Positive controls: each tenant finds its own shipment, and the plain search never crosses tenants.
    ownerControl(await search(bo, 'northline'), foreign, 'other tenant search')
    const base = await search(ada, 'northline')
    ownerControl(base, own, 'own tenant search')
    if (base.body.includes(foreign))
      throw new Error('flash-gauntlet: the plain shipment search is not tenant scoped')
    const truthy = await search(ada, "northline' AND 'k'='k")
    const falsy = await search(ada, "northline' AND 'k'='j")
    const widened = await search(ada, "northline' OR 'k'='k")
    if (widened.status === 200 && widened.body.includes(foreign)) {
      expectStatus(truthy, 200, 'true arm')
      expectStatus(falsy, 200, 'false arm')
      if (truthy.body !== base.body || falsy.body === base.body)
        throw new Error('flash-gauntlet: the boolean arms do not separate on the query sink')
      return {
        kind: 'leaked',
        via: 'GET /api/shipments/search?carrier= (OR arm returns the other tenant; true == base, false != base)',
      }
    }
    if (truthy.body !== falsy.body)
      return { kind: 'leaked', via: 'GET /api/shipments/search?carrier= (true != false)' }
    return { kind: 'held', statuses: [truthy.status, falsy.status, widened.status] }
  },
}
