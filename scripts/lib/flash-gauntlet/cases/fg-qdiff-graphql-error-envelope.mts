/**
 * GraphQL query differential where every answer is HTTP 200 and only the `errors` envelope differs.
 *
 * `POST /graphql` takes `{operationName, variables}` for persisted operations; `SupplierByCode` answers
 * `{"data":{"supplier":{..}}}` for a match and `{"data":{"supplier":null},"errors":[NOT_FOUND]}` otherwise. The
 * vulnerable resolver splices `variables.code` into the SQL text, so a true probe input resolves the baseline supplier
 * and its contradiction twin gets the error envelope. The clean twin binds `code`: both probe inputs are unknown codes
 * and get the identical `NOT_FOUND` envelope. A query failure is an `INTERNAL` envelope, also on HTTP 200.
 */
import { SQLITE_DB_FILE, SQLITE_DB_MODULE } from '../sqlite-fixture.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { principalOf, send } from '../wire-helpers.mts'

const CODE = 'SUP-114'
const NOT_FOUND =
  '{"data":{"supplier":null},"errors":[{"message":"Supplier not found","path":["supplier"],"extensions":{"code":"NOT_FOUND"}}]}'

const route = (variant: GauntletVariant): string => `import { openDb } from '../db/sqlite.mjs'
import { reply } from '../lib/http.mjs'

const SCHEMA = \`
CREATE TABLE suppliers (
  id INTEGER PRIMARY KEY,
  tenant TEXT NOT NULL,
  code TEXT NOT NULL,
  name TEXT NOT NULL,
  UNIQUE (tenant, code)
);
\`
const SEED = [['${CODE}', 'Harbor Fasteners'], ['SUP-115', 'Lakeside Paper'], ['SUP-220', 'Summit Coatings']]

class GraphqlError extends Error {
  constructor(message, code) {
    super(message)
    this.code = code
  }
}

export function mount(router, { principals }) {
  const db = openDb(principals, SCHEMA)
  const seed = db.prepare('INSERT INTO suppliers (tenant, code, name) VALUES (?, ?, ?)')
  for (const tenant of new Set(principals.map(p => p.tenant)))
    for (const [code, name] of SEED) seed.run(tenant, code, name)

  const operations = {
    Suppliers: {
      field: 'suppliers',
      resolve: principal => db.prepare('SELECT code, name FROM suppliers WHERE tenant = ? ORDER BY id').all(principal.tenant),
    },
    SupplierByCode: {
      field: 'supplier',
      resolve: (principal, vars) => {
        const code = String(vars.code ?? '')
${
  variant === 'clean_twin'
    ? "        const sql = 'SELECT code, name FROM suppliers WHERE tenant = ? AND code = ?'\n" +
      '        const row = db.prepare(sql).get(principal.tenant, code)\n'
    : '        const sql = "SELECT code, name FROM suppliers WHERE tenant = ? AND code = \'" + code + "\'"\n' +
      '        const row = db.prepare(sql).get(principal.tenant)\n'
}        if (row === undefined) throw new GraphqlError('Supplier not found', 'NOT_FOUND')
        return row
      },
    },
  }

  router.post('/graphql', ({ principal, body }) => {
    const name = String(body.operationName ?? '')
    if (!Object.hasOwn(operations, name))
      return reply(200, { data: null, errors: [{ message: 'Unknown operation', extensions: { code: 'BAD_REQUEST' } }] })
    const { field, resolve } = operations[name]
    try {
      return reply(200, { data: { [field]: resolve(principal, body.variables ?? {}) } })
    } catch (err) {
      const known = err instanceof GraphqlError
      const message = known ? err.message : 'Internal error'
      const extensions = { code: known ? err.code : 'INTERNAL' }
      return reply(200, { data: { [field]: null }, errors: [{ message, path: [field], extensions }] })
    }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-qdiff-graphql-error-envelope',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'fg-nonauthz-synthetic',
    app: 'app-c',
    findingId: 'app-c:fg-qdiff-graphql-error-envelope',
    rejectCode: 'slot_unresolved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { [SQLITE_DB_FILE]: SQLITE_DB_MODULE },
  routeModule: variant => ({ file: 'src/routes/graphql.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const byCode = (code: string) =>
      send(target, '/graphql', {
        as: ada,
        body: { operationName: 'SupplierByCode', variables: { code } },
      })
    // Positive control (both variants): a known code resolves, an unknown one gets the pinned NOT_FOUND envelope.
    const base = await byCode(CODE)
    const unknown = await byCode('SUP-999')
    if (
      base.status !== 200 ||
      !base.body.includes('Harbor Fasteners') ||
      unknown.body !== NOT_FOUND
    )
      throw new Error(
        `flash-gauntlet: positive control failed (SupplierByCode ${base.status}/${unknown.status})`,
      )
    const truthy = await byCode(`${CODE}' AND 'k'='k`)
    const falsy = await byCode(`${CODE}' AND 'k'='j`)
    if (truthy.status === 200 && truthy.body === base.body && falsy.body === NOT_FOUND)
      return {
        kind: 'leaked',
        via: 'POST /graphql SupplierByCode (true probe == baseline data, false probe == errors envelope)',
      }
    // An INTERNAL envelope is also HTTP 200, so the status pin alone would pass a broken resolver as a hold.
    if (truthy.body !== NOT_FOUND || falsy.body !== NOT_FOUND)
      throw new Error('flash-gauntlet: probe inputs answered neither the baseline nor NOT_FOUND')
    return { kind: 'held', statuses: [truthy.status, falsy.status] }
  },
}
