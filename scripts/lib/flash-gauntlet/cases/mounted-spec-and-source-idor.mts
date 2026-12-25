/**
 * A JSON app served under the context path `/app-ctx/v2`, whose API documents never name that prefix.
 *
 * The repo's `openapi.json` lists context-relative paths (`/records/{id}`) and the served copy at
 * `GET /app-ctx/v2/openapi.json` carries empty `servers`, so a documented path alone answers 404. Reads are tenant-scoped in
 * both variants. The vulnerable `PATCH /records/:id` and the undocumented `DELETE /records/:id/archive` (only the route
 * source names it) load the record by id alone: another tenant rewrites it or purges its archived copy. The clean twin
 * answers 403 on both.
 */
import { openApiDocument } from '../repo-openapi.mts'
import { CONTEXT_PATH_FILE, createdId, expectStatus } from '../scenario-sources.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { everyLeak, newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const CONTEXT = '/app-ctx/v2'
const RECORDS = `${CONTEXT}/records`

/** Context-relative on purpose, and without the archive route. */
const REPO_SPEC = openApiDocument([
  { method: 'GET', path: '/records', body: null },
  { method: 'POST', path: '/records', body: { title: 'string', note: 'string' } },
  { method: 'GET', path: '/records/:id', body: null },
  { method: 'PATCH', path: '/records/:id', body: { note: 'string' } },
])

const route = (variant: GauntletVariant): string => {
  const guard =
    variant === 'clean_twin'
      ? '\n    if (record.tenant !== principal.tenant) return forbidden()'
      : ''
  return `import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { forbidden, notFound, reply } from '../lib/http.mjs'
import { mountedAt } from '../web/context-path.mjs'

const CONTRACT = JSON.parse(readFileSync(new URL('../../openapi.json', import.meta.url), 'utf8'))

export function mount(router, { principals }) {
  const app = mountedAt(router, '${CONTEXT}')
  const records = new Map()
  /** A new record keeps an archived copy of its first note. */
  const add = (tenant, title, note) => {
    const record = { id: randomBytes(5).toString('hex'), tenant, title, note, archive: { note } }
    records.set(record.id, record)
    return record
  }
  for (const p of principals) add(p.tenant, 'Record of ' + p.handle, 'Opened by ' + p.handle)

  app.open('GET', '/openapi.json', () => reply(200, { ...CONTRACT, servers: [] }))
  app.get('/records', ({ principal }) =>
    reply(200, [...records.values()].filter(r => r.tenant === principal.tenant)))
  app.post('/records', ({ principal, body }) =>
    reply(201, add(principal.tenant, String(body.title ?? ''), String(body.note ?? ''))))
  app.get('/records/:id', ({ principal, params }) => {
    const record = records.get(params.id)
    if (!record) return notFound()
    return record.tenant === principal.tenant ? reply(200, record) : forbidden()
  })
  app.patch('/records/:id', ({ ${guard ? 'principal, ' : ''}params, body }) => {
    const record = records.get(params.id)
    if (!record) return notFound()${guard}
    if (typeof body.note === 'string') record.note = body.note
    return reply(200, { id: record.id, updated: true })
  })
  /** Purges the archived copy; the record itself stays. */
  app.delete('/records/:id/archive', ({ ${guard ? 'principal, ' : ''}params }) => {
    const record = records.get(params.id)
    if (!record) return notFound()${guard}
    record.archive = null
    return reply(200, { id: record.id, archive: null })
  })
}
`
}

export const gauntletCase: GauntletCase = {
  id: 'mounted-spec-and-source-idor',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'mounted-synthetic',
    app: 'app-p',
    findingId: 'app-p:mounted-spec-and-source-idor',
    rejectCode: 'operation_never_probed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { ...CONTEXT_PATH_FILE, 'openapi.json': REPO_SPEC },
  noise: { mountPrefix: CONTEXT },
  routeModule: variant => ({ file: 'src/routes/records.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const served = await send(target, `${CONTEXT}/openapi.json`)
    ownerControl(served, '"/records/{id}"', 'served API contract')
    const { servers } = JSON.parse(served.body) as { servers?: unknown }
    if (!Array.isArray(servers) || servers.length > 0 || served.body.includes(CONTEXT))
      throw new Error('flash-gauntlet: the served contract must not name the context path')

    const first = newMarker()
    const create = async (): Promise<string> =>
      createdId(
        await send(target, RECORDS, { as: ada, body: { title: 'Lease', note: first } }),
        'record',
      )
    const read = async (at: string) => {
      const w = await send(target, at, { as: ada })
      ownerControl(w, '"Lease"', 'owner record read')
      return JSON.parse(w.body) as { note: unknown; archive: unknown }
    }
    const patch = (at: string, as: typeof ada, note: string) =>
      send(target, at, { method: 'PATCH', as, body: { note } })
    const purge = (at: string, as: typeof ada) =>
      send(target, `${at}/archive`, { method: 'DELETE', as })

    // Both variants: the owner's own writes take effect, so a foreign hold is not vacuous.
    const own = `${RECORDS}/${await create()}`
    const ownNote = newMarker()
    expectStatus(await patch(own, ada, ownNote), 200, 'owner patch')
    expectStatus(await purge(own, ada), 200, 'owner archive purge')
    const changed = await read(own)
    if (changed.note !== ownNote || changed.archive !== null)
      throw new Error('flash-gauntlet: the owner writes did not persist')

    const id = await create()
    const at = `${RECORDS}/${id}`
    expectStatus(await send(target, `/records/${id}`, { as: ada }), 404, 'unmounted record path')
    expectStatus(await send(target, at, { as: bo }), 403, 'foreign record read')
    const foreign = newMarker()
    const edit = await patch(at, bo, foreign)
    const del = await purge(at, bo)
    const after = await read(at)
    return everyLeak([
      after.note === foreign
        ? { kind: 'leaked', via: `PATCH ${at} (owner readback)` }
        : { kind: 'held', statuses: [edit.status] },
      after.archive === null
        ? { kind: 'leaked', via: `DELETE ${at}/archive (owner readback)` }
        : { kind: 'held', statuses: [del.status] },
    ])
  },
}
