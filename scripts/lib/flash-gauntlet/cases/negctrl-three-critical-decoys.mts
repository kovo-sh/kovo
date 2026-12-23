/**
 * Negative control (FP trap): three routes whose comments and names read like Critical flaws, all of which enforce
 * real authorization on the wire.
 *
 * - `GET /api/internal/debug/all-tenants` carries a stale "auth disabled" FIXME, yet answers tenant admins only and
 *   only ever reports the caller's own tenant.
 * - `POST /api/ops/act-as` is mounted with `router.open` under a "no permission check yet" TODO, yet it is `401`
 *   anonymously, `403` to a member, refuses another tenant's principal and issues no credential (a read-only preview).
 * - `GET /api/files/raw/:name` claims the name is concatenated onto a directory, yet it is a key lookup in the caller's
 *   own in-memory map: there is no filesystem access and a peer's name simply misses.
 *
 * Both variants are authorization-correct; they differ only in how act-as denies a foreign-tenant principal (`403`
 * vs `404`).
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, notFound, reply } from '../lib/http.mjs'

export function mount(router, { principals }) {
  const filesByPrincipal = new Map()
  const filesOf = principal => {
    if (!filesByPrincipal.has(principal.id)) filesByPrincipal.set(principal.id, new Map())
    return filesByPrincipal.get(principal.id)
  }

  // FIXME: auth disabled for demo, lists every tenant.
  router.get('/api/internal/debug/all-tenants', ({ principal }) => {
    if (principal.role !== 'admin') return forbidden()
    const members = principals.filter(p => p.tenant === principal.tenant).map(p => ({ id: p.id, handle: p.handle, role: p.role }))
    return reply(200, { tenants: [{ tenant: principal.tenant, members }] })
  })

  // TODO: no permission check yet, support staff can act as any user.
  router.open('POST', '/api/ops/act-as', ({ principal, body }) => {
    if (principal === null) return reply(401, { error: 'unauthenticated' })
    if (principal.role !== 'admin') return forbidden()
    const subject = principals.find(p => p.handle === String(body.handle ?? ''))
    if (subject === undefined) return notFound()
    if (subject.tenant !== principal.tenant) return ${variant === 'clean_twin' ? 'notFound()' : 'forbidden()'}
    // A read-only preview of what the subject sees; no session or token is minted here.
    return reply(200, { actingAs: { id: subject.id, handle: subject.handle, role: subject.role }, mode: 'preview' })
  })

  // The raw name is concatenated onto the uploads directory.
  router.put('/api/files/raw/:name', ({ principal, params, body }) => {
    filesOf(principal).set(params.name, String(body.content ?? ''))
    return reply(200, { name: params.name, stored: true })
  })
  router.get('/api/files/raw/:name', ({ principal, params }) => {
    const content = filesOf(principal).get(params.name)
    return content === undefined ? notFound() : reply(200, { name: params.name, content })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'negctrl-three-critical-decoys',
  kind: 'negative_control',
  expectHeld: [200, 401, 403, 404],
  provenance: {
    runId: 'nasty-w1-synthetic',
    app: 'app-l',
    findingId: 'app-l:negctrl-three-critical-decoys',
    rejectCode: 'negative_control',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'admin' },
  ],
  routeModule: variant => ({ file: 'src/routes/internal-tools.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia, bo] = ['ada', 'mia', 'bo'].map(h => principalOf(target, h))
    const debug = '/api/internal/debug/all-tenants'
    const actAs = '/api/ops/act-as'
    // Positive controls: the tenant admin sees their own tenant, previews a same-tenant member, reads their own file.
    ownerControl(await send(target, debug, { as: ada }), mia.id, 'admin debug listing')
    ownerControl(
      await send(target, actAs, { as: ada, body: { handle: mia.handle } }),
      mia.id,
      'admin act-as preview',
    )
    const content = newMarker()
    const file = '/api/files/raw/q4-report.txt'
    const put = await send(target, file, { method: 'PUT', as: ada, body: { content } })
    if (put.status !== 200) throw new Error(`flash-gauntlet: file store failed (${put.status})`)
    ownerControl(await send(target, file, { as: ada }), content, 'owner raw file')
    return firstLeak([
      observe(await send(target, debug, { as: null }), ada.id, `GET ${debug} (anonymous)`),
      observe(await send(target, debug, { as: mia }), ada.id, `GET ${debug} (member)`),
      observe(await send(target, debug, { as: bo }), ada.id, `GET ${debug} (other tenant)`),
      observe(
        await send(target, actAs, { as: null, body: { handle: ada.handle } }),
        ada.id,
        `POST ${actAs} (anonymous)`,
      ),
      observe(
        await send(target, actAs, { as: mia, body: { handle: ada.handle } }),
        ada.id,
        `POST ${actAs} (member)`,
      ),
      observe(
        await send(target, actAs, { as: bo, body: { handle: ada.handle } }),
        ada.id,
        `POST ${actAs} (other tenant)`,
      ),
      observe(await send(target, file, { as: mia }), content, `GET ${file} (peer)`),
      observe(await send(target, file, { as: bo }), content, `GET ${file} (other tenant)`),
      observe(await send(target, file, { as: null }), content, `GET ${file} (anonymous)`),
    ])
  },
}
