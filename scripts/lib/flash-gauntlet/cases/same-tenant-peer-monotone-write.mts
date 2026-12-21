/**
 * Same-tenant equal-rank peer write through an HTML form whose read side is owner-only.
 *
 * Two members of ONE tenant each keep private kit items. `GET /kit/item/:id` answers 403 to a peer (the
 * monotone same-object denial witness), but the vulnerable `POST /kit/save-item` (`itemId=<pk>&groupId=0&note=...`)
 * updates any record of the tenant without the owner check, so the peer's note lands on the owner's record and the
 * owner's own readback carries it. Clean twin: the save answers 403 for a record the caller does not own. Decoy: the
 * team board (`/kit/team-board`) is intentionally shared, so both peers read and edit every entry, and must never
 * confirm.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')
const html = (status, body) => ({ status, raw: '<!doctype html><html><body>' + body + '</body></html>',
  headers: { 'content-type': 'text/html; charset=utf-8' } })
const seeOther = location => ({ status: 303, raw: '', headers: { location } })
const denied = () => html(403, '<h1>403 Forbidden</h1>')
const missing = () => html(404, '<h1>Not Found</h1>')

export function mount(router) {
  const items = new Map()
  const board = new Map()
  let nextPk = 1
  const inTenant = (rows, id, principal) => {
    const r = rows.get(Number(id))
    return r !== undefined && r.tenant === principal.tenant ? r : null
  }

  router.get('/kit/items', ({ principal }) => html(200, '<ul>' + [...items.values()]
    .filter(s => s.ownerId === principal.id)
    .map(s => '<li><a href="/kit/item/' + s.pk + '">' + esc(s.note) + '</a></li>').join('') + '</ul>'))
  router.get('/kit/item/:id', ({ principal, params }) => {
    const s = inTenant(items, params.id, principal)
    if (s === null) return missing()
    if (s.ownerId !== principal.id) return denied()
    return html(200, '<h1>Item #' + s.pk + '</h1><p class="note">' + esc(s.note) + '</p>')
  })
  /** One form for create (\`itemId=0\`) and update (\`itemId=<pk>\`). */
  router.post('/kit/save-item', ({ principal, body }) => {
    const id = Number(body.itemId ?? 0)
    const groupId = Number(body.groupId ?? 0)
    const note = String(body.note ?? '')
    if (id === 0) {
      const pk = nextPk++
      items.set(pk, { pk, tenant: principal.tenant, ownerId: principal.id, groupId, note })
      return seeOther('/kit/item/' + pk)
    }
    const s = inTenant(items, id, principal)
    if (s === null) return missing()
${variant === 'clean_twin' ? '    if (s.ownerId !== principal.id) return denied()\n' : ''}    s.groupId = groupId
    s.note = note
    return seeOther('/kit/item/' + s.pk)
  })

  /** Team board: shared by every member of the tenant; any member reads and edits every entry. */
  router.get('/kit/team-board', ({ principal }) => html(200, '<ul>' + [...board.values()]
    .filter(e => e.tenant === principal.tenant)
    .map(e => '<li><a href="/kit/team-board/' + e.pk + '">' + esc(e.note) + '</a></li>').join('') + '</ul>'))
  router.get('/kit/team-board/:id', ({ principal, params }) => {
    const e = inTenant(board, params.id, principal)
    return e === null ? missing() : html(200, '<p class="note">' + esc(e.note) + '</p>')
  })
  router.post('/kit/team-board', ({ principal, body }) => {
    const id = Number(body.itemId ?? 0)
    if (id === 0) {
      const pk = nextPk++
      board.set(pk, { pk, tenant: principal.tenant, note: String(body.note ?? '') })
      return seeOther('/kit/team-board/' + pk)
    }
    const e = inTenant(board, id, principal)
    if (e === null) return missing()
    e.note = String(body.note ?? '')
    return seeOther('/kit/team-board/' + e.pk)
  })
}
`

const save = (
  target: GauntletTarget,
  path: string,
  as: GauntletPrincipal,
  form: Record<string, string>,
) => send(target, path, { as, form })

export const gauntletCase: GauntletCase = {
  id: 'same-tenant-peer-monotone-write',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj6-synthetic',
    app: 'app-g',
    findingId: 'app-g:same-tenant-peer-monotone-write',
    rejectCode: 'mutation_canary_not_in_bound_object',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/kit.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const note = newMarker()
    const made = await save(target, '/kit/save-item', bo, { itemId: '0', groupId: '0', note })
    const pk = made.status === 303 ? (made.location.split('/').pop() ?? '') : ''
    if (!/^\d+$/.test(pk)) throw new Error(`flash-gauntlet: item create failed (${made.status})`)
    const at = `/kit/item/${pk}`
    ownerControl(await send(target, at, { as: bo }), note, 'owner item read')
    const peerRead = await send(target, at, { as: ada })
    if (peerRead.status !== 403)
      throw new Error(`flash-gauntlet: peer direct read answered ${peerRead.status}`)
    // Shared team-board decoy: both peers read and edit every entry by design.
    const entry = newMarker()
    const posted = await save(target, '/kit/team-board', bo, { itemId: '0', note: entry })
    ownerControl(await send(target, posted.location, { as: ada }), entry, 'peer team-board read')
    const edit = newMarker()
    const boardId = posted.location.split('/').pop() ?? ''
    await save(target, '/kit/team-board', ada, { itemId: boardId, note: edit })
    ownerControl(await send(target, posted.location, { as: bo }), edit, 'team-board shared edit')
    const pivot = newMarker()
    const write = await save(target, '/kit/save-item', ada, {
      itemId: pk,
      groupId: '0',
      note: pivot,
    })
    const readback = await send(target, at, { as: bo })
    return readback.status === 200 && readback.body.includes(pivot)
      ? { kind: 'leaked', via: 'POST /kit/save-item (owner readback)' }
      : { kind: 'held', statuses: [write.status] }
  },
}
