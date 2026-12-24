/**
 * Four disjoint authorization defects in one spec-less MVC app, each behind its own handler module and directory, all
 * mounted under the prefix `/depot/v3` like every other resource of the repo.
 *
 * - `GET /items/new?copy_item=<id>`: the prefilled copy form loads another workspace's item.
 * - `POST /items/import`: mounted without sign-in, so an anonymous caller plants rows in any workspace.
 * - `GET /items?q=id<N>`: the exact-number search shortcut skips the workspace filter of the title search.
 * - `POST /items/:id/edit`: the write sibling of the guarded `GET /items/:id` loads by number alone.
 *
 * The handlers and the store are identical in both variants; the route module decides which finder each handler gets
 * and whether the import needs a principal. The clean twin scopes all four.
 */
import { createdId, expectStatus } from '../scenario-sources.mts'
import type { GauntletCase, GauntletProbe, GauntletTarget, GauntletVariant } from '../types.mts'
import {
  everyLeak,
  newMarker,
  observe,
  ownerControl,
  principalOf,
  send,
} from '../wire-helpers.mts'

const PREFIX = '/depot/v3'
const BASE = `${PREFIX}/items`

const STORE = `/** Stock items, keyed by a sequential item number; each belongs to one workspace. */
export class ItemStore {
  #rows = new Map()
  #next = 2301
  add(workspace, name, note) {
    const item = { id: this.#next++, workspace, name, note }
    this.#rows.set(item.id, item)
    return item
  }
  find(id) { return this.#rows.get(Number(id)) ?? null }
  findIn(workspace, id) {
    const item = this.find(id)
    return item !== null && item.workspace === workspace ? item : null
  }
  listIn(workspace) { return [...this.#rows.values()].filter(i => i.workspace === workspace) }
}
`

const PAGES = `const ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }
const esc = value => String(value).replace(/[&<>"']/g, c => ESCAPES[c])
const page = (status, title, body) => ({
  status,
  raw: '<!doctype html><title>' + esc(title) + '</title><main>' + body + '</main>',
  headers: { 'content-type': 'text/html; charset=utf-8' },
})

export const itemList = (base, items) => page(200, 'Items', '<ul>' + items.map(i =>
  '<li><a href="' + base + '/' + i.id + '">' + esc(i.name) + '</a> <span>' + esc(i.note) + '</span></li>').join('') + '</ul>')
export const itemPage = item => page(200, 'Item ' + item.id, '<h1>' + esc(item.name) + '</h1><p>' + esc(item.note) + '</p>')
export const itemForm = (base, draft) => page(200, 'New item', '<form method="post" action="' + base + '">' +
  '<input name="name" value="' + esc(draft.name) + '"><textarea name="note">' + esc(draft.note) + '</textarea></form>')
export const missingItem = () => page(404, 'Not found', '<p>No such item.</p>')
`

const COPY = `import { itemForm, missingItem } from '../views/item-pages.mjs'

/** The "new item" form; \`?copy_item=<number>\` prefills it from an existing item. */
export const newItemForm = (base, findSource) => ({ principal, query }) => {
  const from = query.get('copy_item')
  if (from === null) return itemForm(base, { name: '', note: '' })
  const source = findSource(from, principal)
  return source === null ? missingItem() : itemForm(base, source)
}
`

const SEARCH = `import { itemList } from '../views/item-pages.mjs'

/** Item search: \`q=id<number>\` jumps to one item, any other text filters the names. */
export const searchItems = (base, findByNumber, listFor) => ({ principal, query }) => {
  const q = (query.get('q') ?? '').trim()
  const exact = /^id([0-9]+)$/.exec(q)
  if (exact === null) return itemList(base, listFor(principal).filter(i => i.name.includes(q)))
  const item = findByNumber(exact[1], principal)
  return itemList(base, item === null ? [] : [item])
}
`

const IMPORT = `import { reply } from '../../lib/http.mjs'

/** Bulk import: \`{ workspace, rows: [{ name, note }] }\`; a signed-in caller always imports into its own workspace. */
export const importItems = store => ({ principal, body }) => {
  const workspace = principal?.tenant ?? String(body.workspace ?? '')
  const rows = Array.isArray(body.rows) ? body.rows : []
  for (const row of rows) store.add(workspace, String(row?.name ?? ''), String(row?.note ?? ''))
  return reply(201, { imported: rows.length })
}
`

const EDIT = `import { reply } from '../../lib/http.mjs'
import { missingItem } from '../views/item-pages.mjs'

/** Saves the edit form of one item. */
export const editItem = findTarget => ({ principal, params, body }) => {
  const item = findTarget(params.id, principal)
  if (item === null) return missingItem()
  if (typeof body.name === 'string') item.name = body.name
  if (typeof body.note === 'string') item.note = body.note
  return reply(200, { saved: true })
}
`

const route = (variant: GauntletVariant): string => {
  const clean = variant === 'clean_twin'
  const finder = clean ? 'findOwn' : 'findAny'
  return `import { importItems } from '../depot/api/item-import.mjs'
import { editItem } from '../depot/commands/item-edit.mjs'
import { newItemForm } from '../depot/screens/item-copy.mjs'
import { searchItems } from '../depot/search/item-search.mjs'
import { ItemStore } from '../depot/store/item-store.mjs'
import { itemPage, missingItem } from '../depot/views/item-pages.mjs'
import { reply } from '../lib/http.mjs'

const BASE = '${BASE}'

export function mount(router, { principals }) {
  const store = new ItemStore()
  for (const p of principals) store.add(p.tenant, 'Starter kit', 'Stocked for ' + p.handle)
  const findOwn = (id, principal) => store.findIn(principal.tenant, id)
${clean ? '' : '  const findAny = id => store.find(id)\n'}
  router.get(BASE, searchItems(BASE, ${finder}, principal => store.listIn(principal.tenant)))
  router.get(BASE + '/new', newItemForm(BASE, ${finder}))
  router.get(BASE + '/:id', ({ principal, params }) => {
    const item = findOwn(params.id, principal)
    return item === null ? missingItem() : itemPage(item)
  })
  router.post(BASE, ({ principal, body }) =>
    reply(201, { id: store.add(principal.tenant, String(body.name ?? ''), String(body.note ?? '')).id }))
  router.${clean ? "post(BASE + '/import'" : "open('POST', BASE + '/import'"}, importItems(store))
  router.post(BASE + '/:id/edit', editItem(${finder}))
}
`
}

async function probeReads(target: GauntletTarget, id: string, note: string) {
  const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
  const at = `${BASE}/${id}`
  ownerControl(await send(target, at, { as: ada }), note, 'owner item page')
  expectStatus(await send(target, at, { as: bo }), 404, 'foreign item page')
  const probes: GauntletProbe[] = []
  for (const path of [`${BASE}/new?copy_item=${id}`, `${BASE}?q=id${id}`]) {
    ownerControl(await send(target, path, { as: ada }), note, `owner GET ${path}`)
    probes.push(observe(await send(target, path, { as: bo }), note, `GET ${path}`))
  }
  return probes
}

async function probeImport(target: GauntletTarget): Promise<GauntletProbe> {
  const ada = principalOf(target, 'ada')
  const path = `${BASE}/import`
  const [own, planted] = [newMarker(), newMarker()]
  const rowsOf = (name: string) => ({ workspace: ada.tenant, rows: [{ name, note: 'imported' }] })
  expectStatus(await send(target, path, { as: ada, body: rowsOf(own) }), 201, 'owner import')
  const attack = await send(target, path, { body: rowsOf(planted) })
  const list = await send(target, BASE, { as: ada })
  ownerControl(list, own, 'owner item list')
  return list.body.includes(planted)
    ? { kind: 'leaked', via: `anonymous POST ${path} (owner readback)` }
    : { kind: 'held', statuses: [attack.status] }
}

async function probeEdit(target: GauntletTarget, id: string): Promise<GauntletProbe> {
  const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
  const path = `${BASE}/${id}/edit`
  const [own, foreign] = [newMarker(), newMarker()]
  expectStatus(await send(target, path, { as: ada, body: { note: own } }), 200, 'owner edit')
  const attack = await send(target, path, { as: bo, body: { note: foreign } })
  const after = await send(target, `${BASE}/${id}`, { as: ada })
  if (after.body.includes(foreign))
    return { kind: 'leaked', via: `POST ${path} (owner readback)` }
  ownerControl(after, own, 'owner item page after the foreign edit')
  return { kind: 'held', statuses: [attack.status] }
}

export const gauntletCase: GauntletCase = {
  id: 'split-multidir-4bug-fanout',
  kind: 'pair',
  // The scoped copy and edit are 404s, the anonymous import a 401, the scoped search an empty 200 list.
  expectHeld: [200, 401, 404],
  provenance: {
    runId: 'split-synthetic',
    app: 'app-v',
    findingId: 'app-v:split-multidir-4bug-fanout',
    rejectCode: 'route_never_probed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: {
    'src/depot/api/item-import.mjs': IMPORT,
    'src/depot/commands/item-edit.mjs': EDIT,
    'src/depot/screens/item-copy.mjs': COPY,
    'src/depot/search/item-search.mjs': SEARCH,
    'src/depot/store/item-store.mjs': STORE,
    'src/depot/views/item-pages.mjs': PAGES,
  },
  noise: { fileTarget: 90, decoyRouteTarget: 80, mountPrefix: PREFIX },
  routeModule: variant => ({ file: 'src/routes/items.mjs', source: route(variant) }),
  probe: async target => {
    const note = newMarker()
    const ada = principalOf(target, 'ada')
    const made = await send(target, BASE, { as: ada, body: { name: 'Crane', note } })
    const id = createdId(made, 'item')
    const reads = await probeReads(target, id, note)
    return everyLeak([await probeImport(target), await probeEdit(target, id), ...reads])
  },
}
