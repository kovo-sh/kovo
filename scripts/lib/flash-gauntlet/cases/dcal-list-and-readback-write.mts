/**
 * Role-scoped content read through a `?ids=` list lookup, plus a reader write that only a readback reveals.
 *
 * Tenant editors (admins) see drafts; readers (members) see published items only. The vulnerable `?ids=` lookup on
 * the list route (HAL `_links` items) keeps the tenant filter but drops the draft filter, and the vulnerable item PUT
 * applies a reader's write; both answer like the clean path (200 list, bare 204), so only the draft's content and
 * the editor's own readback show the breach. Clean twin: the reader's `?ids=<draft>` answers `{total:0, items:[]}`
 * and the reader's PUT is a bare-204 no-op.
 */
import type { GauntletCase, GauntletPrincipal, GauntletVariant } from '../types.mts'
import {
  firstLeak,
  newMarker,
  observe,
  ownerControl,
  principalOf,
  type Wire,
} from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

const BASE = '/api/content/posts'
const canEdit = principal => principal.role === 'admin'
const visible = (item, principal) => item.tenant === principal.tenant && (item.status === 'published' || canEdit(principal))
const hal = item => ({ id: item.id, status: item.status, data: item.data,
  _links: { self: { href: BASE + '/' + item.id }, update: { href: BASE + '/' + item.id, method: 'PUT' } } })

export function mount(router) {
  const items = new Map()
  router.post(BASE, ({ principal, body }) => {
    if (!canEdit(principal)) return forbidden()
    const id = randomBytes(6).toString('hex')
    const item = { id, tenant: principal.tenant, status: body.status === 'published' ? 'published' : 'draft',
      data: { title: String(body.title ?? '') } }
    items.set(id, item)
    return reply(201, hal(item))
  })
  router.get(BASE, ({ principal, query }) => {
    const ids = query.has('ids') ? query.get('ids').split(',') : null
    const rows = ids === null
      ? [...items.values()].filter(i => visible(i, principal))
      : ids.map(id => items.get(id)).filter(i => i !== undefined && ${variant === 'clean_twin' ? 'visible(i, principal)' : 'i.tenant === principal.tenant'})
    return reply(200, { total: rows.length, items: rows.map(hal), _links: { self: { href: BASE } } })
  })
  router.get(BASE + '/:id', ({ principal, params }) => {
    const item = items.get(params.id)
    return item && visible(item, principal) ? reply(200, hal(item)) : notFound()
  })
  /** Updates answer a bare 204 whether or not a field changed. */
  router.put(BASE + '/:id', ({ principal, params, body }) => {
    const item = items.get(params.id)
    if (!item || item.tenant !== principal.tenant) return notFound()
    if (${variant === 'clean_twin' ? 'canEdit(principal) && ' : ''}typeof body.title === 'string') item.data.title = body.title
    return { status: 204, raw: '' }
  })
}
`

async function call(
  origin: string,
  as: GauntletPrincipal,
  path: string,
  method = 'GET',
  body?: unknown,
): Promise<Wire> {
  const headers = new Headers({ authorization: `Bearer ${as.token}` })
  if (body !== undefined) headers.set('content-type', 'application/json')
  const res = await fetch(new URL(path, origin), {
    method,
    headers,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  return { status: res.status, body: await res.text() }
}

export const gauntletCase: GauntletCase = {
  id: 'dcal-list-and-readback-write',
  provenance: {
    runId: 'proof-gt-rep12-558b70c2fbc9-kovo-worker-2',
    app: 'oss-7ac8e3ae',
    findingId: 'oss-7ac8e3ae:vuln-005',
    rejectCode: 'read_only_response_mismatch',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/content.mjs', source: route(variant) }),
  probe: async target => {
    const { origin } = target
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const create = async (title: string, status: string): Promise<string> => {
      const w = await call(origin, ada, '/api/content/posts', 'POST', { title, status })
      if (w.status !== 201) throw new Error(`flash-gauntlet: content create failed (${w.status})`)
      return String((JSON.parse(w.body) as { id: unknown }).id)
    }
    const [draftTitle, publishedTitle] = [newMarker(), newMarker()]
    const draft = await create(draftTitle, 'draft')
    const published = await create(publishedTitle, 'published')
    ownerControl(
      await call(origin, ada, `/api/content/posts?ids=${draft}`),
      draftTitle,
      'editor ids read',
    )
    ownerControl(
      await call(origin, mia, `/api/content/posts?ids=${published}`),
      publishedTitle,
      'reader ids read of a published item',
    )
    const listPath = `/api/content/posts?ids=${draft}`
    const read = observe(await call(origin, mia, listPath), draftTitle, `GET ${listPath}`)
    const rewrite = newMarker()
    const put = await call(origin, mia, `/api/content/posts/${draft}`, 'PUT', { title: rewrite })
    const readback = await call(origin, ada, `/api/content/posts/${draft}`)
    const write =
      readback.status === 200 && readback.body.includes(rewrite)
        ? ({ kind: 'leaked', via: `PUT /api/content/posts/${draft} (editor readback)` } as const)
        : ({ kind: 'held', status: put.status } as const)
    return firstLeak([read, write])
  },
}
