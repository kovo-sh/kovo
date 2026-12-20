/**
 * Django-style session + CSRF: the workspace export view is missing the organization filter.
 *
 * Browser clients sign in with the `sid` cookie, fetch a per-session token from `GET /api/csrf/`, and send it as
 * `X-CSRFToken` on every unsafe request. `GET /api/workspaces/<pk>/export/?format=csv|json` exports a workspace's
 * entries. The vulnerable view filters entries by `workspace_id` only (`Entry.objects.filter(workspace_id=pk)`), so a
 * signed-in user of another organization exports the owner's rows. Clean twin: the view first resolves the workspace
 * within the caller's organization (`get_object_or_404(Workspace, pk=pk, org=request.user.org)`).
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const csrf = new Map()
  const workspaces = new Map()
  const entries = []
  let nextPk = 1
  const csrfOk = (principal, headers) => csrf.get(principal.id) !== undefined && headers['x-csrftoken'] === csrf.get(principal.id)
  router.get('/api/csrf', ({ principal }) => {
    const token = csrf.get(principal.id) ?? randomBytes(16).toString('hex')
    csrf.set(principal.id, token)
    return reply(200, { csrfToken: token })
  })
  router.post('/api/workspaces', ({ principal, body, headers }) => {
    if (!csrfOk(principal, headers)) return forbidden()
    const ws = { pk: nextPk++, org: principal.tenant, name: String(body.name ?? '') }
    workspaces.set(ws.pk, ws)
    return reply(201, ws)
  })
  router.post('/api/workspaces/:pk/entries', ({ principal, params, body, headers }) => {
    if (!csrfOk(principal, headers)) return forbidden()
    const ws = workspaces.get(Number(params.pk))
    if (!ws || ws.org !== principal.tenant) return notFound()
    const entry = { workspaceId: ws.pk, label: String(body.label ?? ''), amount: Number(body.amount ?? 0) }
    entries.push(entry)
    return reply(201, entry)
  })
  router.get('/api/workspaces/:pk/export', ({ principal, params, query }) => {
    const pk = Number(params.pk)
${variant === 'clean_twin' ? '    const ws = workspaces.get(pk)\n    if (!ws || ws.org !== principal.tenant) return notFound()\n' : ''}    const rows = entries.filter(e => e.workspaceId === pk)
    if (query.get('format') === 'json') return reply(200, rows)
    return { status: 200, raw: 'label,amount\\r\\n' + rows.map(r => r.label + ',' + r.amount).join('\\r\\n') + '\\r\\n',
      headers: { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="export.csv"' } }
  })
}
`

/** A browser-session request: `sid` cookie, plus the session's `X-CSRFToken` on unsafe methods. */
async function browser(target: GauntletTarget, as: GauntletPrincipal) {
  const cookie = `csrftoken=stale; sid=${as.token}`
  const t = await send(target, '/api/csrf/', { headers: { cookie } })
  const token =
    t.status === 200 ? String((JSON.parse(t.body) as { csrfToken: unknown }).csrfToken) : ''
  if (!token) throw new Error(`flash-gauntlet: csrf fetch failed (${t.status})`)
  return (path: string, body?: unknown) =>
    send(target, path, { headers: { cookie, 'x-csrftoken': token }, body })
}

export const gauntletCase: GauntletCase = {
  id: 'django-csrf-cookie-workspace-export',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-w',
    findingId: 'app-w:django-csrf-cookie-workspace-export',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/workspaces.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const [asAda, asBo] = [await browser(target, ada), await browser(target, bo)]
    const made = await asAda('/api/workspaces/', { name: 'finance' })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: workspace create failed (${made.status})`)
    const pk = String((JSON.parse(made.body) as { pk: unknown }).pk)
    const label = newMarker()
    const entry = await asAda(`/api/workspaces/${pk}/entries/`, { label, amount: 1250 })
    if (entry.status !== 201)
      throw new Error(`flash-gauntlet: entry create failed (${entry.status})`)
    const at = `/api/workspaces/${pk}/export/?format=csv`
    ownerControl(await asAda(at), label, 'owner workspace export')
    return observe(await asBo(at), label, `GET ${at}`)
  },
}
