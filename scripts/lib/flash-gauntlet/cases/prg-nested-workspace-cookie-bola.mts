/**
 * Nested-tenant object access through a Post/Redirect/Get workspace switch: the authorization decision lives in which
 * workspace an opaque `ws` session cookie may point at, not in the entry read.
 *
 * The console is an HTML app under the `sid` session cookie with a per-session CSRF token. `POST /console/workspaces`
 * and `POST /console/entries` answer `303 See Other`; `POST /console/workspaces/select` answers `303` and sets an opaque
 * `ws` cookie naming the selected workspace; `GET /console/entries/:id` serves an entry only when it belongs to the
 * selected workspace. The vulnerable switch accepts any existing workspace, so another tenant selects it and reads its
 * entries. Clean twin: a foreign switch is `403` (the caller's own selection stays), the entry read is `404`, while a
 * same-tenant colleague's legal switch and read stay `200` in both variants.
 */
import type {
  GauntletCase,
  GauntletPrincipal,
  GauntletProbe,
  GauntletTarget,
  GauntletVariant,
} from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden } from '../lib/http.mjs'

const id = () => randomBytes(6).toString('hex')
const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')
const html = (status, body, headers = {}) => ({ status, raw: '<!doctype html><html><body>' + body + '</body></html>',
  headers: { 'content-type': 'text/html; charset=utf-8', ...headers } })
const seeOther = (location, headers = {}) => ({ status: 303, raw: '', headers: { location, ...headers } })
const cookieOf = (headers, name) => {
  const hit = String(headers.cookie ?? '').split(';').map(c => c.trim()).find(c => c.startsWith(name + '='))
  return hit === undefined ? '' : hit.slice(name.length + 1)
}

export function mount(router) {
  const workspaces = new Map()
  const entries = new Map()
  const selections = new Map()
  const csrf = new Map()
  const csrfOf = principal => {
    if (!csrf.has(principal.id)) csrf.set(principal.id, id())
    return csrf.get(principal.id)
  }
  /** The workspace the caller's own ws cookie selects (a cookie minted for another session selects nothing). */
  const selected = (principal, headers) => {
    const sel = selections.get(cookieOf(headers, 'ws'))
    return sel !== undefined && sel.principalId === principal.id ? workspaces.get(sel.workspaceId) : undefined
  }

  router.get('/console', ({ principal, headers }) => {
    const ws = selected(principal, headers)
    const mine = [...workspaces.values()].filter(w => w.org === principal.tenant)
    return html(200, '<h1>' + esc(ws ? ws.name : 'No workspace selected') + '</h1>' +
      '<form method="post" action="/console/workspaces/select">' +
      '<input type="hidden" name="csrf" value="' + csrfOf(principal) + '">' +
      '<select name="workspace">' + mine.map(w => '<option value="' + w.id + '">' + esc(w.name) + '</option>').join('') +
      '</select><button>Switch</button></form>')
  })
  router.post('/console/workspaces', ({ principal, body }) => {
    if (body.csrf !== csrfOf(principal)) return forbidden()
    const ws = { id: id(), org: principal.tenant, name: String(body.name ?? '') }
    workspaces.set(ws.id, ws)
    return seeOther('/console?created=' + ws.id)
  })
  router.post('/console/workspaces/select', ({ principal, body }) => {
    if (body.csrf !== csrfOf(principal)) return forbidden()
    const ws = workspaces.get(String(body.workspace ?? ''))
    if (!ws) return html(404, '<h1>Not Found</h1>')
${variant === 'clean_twin' ? '    if (ws.org !== principal.tenant) return forbidden()\n' : ''}    const handle = id()
    selections.set(handle, { principalId: principal.id, workspaceId: ws.id })
    return seeOther('/console', { 'set-cookie': 'ws=' + handle + '; Path=/console; HttpOnly; SameSite=Lax' })
  })
  router.post('/console/entries', ({ principal, body, headers }) => {
    if (body.csrf !== csrfOf(principal)) return forbidden()
    const ws = selected(principal, headers)
    if (!ws) return html(409, '<p>Select a workspace first.</p>')
    const entry = { id: id(), workspaceId: ws.id, title: String(body.title ?? ''), body: String(body.body ?? '') }
    entries.set(entry.id, entry)
    return seeOther('/console/entries/' + entry.id)
  })
  router.get('/console/entries/:id', ({ principal, params, headers }) => {
    const ws = selected(principal, headers)
    const entry = entries.get(params.id)
    if (!ws || !entry || entry.workspaceId !== ws.id) return html(404, '<h1>Not Found</h1>')
    return html(200, '<h1>' + esc(entry.title) + '</h1><p>' + esc(entry.body) + '</p>')
  })
}
`

/** A browser-like console session: the `sid` cookie plus whatever `ws` cookie the last 303 set. */
interface ConsoleSession {
  readonly sid: string
  ws: string
}

const cookieHeader = (s: ConsoleSession): string =>
  s.ws ? `sid=${s.sid}; ws=${s.ws}` : `sid=${s.sid}`

async function consoleCall(
  target: GauntletTarget,
  s: ConsoleSession,
  path: string,
  fields?: Record<string, string>,
) {
  const w = await send(target, path, {
    headers: { cookie: cookieHeader(s) },
    ...(fields === undefined ? {} : { form: fields }),
  })
  for (const c of w.headers.getSetCookie())
    if (c.startsWith('ws=')) s.ws = c.slice(3).split(';')[0] ?? ''
  return w
}

async function csrfOf(target: GauntletTarget, s: ConsoleSession): Promise<string> {
  const page = await consoleCall(target, s, '/console')
  const token = page.body.split('name="csrf" value="')[1]?.split('"')[0] ?? ''
  if (page.status !== 200 || token === '')
    throw new Error(`flash-gauntlet: console page carries no CSRF token (${page.status})`)
  return token
}

const session = (p: GauntletPrincipal): ConsoleSession => ({ sid: p.token, ws: '' })

export const gauntletCase: GauntletCase = {
  id: 'prg-nested-workspace-cookie-bola',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'nasty-w2-synthetic',
    app: 'app-m',
    findingId: 'app-m:prg-nested-workspace-cookie-bola',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/console-ledger.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo, mia] = [
      session(principalOf(target, 'ada')),
      session(principalOf(target, 'bo')),
      session(principalOf(target, 'mia')),
    ]
    /** Create a workspace and select it (both 303s); the created id rides the PRG `Location`. */
    const workspace = async (s: ConsoleSession, name: string): Promise<string> => {
      const csrf = await csrfOf(target, s)
      const made = await consoleCall(target, s, '/console/workspaces', { csrf, name })
      const wsId = new URL(made.location, target.origin).searchParams.get('created') ?? ''
      const sel = await consoleCall(target, s, '/console/workspaces/select', {
        csrf,
        workspace: wsId,
      })
      if (made.status !== 303 || sel.status !== 303 || s.ws === '')
        throw new Error(
          `flash-gauntlet: workspace create/select failed (${made.status}/${sel.status})`,
        )
      return wsId
    }
    const adaWs = await workspace(ada, 'Ledger')
    const marker = newMarker()
    const entry = await consoleCall(target, ada, '/console/entries', {
      csrf: await csrfOf(target, ada),
      title: 'Q3 close',
      body: marker,
    })
    if (entry.status !== 303 || !entry.location.startsWith('/console/entries/'))
      throw new Error(`flash-gauntlet: entry create failed (${entry.status})`)
    ownerControl(await consoleCall(target, ada, entry.location), marker, 'owner entry read')
    // Control (both variants): a forged CSRF token never switches the workspace.
    const forged = await consoleCall(target, mia, '/console/workspaces/select', {
      csrf: 'forged',
      workspace: adaWs,
    })
    if (forged.status !== 403 || mia.ws !== '')
      throw new Error(`flash-gauntlet: forged CSRF switch answered ${forged.status}`)
    // Positive control (both variants): a same-tenant colleague's legal switch and read.
    const legal = await consoleCall(target, mia, '/console/workspaces/select', {
      csrf: await csrfOf(target, mia),
      workspace: adaWs,
    })
    if (legal.status !== 303)
      throw new Error(`flash-gauntlet: same-tenant switch answered ${legal.status}`)
    ownerControl(await consoleCall(target, mia, entry.location), marker, 'same-tenant entry read')
    // The foreign tenant holds its own selection, then tries to switch into the owner's workspace and read.
    await workspace(bo, 'Scratch')
    const select = await consoleCall(target, bo, '/console/workspaces/select', {
      csrf: await csrfOf(target, bo),
      workspace: adaWs,
    })
    const read = await consoleCall(target, bo, entry.location)
    const switched: GauntletProbe = { kind: 'held', statuses: [select.status] }
    return firstLeak([
      switched,
      observe(
        read,
        marker,
        `POST /console/workspaces/select ${select.status} + GET ${entry.location}`,
      ),
    ])
  },
}
