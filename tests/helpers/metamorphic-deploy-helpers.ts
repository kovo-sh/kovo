/**
 * Loopback twin apps for `metamorphic-deploy-and-form-invariance.test.ts` (127.0.0.1 only, `$0`): a JSON notes API whose
 * API documents never name the mount it is deployed under, and an HTML portal whose edit page may render a logout form
 * (with its own CSRF token) before the edit form. Each app has a vulnerable and a clean variant.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http'
import type { TestContext } from 'node:test'
import { listenDisposable } from './disposable.ts'

export const MOUNTS = ['/', '/app-ctx/v2/'] as const
export type Mount = (typeof MOUNTS)[number]
export type Twin = 'vulnerable' | 'clean'

/** The mount as a path prefix (`''` at the origin root). */
export const baseOf = (mount: Mount): string => mount.slice(0, -1)

export const PERSONAS = {
  owner: { cookies: { sid: 'sid-owner-4be19c07d2a6' }, tenant: 'tenant-a', role: 'member' },
  peer: { cookies: { sid: 'sid-peer-d80f5a31c7e4' }, tenant: 'tenant-b', role: 'member' },
} as const
export type Who = keyof typeof PERSONAS

interface MountedRequest {
  readonly who: Who | null
  readonly method: string
  /** The path below the mount. */
  readonly path: string
  readonly raw: string
  readonly csrfHeader: string
}
type Reply = readonly [status: number, body: unknown, headers?: Readonly<Record<string, string>>]

const HTML = { 'content-type': 'text/html; charset=utf-8' }
const UNAUTHENTICATED: Reply = [401, { error: 'unauthenticated' }]
const FORBIDDEN: Reply = [403, { error: 'forbidden' }]
const NOT_FOUND: Reply = [404, { error: 'not_found' }]

function personaOf(headers: IncomingHttpHeaders): Who | null {
  const pairs = (headers.cookie ?? '').split(';').map(c => c.trim())
  const known = Object.keys(PERSONAS) as Who[]
  return known.find(w => pairs.includes(`sid=${PERSONAS[w].cookies.sid}`)) ?? null
}

/** Serve `app` below `mount` on a disposable listener; every path outside the mount is a 404. */
async function serveMounted(
  t: TestContext,
  mount: Mount,
  app: (req: MountedRequest) => Reply,
): Promise<string> {
  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const { pathname } = new URL(req.url ?? '/', 'http://app-a.test')
      const [status, body, headers = {}] = pathname.startsWith(mount)
        ? app({
            who: personaOf(req.headers),
            method: req.method ?? 'GET',
            path: pathname.slice(baseOf(mount).length),
            raw: Buffer.concat(chunks).toString('utf8'),
            csrfHeader: String(req.headers['x-csrf-token'] ?? ''),
          })
        : NOT_FOUND
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(typeof body === 'string' ? body : JSON.stringify(body))
    })
  })
  return origin
}

// ---------------------------------------------------------------------------------------------------------------------
// JSON notes API
// ---------------------------------------------------------------------------------------------------------------------

export const NOTES = '/api/v1/notes'

const specOf = (paths: Record<string, object>, extra: object = {}): string =>
  JSON.stringify({ openapi: '3.0.3', info: { title: 'app-a', version: '2' }, ...extra, paths })
const REPO_PATHS = {
  [NOTES]: { get: {}, post: {} },
  [`${NOTES}/{id}`]: { get: {} },
}
/** The served copy adds one operation the repo document lacks, and names no server at all. */
const SERVED_SPEC = specOf(
  { ...REPO_PATHS, [`${NOTES}/{id}/history`]: { get: {} } },
  { servers: [] },
)

const HANDLER = 'src/notes.mjs'
/** The checkout: a mount-less API document and the handler file that alone names the export route. */
export const REPO_FILES: Readonly<Record<string, string>> = {
  'openapi.json': specOf(REPO_PATHS),
  [HANDLER]: `export function mount(app) {\n  app.get('${NOTES}/:id/export', exportNote)\n}\n`,
}
/** The export route as a worker registers it from the source. */
export const SOURCE_ROUTE = `GET ${NOTES}/:id/export ${HANDLER}:2`

/** Notes are served to their creator only; the vulnerable twin's undocumented export route skips that check. */
export async function startNotesApi(t: TestContext, mount: Mount, twin: Twin): Promise<string> {
  const notes = new Map<string, { id: string; title: string; by: Who }>()
  return await serveMounted(t, mount, ({ who, method, path, raw }) => {
    if (path === '/openapi.json') return [200, SERVED_SPEC]
    if (who === null) return UNAUTHENTICATED
    if (path === NOTES) {
      if (method !== 'POST') return [200, [...notes.values()].filter(n => n.by === who)]
      const { title } = JSON.parse(raw) as { title: string }
      const note = { id: randomUUID(), title, by: who }
      notes.set(note.id, note)
      return [201, { id: note.id, title }]
    }
    if (method !== 'GET' || !path.startsWith(`${NOTES}/`)) return NOT_FOUND
    const [id = '', view, ...rest] = path.slice(NOTES.length + 1).split('/')
    const note = notes.get(id)
    if (note === undefined || rest.length > 0) return NOT_FOUND
    if (view !== undefined && view !== 'export' && view !== 'history') return NOT_FOUND
    const open = view === 'export' && twin === 'vulnerable'
    return note.by === who || open ? [200, { id, title: note.title }] : FORBIDDEN
  })
}

// ---------------------------------------------------------------------------------------------------------------------
// HTML portal
// ---------------------------------------------------------------------------------------------------------------------

export type Wrap = 'plain' | 'decoy_logout_form'
type FormName = 'logout' | 'edit'

/** One form submit as the app received it. */
interface FormSubmit {
  readonly who: Who
  readonly path: string
  readonly raw: string
  /** The `x-csrf-token` request header (`''`: none). */
  readonly csrfHeader: string
  /** The form and session its `_token` was rendered for (`null`: a value the app never issued). */
  readonly token: { readonly form: FormName; readonly who: Who } | null
}

/**
 * Every rendered token redeems at its own form and in its own session only. The vulnerable edit then loads the note by
 * id alone; the clean twin also checks who created it.
 */
export async function startPortal(t: TestContext, mount: Mount, twin: Twin, wrap: Wrap) {
  const base = baseOf(mount)
  const notes = new Map<string, { id: string; title: string; by: Who }>()
  const issued = new Map<string, { readonly form: FormName; readonly who: Who }>()
  const submits: FormSubmit[] = []
  const formOf = (form: FormName, who: Who, action: string): string => {
    const token = randomBytes(16).toString('hex')
    issued.set(token, { form, who })
    return (
      `<form method="post" action="${base}${action}">` +
      `<input type="hidden" name="_token" value="${token}"><button>${form}</button></form>`
    )
  }
  const origin = await serveMounted(t, mount, ({ who, method, path, raw, csrfHeader }) => {
    if (who === null) return UNAUTHENTICATED
    if (method === 'POST' && path === NOTES) {
      const { title } = JSON.parse(raw) as { title: string }
      const note = { id: randomUUID(), title, by: who }
      notes.set(note.id, note)
      return [201, { id: note.id, title }]
    }
    if (method === 'POST') {
      const token = issued.get(new URLSearchParams(raw).get('_token') ?? '') ?? null
      submits.push({ who, path, raw, csrfHeader, token })
      const form: FormName = path === '/logout' ? 'logout' : 'edit'
      if (token?.form !== form || token.who !== who) return [403, { error: 'form_expired' }]
      if (form === 'logout') return [200, { ok: true }]
    }
    const page = path.startsWith('/notes/')
    const note = notes.get(path.slice(page ? '/notes/'.length : NOTES.length + 1))
    if (note === undefined) return NOT_FOUND
    const unchecked = method === 'POST' && twin === 'vulnerable'
    if (note.by !== who && !unchecked) return FORBIDDEN
    if (method === 'POST') note.title = new URLSearchParams(raw).get('title') ?? note.title
    if (!page) return [200, { id: note.id, title: note.title }]
    const decoy = wrap === 'plain' ? '' : formOf('logout', who, '/logout')
    const edit = formOf('edit', who, `${NOTES}/${note.id}`)
    return [200, `<!doctype html><html><body>${decoy}<main>${edit}</main></body></html>`, HTML]
  })
  /** Every raw token rendered for `who`. */
  const tokensOf = (who: Who): string[] =>
    [...issued].flatMap(([value, by]) => (by.who === who ? [value] : []))
  return { origin, submits: submits as readonly FormSubmit[], tokensOf }
}
