/**
 * Web-idiom quirk axes (`Q21..Q25`, universal-canary hybrid S5): how ordinary SaaS stacks spell the SAME notes resource.
 * Each axis is a pure translating decorator between an idiom wire and the canonical inner substrate
 * (`POST /api/notes` JSON + `Authorization: Bearer` + `/api/notes/:id` + 401/403 JSON denials + bare JSON objects):
 *
 *   Q21 createStyle  how the victim object is created (request body codec / create response framing)
 *   Q22 authStyle    which credential carrier authenticates (persona hook + translation to the inner bearer)
 *   Q23 idLocation   where the object id travels on item routes (query, tenant-nested path, slug, header)
 *   Q24 denialStyle  how a refusal looks on the wire (masked 404, problem+json, soft-200 envelope, login redirect)
 *   Q25 sink         how a successful read renders the object (envelope, collection, HTML page, CSV export)
 *
 * Every level visibly alters the wire and calls `fire()` when it does; the baseline is the axis being absent (each axis
 * is optional per covering-array row). The proof script is synthesized from the selected levels
 * (`tests/quirk-matrix-shard-idiom.test.ts`), the way a researcher writes it after reading the route source.
 */
import {
  captureJsonResponse,
  cookieCredential,
  defineAxis,
  deny,
  emptyResponse,
  headerCredential,
  httpOnly,
  is2xx,
  isObject,
  jsonResponse,
  keysOf,
  pathOf,
  queryOf,
  type PersonaCredentialSpec,
  type QuirkAxis,
  type QuirkAxisId,
  type QuirkPersona,
  type QuirkRequest,
  type QuirkResponse,
} from './types.ts'

/** The idiom axis ids (`QuirkAxisId` members); every caller names idiom axes through this table. */
export const IDIOM_AXIS = {
  createStyle: 'Q21',
  authStyle: 'Q22',
  idLocation: 'Q23',
  denialStyle: 'Q24',
  sink: 'Q25',
} as const satisfies Record<string, QuirkAxisId>

/** Canonical inner create / item routes the substrate speaks. */
export const NOTES_COLLECTION = '/api/notes'
const ITEM_RE = /^\/api\/notes\/(n[0-9a-f]{16})$/

const withPath = (req: QuirkRequest, url: string): QuirkRequest => ({ ...req, url })
const isCreate = (req: QuirkRequest) => req.method === 'POST' && pathOf(req) === NOTES_COLLECTION
const ctype = (req: QuirkRequest) => (req.headers['content-type'] ?? '').toLowerCase()
const jsonBody = (v: unknown): Buffer => Buffer.from(JSON.stringify(v))

// ---- Q21 createStyle ------------------------------------------------------------------------------------------------

/** Named text fields of a `multipart/form-data` request (minimal parser: the substrate reads text fields only). */
function multipartFields(req: QuirkRequest): Record<string, string> | null {
  const boundary = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(ctype(req))
  const b = boundary?.[1] ?? boundary?.[2]
  if (!b) return null
  const out: Record<string, string> = {}
  for (const part of req.body.toString('utf8').split(`--${b}`)) {
    const [head, ...rest] = part.split('\r\n\r\n')
    const name = /name="([^"]+)"/.exec(head ?? '')?.[1]
    if (name !== undefined) out[name] = rest.join('\r\n\r\n').replace(/\r\n$/, '')
  }
  return Object.keys(out).length > 0 ? out : null
}

/** Request codec: the idiom body -> the inner JSON body (`null` = the request does not speak this idiom). */
const CREATE_DECODE = {
  'form-urlencoded': (req: QuirkRequest) =>
    ctype(req).startsWith('application/x-www-form-urlencoded')
      ? Object.fromEntries(new URLSearchParams(req.body.toString('utf8')))
      : null,
  multipart: (req: QuirkRequest) =>
    ctype(req).startsWith('multipart/form-data') ? multipartFields(req) : null,
  'text-plain-json': (req: QuirkRequest) =>
    ctype(req).startsWith('text/plain')
      ? (JSON.parse(req.body.toString('utf8')) as Record<string, unknown>)
      : null,
  'created-envelope-200': () => undefined,
  'accepted-202': () => undefined,
} satisfies Record<string, (req: QuirkRequest) => Record<string, unknown> | null | undefined>

/** Create response framing (`null` keeps the inner 201). */
const CREATE_FRAME: Record<keyof typeof CREATE_DECODE, ((note: unknown) => QuirkResponse) | null> =
  {
    'form-urlencoded': null,
    multipart: null,
    'text-plain-json': null,
    'created-envelope-200': note => jsonResponse(200, { ok: true, data: { note } }),
    'accepted-202': note => jsonResponse(202, { status: 'accepted', note }),
  }

export const Q21_CREATE_STYLE = defineAxis({
  axis: IDIOM_AXIS.createStyle,
  levels: keysOf(CREATE_DECODE),
  applies: () => true,
  wrap: (level, inner, fire) =>
    httpOnly(inner, async req => {
      if (!isCreate(req)) return inner.http(req)
      const decoded = CREATE_DECODE[level](req)
      // A body codec level refuses any other body (the framework only mounts that parser on this route).
      if (decoded === null) return deny(415, 'unsupported media type')
      const body = decoded === undefined ? req.body : jsonBody(decoded)
      if (decoded !== undefined) fire()
      const headers = { ...req.headers, 'content-type': 'application/json' }
      const { res, json } = await captureJsonResponse(inner.http, { ...req, headers, body })
      const frame = CREATE_FRAME[level]
      if (!frame || res.status !== 201 || !isObject(json)) return res
      return (fire(), frame(json))
    }),
})

// ---- Q22 authStyle --------------------------------------------------------------------------------------------------

const basicOf = (p: QuirkPersona) => Buffer.from(`${p.id}:${p.token}`).toString('base64')
/** Persona carrier + the request -> token extraction for that carrier. */
const AUTH_STYLES = {
  'cookie-session': {
    credential: (p: QuirkPersona) => cookieCredential('session_id', p.token),
    token: (req: QuirkRequest) =>
      /(?:^|;\s*)session_id=([^;]+)/.exec(req.headers['cookie'] ?? '')?.[1],
  },
  'api-key-header': {
    credential: (p: QuirkPersona) => headerCredential('x-api-key', p.token),
    token: (req: QuirkRequest) => req.headers['x-api-key'],
  },
  basic: {
    credential: (p: QuirkPersona) => headerCredential('authorization', `Basic ${basicOf(p)}`),
    token: (req: QuirkRequest) => {
      const b64 = /^Basic (.+)$/.exec(req.headers['authorization'] ?? '')?.[1]
      return b64 === undefined
        ? undefined
        : Buffer.from(b64, 'base64').toString('utf8').split(':')[1]
    },
  },
  'x-auth-token': {
    credential: (p: QuirkPersona) => headerCredential('x-auth-token', p.token),
    token: (req: QuirkRequest) => req.headers['x-auth-token'],
  },
  'token-scheme': {
    credential: (p: QuirkPersona) => headerCredential('authorization', `Token ${p.token}`),
    token: (req: QuirkRequest) => /^Token (.+)$/.exec(req.headers['authorization'] ?? '')?.[1],
  },
} satisfies Record<
  string,
  { credential(p: QuirkPersona): PersonaCredentialSpec; token(req: QuirkRequest): unknown }
>

export const Q22_AUTH_STYLE = defineAxis({
  axis: IDIOM_AXIS.authStyle,
  levels: keysOf(AUTH_STYLES),
  applies: () => true,
  persona: (level, p) => ({ ...p, credential: AUTH_STYLES[level].credential(p) }),
  wrap: (level, inner, fire) =>
    httpOnly(inner, req => {
      // Only the idiom carrier authenticates: a stray bearer / cookie / api key never reaches the inner app.
      const {
        authorization: _a,
        cookie: _c,
        'x-api-key': _k,
        'x-auth-token': _t,
        ...headers
      } = req.headers
      const token = AUTH_STYLES[level].token(req)
      if (token === undefined) return inner.http({ ...req, headers })
      fire()
      return inner.http({ ...req, headers: { ...headers, authorization: `Bearer ${token}` } })
    }),
})

// ---- Q23 idLocation ------------------------------------------------------------------------------------------------

/** Idiom item address -> the inner `/api/notes/:id` (`null` = not an item route of this idiom). */
const ID_LOCATIONS = {
  query: (req: QuirkRequest) =>
    pathOf(req) === NOTES_COLLECTION && req.method !== 'POST' ? queryOf(req).get('id') : null,
  'nested-tenant': (req: QuirkRequest) =>
    /^\/api\/orgs\/[^/]+\/notes\/([^/]+)$/.exec(pathOf(req))?.[1] ?? null,
  'slug-suffix': (req: QuirkRequest) =>
    /^\/api\/notes\/(n[0-9a-f]{16})-[a-z-]+$/.exec(pathOf(req))?.[1] ?? null,
  'format-suffix': (req: QuirkRequest) =>
    /^\/api\/notes\/(n[0-9a-f]{16})\.json$/.exec(pathOf(req))?.[1] ?? null,
  header: (req: QuirkRequest) =>
    pathOf(req) === '/api/note' ? (req.headers['x-note-id'] ?? null) : null,
}

export const Q23_ID_LOCATION = defineAxis({
  axis: IDIOM_AXIS.idLocation,
  levels: keysOf(ID_LOCATIONS),
  applies: () => true,
  wrap: (level, inner, fire) =>
    httpOnly(inner, req => {
      // The canonical item route is not mounted under this idiom.
      if (ITEM_RE.test(pathOf(req))) return Promise.resolve(deny(404, 'not found'))
      const id = ID_LOCATIONS[level](req)
      if (id === null || id === undefined || id === '') return inner.http(req)
      fire()
      return inner.http(withPath(req, `${NOTES_COLLECTION}/${encodeURIComponent(id)}`))
    }),
})

// ---- Q24 denialStyle -----------------------------------------------------------------------------------------------

const DENIALS = {
  '404-mask': () => jsonResponse(404, { error: 'not found' }),
  'problem-json': (res: QuirkResponse) => ({
    ...jsonResponse(res.status, {
      type: 'about:blank',
      title: res.status === 401 ? 'Unauthorized' : 'Forbidden',
      status: res.status,
    }),
    headers: { 'content-type': 'application/problem+json' },
  }),
  'soft-200-error': (res: QuirkResponse) =>
    jsonResponse(200, {
      ok: false,
      data: null,
      error: { code: res.status === 401 ? 'UNAUTHENTICATED' : 'FORBIDDEN' },
    }),
  'html-error-page': (res: QuirkResponse): QuirkResponse => ({
    status: res.status,
    headers: { 'content-type': 'text/html; charset=utf-8' },
    body: Buffer.from(
      `<!doctype html><html><body><h1>${res.status} Access denied</h1></body></html>`,
    ),
    chunked: false,
  }),
  '302-login': (res: QuirkResponse, req: QuirkRequest) =>
    res.status === 401
      ? emptyResponse(302, { location: `/login?next=${encodeURIComponent(req.url)}` })
      : null,
} satisfies Record<string, (res: QuirkResponse, req: QuirkRequest) => QuirkResponse | null>

export const Q24_DENIAL_STYLE = defineAxis({
  axis: IDIOM_AXIS.denialStyle,
  levels: keysOf(DENIALS),
  applies: () => true,
  wrap: (level, inner, fire) =>
    httpOnly(inner, async req => {
      const res = await inner.http(req)
      if (res.status !== 401 && res.status !== 403) return res
      const out = DENIALS[level](res, req)
      return out === null ? res : (fire(), out)
    }),
})

// ---- Q25 sink -------------------------------------------------------------------------------------------------------

const escapeHtml = (s: string) => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)
const htmlPage = (note: Record<string, unknown>) =>
  `<!doctype html><html><body><article id="note-${escapeHtml(String(note['id']))}">` +
  `<p class="body">${escapeHtml(String(note['body']))}</p></article></body></html>`
const csvRow = (v: unknown) => `"${String(v).replaceAll('"', '""')}"`

const SINKS = {
  envelope: (note: Record<string, unknown>) => jsonResponse(200, { data: note }),
  'resource-keyed': (note: Record<string, unknown>) => jsonResponse(200, { note }),
  collection: (note: Record<string, unknown>) => jsonResponse(200, { items: [note], total: 1 }),
  html: (note: Record<string, unknown>): QuirkResponse => ({
    status: 200,
    headers: { 'content-type': 'text/html; charset=utf-8' },
    body: Buffer.from(htmlPage(note)),
    chunked: false,
  }),
  csv: (note: Record<string, unknown>): QuirkResponse => ({
    status: 200,
    headers: { 'content-type': 'text/csv' },
    body: Buffer.from(
      `id,orgId,body\r\n${[note['id'], note['orgId'], note['body']].map(csvRow).join(',')}\r\n`,
    ),
    chunked: false,
  }),
} satisfies Record<string, (note: Record<string, unknown>) => QuirkResponse>

export const Q25_SINK = defineAxis({
  axis: IDIOM_AXIS.sink,
  levels: keysOf(SINKS),
  applies: () => true,
  wrap: (level, inner, fire) =>
    httpOnly(inner, async req => {
      const { res, json } = await captureJsonResponse(inner.http, req)
      if (req.method !== 'GET' || !is2xx(res) || !isObject(json) || typeof json['id'] !== 'string')
        return res
      return (fire(), SINKS[level](json))
    }),
})

/** Stacking order, innermost first: the id router sits under the codecs, the credential translator is outermost. */
export const IDIOM_QUIRK_AXES: readonly QuirkAxis[] = [
  Q23_ID_LOCATION,
  Q21_CREATE_STYLE,
  Q25_SINK,
  Q24_DENIAL_STYLE,
  Q22_AUTH_STYLE,
]

export type IdiomAxisName = keyof typeof IDIOM_AXIS
/** The selected idiom levels of one row (absent axis = canonical wire). */
export type IdiomLevels = Readonly<Partial<Record<IdiomAxisName, string>>>
export const idiomAxisName = (axis: QuirkAxisId): IdiomAxisName => {
  const hit = (Object.keys(IDIOM_AXIS) as IdiomAxisName[]).find(k => IDIOM_AXIS[k] === axis)
  if (!hit) throw new Error(`not an idiom axis: ${axis}`)
  return hit
}
