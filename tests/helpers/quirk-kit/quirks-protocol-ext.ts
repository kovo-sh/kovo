/**
 * Protocol extension quirk axis (`Q26`, C103 M3): how an ordinary REST resource (`/api/<collection>[/<id>]`,
 * JSON, 401/403 JSON denials) is spoken on the wire by stacks that do not expose plain REST.
 *
 *   Q26 transport  the operation envelope (GraphQL mutation, tRPC + superjson, Next server action flight, tenant path
 *                  prefix, AIP `:verb` action suffix); the canonical REST routes are NOT mounted under a level
 *
 * Every level is a pure translating decorator over the canonical inner substrate and calls `fire()` exactly when it
 * altered the wire; the baseline is the axis being absent.
 */
import { createHash } from 'node:crypto'
import {
  captureJsonResponse,
  defineAxis,
  deny,
  emptyResponse,
  httpOnly,
  is2xx,
  isObject,
  jsonResponse,
  keysOf,
  pathOf,
  queryOf,
  type QuirkRequest,
  type QuirkResponse,
  assertNever,
} from './types.ts'

/** A canonical REST call the inner substrate speaks. */
interface RestOp {
  readonly method: 'GET' | 'POST' | 'PUT' | 'DELETE'
  readonly collection: string
  readonly id: string | null
  readonly input: Readonly<Record<string, unknown>> | null
}

const REST_RE = /^\/api\/([a-z][a-z0-9_-]*)(?:\/([^/]+))?$/
const VERB_METHOD = { read: 'GET', create: 'POST', update: 'PUT', delete: 'DELETE' } as const
type Verb = keyof typeof VERB_METHOD
const isVerb = (v: string): v is Verb => Object.hasOwn(VERB_METHOD, v)

/** The inner request of `op` (credentials and other headers ride through unchanged). */
function innerRequest(req: QuirkRequest, op: RestOp): QuirkRequest {
  const url = `/api/${op.collection}${op.id === null ? '' : `/${encodeURIComponent(op.id)}`}`
  const body = op.input === null ? Buffer.alloc(0) : Buffer.from(JSON.stringify(op.input))
  return {
    ...req,
    method: op.method,
    url,
    headers: { ...req.headers, 'content-type': 'application/json' },
    body,
  }
}

const parseJson = (text: string | null): unknown => {
  if (text === null || text === '') return undefined
  try {
    return JSON.parse(text) as unknown
  } catch (err) {
    if (err instanceof SyntaxError) return undefined
    throw err
  }
}
const jsonOf = (req: QuirkRequest): unknown => parseJson(req.body.toString('utf8'))
const stringOr = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null)
const recordOr = (v: unknown) => (isObject(v) ? v : null)
const pascal = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)
/** `projects` <-> `Project` (GraphQL type names of a plural REST collection). */
const typeOf = (collection: string) => pascal(collection.replace(/s$/, ''))
const collectionOf = (type: string) => `${type.charAt(0).toLowerCase()}${type.slice(1)}s`

// ---- Q26 transport ------------------------------------------------------------------------------------------------

/** GraphQL: `query { project(id) }` / `mutation { createProject(input) | updateProject(id, input) | deleteProject(id) }`. */
function graphqlOp(req: QuirkRequest): { op: RestOp; field: string } | null {
  if (req.method !== 'POST' || pathOf(req) !== '/graphql') return null
  const doc = recordOr(jsonOf(req))
  const query = stringOr(doc?.['query'])
  const vars = recordOr(doc?.['variables']) ?? {}
  const root = query === null ? null : /^\s*(query|mutation)\b[^{]*\{\s*([A-Za-z]+)/.exec(query)
  if (!root) return null
  const [, kind, field = ''] = root
  const verb = /^(create|update|delete)([A-Z]\w*)$/.exec(field)
  if (kind === 'mutation' && verb) {
    const [, v = '', type = ''] = verb
    if (!isVerb(v)) return null
    const id = v === 'create' ? null : stringOr(vars['id'])
    const input = v === 'delete' ? null : (recordOr(vars['input']) ?? {})
    return { op: { method: VERB_METHOD[v], collection: collectionOf(type), id, input }, field }
  }
  if (kind !== 'query') return null
  return {
    op: { method: 'GET', collection: `${field}s`, id: stringOr(vars['id']), input: null },
    field,
  }
}

/** GraphQL answers 200: data on success, `data.<field>: null` + a coded error on a refusal. */
function graphqlResponse(field: string, res: QuirkResponse, json: unknown): QuirkResponse {
  if (is2xx(res)) return jsonResponse(200, { data: { [field]: json ?? true } })
  const code =
    res.status === 401 ? 'UNAUTHENTICATED' : res.status === 404 ? 'NOT_FOUND' : 'FORBIDDEN'
  return jsonResponse(200, {
    data: { [field]: null },
    errors: [{ message: code, extensions: { code } }],
  })
}

/** tRPC: `GET /api/trpc/<c>.byId?input={"json":{"id":..}}`, `POST /api/trpc/<c>.<create|update|delete>` superjson body. */
function trpcOp(req: QuirkRequest): RestOp | null {
  const proc = /^\/api\/trpc\/([a-z][a-z0-9_-]*)\.(byId|create|update|delete)$/.exec(pathOf(req))
  if (!proc) return null
  const [, collection = '', name = ''] = proc
  const verb = TRPC_VERB[name as keyof typeof TRPC_VERB]
  if ((verb === 'read') !== (req.method === 'GET')) return null
  const wire = verb === 'read' ? parseJson(queryOf(req).get('input')) : jsonOf(req)
  const { id, ...input } = recordOr(recordOr(wire)?.['json']) ?? {}
  return {
    method: VERB_METHOD[verb],
    collection,
    id: verb === 'create' ? null : stringOr(id),
    input: verb === 'read' || verb === 'delete' ? null : input,
  }
}
const TRPC_VERB = {
  byId: 'read',
  create: 'create',
  update: 'update',
  delete: 'delete',
} as const satisfies Record<string, Verb>

const TRPC_ERROR = {
  401: [-32001, 'UNAUTHORIZED'],
  403: [-32003, 'FORBIDDEN'],
  404: [-32004, 'NOT_FOUND'],
} as const
function trpcResponse(res: QuirkResponse, json: unknown): QuirkResponse {
  if (is2xx(res))
    return jsonResponse(200, { result: { data: { json: json ?? null, meta: { values: {} } } } })
  const [code, name] = TRPC_ERROR[res.status as keyof typeof TRPC_ERROR] ?? [
    -32603,
    'INTERNAL_SERVER_ERROR',
  ]
  const data = { code: name, httpStatus: res.status }
  return jsonResponse(res.status, { error: { json: { message: name, code, data } } })
}

/** The opaque Next server-action id of `<verb> <collection>` (the build hashes it; a client reads it from the page). */
export const nextActionId = (verb: Verb, collection: string): string =>
  createHash('sha1').update(`${verb} ${collection}`).digest('hex')

/**
 * Next server action: `POST /<collection>[/...]` page + `next-action: <id>`, body `[id?, input?]`. The action id is
 * opaque (a client reads it from the page bundle); the page's collection scopes the build-time action table.
 */
function nextActionOp(req: QuirkRequest): RestOp | null {
  const action = req.headers['next-action']
  const collection = /^\/([a-z][a-z0-9_-]*)(?:\/|$)/.exec(pathOf(req))?.[1]
  if (
    req.method !== 'POST' ||
    action === undefined ||
    collection === undefined ||
    collection === 'api'
  )
    return null
  const verb = keysOf(VERB_METHOD).find(v => nextActionId(v, collection) === action)
  if (verb === undefined) return null
  const args = jsonOf(req)
  const [first, second] = Array.isArray(args) ? args : []
  const input =
    verb === 'create'
      ? (recordOr(first) ?? {})
      : verb === 'update'
        ? (recordOr(second) ?? {})
        : null
  return {
    method: VERB_METHOD[verb],
    collection,
    id: verb === 'create' ? null : stringOr(first),
    input,
  }
}

/** RSC flight rows: row 0 references the action result row (`$@1`); a refusal is an in-band `{ok:false}` result. */
function flightResponse(res: QuirkResponse, json: unknown): QuirkResponse {
  const result = is2xx(res)
    ? (json ?? null)
    : { ok: false, error: res.status === 401 ? 'UNAUTHENTICATED' : 'FORBIDDEN' }
  const body = `0:${JSON.stringify({ a: '$@1', f: '', b: 'build' })}\n1:${JSON.stringify(result)}\n`
  return {
    status: 200,
    headers: { 'content-type': 'text/x-component' },
    body: Buffer.from(body),
    chunked: false,
  }
}

/** AIP custom methods: `POST /api/<c>/<id>:update` / `:delete` (bare PUT / DELETE item routes are not mounted). */
function actionSuffixOp(req: QuirkRequest): RestOp | null {
  const m = /^\/api\/([a-z][a-z0-9_-]*)\/([^/:]+):(update|delete)$/.exec(pathOf(req))
  if (!m || req.method !== 'POST') return null
  const [, collection = '', id = '', verb = ''] = m
  return {
    method: verb === 'update' ? 'PUT' : 'DELETE',
    collection,
    id,
    input: verb === 'update' ? (recordOr(jsonOf(req)) ?? {}) : null,
  }
}

const TENANT_PREFIX_RE = /^\/t\/([^/]+)(\/api\/.*)$/

const TRANSPORTS = {
  'graphql-mutation': true,
  'trpc-superjson': true,
  'next-action-flight': true,
  'tenant-prefix-swap': true,
  'action-suffix': true,
} as const

export const Q26_TRANSPORT = defineAxis({
  axis: 'Q26',
  levels: keysOf(TRANSPORTS),
  applies: d => d.transport === 'http',
  wrap: (level, inner, fire) =>
    httpOnly(inner, async req => {
      const path = pathOf(req)
      switch (level) {
        case 'graphql-mutation': {
          const hit = graphqlOp(req)
          if (hit === null) return REST_RE.test(path) ? deny(404, 'not found') : inner.http(req)
          fire()
          const { res, json } = await captureJsonResponse(inner.http, innerRequest(req, hit.op))
          return graphqlResponse(hit.field, res, json)
        }
        case 'trpc-superjson': {
          const op = trpcOp(req)
          if (op === null) return REST_RE.test(path) ? deny(404, 'not found') : inner.http(req)
          fire()
          const { res, json } = await captureJsonResponse(inner.http, innerRequest(req, op))
          return trpcResponse(res, json)
        }
        case 'next-action-flight': {
          const op = nextActionOp(req)
          if (op === null)
            return REST_RE.test(path) && req.method !== 'GET'
              ? deny(404, 'not found')
              : inner.http(req)
          fire()
          const { res, json } = await captureJsonResponse(inner.http, innerRequest(req, op))
          return flightResponse(res, json)
        }
        case 'tenant-prefix-swap': {
          const m = TENANT_PREFIX_RE.exec(path)
          if (!m) return REST_RE.test(path) ? deny(404, 'not found') : inner.http(req)
          fire()
          const query = req.url.slice(path.length)
          return inner.http({ ...req, url: `${m[2]}${query}` })
        }
        case 'action-suffix': {
          const op = actionSuffixOp(req)
          if (op !== null) return (fire(), inner.http(innerRequest(req, op)))
          const item = REST_RE.exec(path)?.[2]
          if (item !== undefined && (req.method === 'PUT' || req.method === 'DELETE'))
            return emptyResponse(405, { allow: 'GET, POST' })
          return inner.http(req)
        }
        default:
          return assertNever(level)
      }
    }),
})
