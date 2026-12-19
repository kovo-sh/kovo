/**
 * Protocol extension quirk axes (`Q26`, `Q27`, C103 M3): how an ordinary REST resource (`/api/<collection>[/<id>]`,
 * JSON, 401/403 JSON denials) is spoken on the wire by stacks that do not expose plain REST.
 *
 *   Q26 transport  the operation envelope (GraphQL mutation, tRPC + superjson, Next server action flight, tenant path
 *                  prefix, AIP `:verb` action suffix); the canonical REST routes are NOT mounted under a level
 *   Q27 export     how a read / export / write outcome renders (binary XLSX / PDF / ZIP exports, a count-only
 *                  aggregate listing, a numeric-enum write delta, a bodyless `204` delete)
 *
 * Every level is a pure translating decorator over the canonical inner substrate and calls `fire()` exactly when it
 * altered the wire; the baseline is the axis being absent.
 */
import { createHash } from 'node:crypto'
import { crc32, deflateRawSync, deflateSync } from 'node:zlib'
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
  type QuirkAxis,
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

// ---- Q27 export / delta -------------------------------------------------------------------------------------------

/** One stored file of a ZIP archive (deflated: the plaintext never appears in the archive bytes). */
function zipArchive(files: readonly { readonly name: string; readonly data: Buffer }[]): Buffer {
  const locals: Buffer[] = []
  const centrals: Buffer[] = []
  let offset = 0
  for (const f of files) {
    const name = Buffer.from(f.name, 'utf8')
    const packed = deflateRawSync(f.data)
    const crc = crc32(f.data)
    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(8, 8)
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(packed.length, 18)
    local.writeUInt32LE(f.data.length, 22)
    local.writeUInt16LE(name.length, 26)
    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(8, 10)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(packed.length, 20)
    central.writeUInt32LE(f.data.length, 24)
    central.writeUInt16LE(name.length, 28)
    central.writeUInt32LE(offset, 42)
    locals.push(local, name, packed)
    centrals.push(central, name)
    offset += local.length + name.length + packed.length
  }
  const dir = Buffer.concat(centrals)
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0)
  end.writeUInt16LE(files.length, 8)
  end.writeUInt16LE(files.length, 10)
  end.writeUInt32LE(dir.length, 12)
  end.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, dir, end])
}

const xmlText = (v: unknown) => String(v).replace(/[&<>"]/g, c => `&#${c.charCodeAt(0)};`)
const rowsOf = (json: unknown): Record<string, unknown>[] =>
  (Array.isArray(json) ? json : [json]).filter(isObject)
const columnsOf = (rows: readonly Record<string, unknown>[]) => [
  ...new Set(rows.flatMap(r => Object.keys(r))),
]

/** A minimal SpreadsheetML workbook (inline strings) of the rows, one header row. */
function xlsxOf(rows: readonly Record<string, unknown>[]): Buffer {
  const cols = columnsOf(rows)
  const cell = (v: unknown) => `<c t="inlineStr"><is><t>${xmlText(v)}</t></is></c>`
  const sheetRows = [cols, ...rows.map(r => cols.map(c => r[c] ?? ''))]
    .map(r => `<row>${r.map(cell).join('')}</row>`)
    .join('')
  const ns = 'http://schemas.openxmlformats.org'
  const text = (s: string) =>
    Buffer.from(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>${s}`)
  return zipArchive([
    {
      name: '[Content_Types].xml',
      data: text(
        `<Types xmlns="${ns}/package/2006/content-types"><Override PartName="/xl/workbook.xml" ContentType=` +
          `"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override ` +
          `PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.` +
          `spreadsheetml.worksheet+xml"/></Types>`,
      ),
    },
    {
      name: 'xl/workbook.xml',
      data: text(
        `<workbook xmlns="${ns}/spreadsheetml/2006/main"><sheets><sheet name="export" sheetId="1"/></sheets></workbook>`,
      ),
    },
    {
      name: 'xl/worksheets/sheet1.xml',
      data: text(
        `<worksheet xmlns="${ns}/spreadsheetml/2006/main"><sheetData>${sheetRows}</sheetData></worksheet>`,
      ),
    },
  ])
}

/** A one-page PDF whose content stream (Flate-compressed) draws one text line per row. */
function pdfOf(rows: readonly Record<string, unknown>[]): Buffer {
  const pdfText = (s: string) => s.replace(/[\\()]/g, c => `\\${c}`)
  const lines = rows.map(
    (r, i) => `BT /F1 10 Tf 40 ${780 - i * 14} Td (${pdfText(JSON.stringify(r))}) Tj ET`,
  )
  const stream = deflateSync(Buffer.from(lines.join('\n')))
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>',
    null,
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
  ]
  const parts: Buffer[] = [Buffer.from('%PDF-1.4\n')]
  const offsets: number[] = []
  let size = parts[0]!.length
  objects.forEach((o, i) => {
    offsets.push(size)
    const body =
      o === null
        ? Buffer.concat([
            Buffer.from(
              `${i + 1} 0 obj\n<< /Length ${stream.length} /Filter /FlateDecode >>\nstream\n`,
            ),
            stream,
            Buffer.from('\nendstream\nendobj\n'),
          ])
        : Buffer.from(`${i + 1} 0 obj\n${o}\nendobj\n`)
    parts.push(body)
    size += body.length
  })
  const xref = offsets.map(o => `${String(o).padStart(10, '0')} 00000 n \n`).join('')
  parts.push(
    Buffer.from(
      `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${xref}trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\n` +
        `startxref\n${size}\n%%EOF\n`,
    ),
  )
  return Buffer.concat(parts)
}

const binary = (type: string, body: Buffer, name: string): QuirkResponse => ({
  status: 200,
  headers: { 'content-type': type, 'content-disposition': `attachment; filename="${name}"` },
  body,
  chunked: false,
})

/** Export renderers of a collection listing (`GET /api/<c>/export.<ext>` -> the inner `GET /api/<c>`). */
const EXPORTS = {
  'binary-xlsx': {
    ext: 'xlsx',
    render: (c: string, rows: readonly Record<string, unknown>[]) =>
      binary(
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        xlsxOf(rows),
        `${c}.xlsx`,
      ),
  },
  'binary-pdf': {
    ext: 'pdf',
    render: (c: string, rows: readonly Record<string, unknown>[]) =>
      binary('application/pdf', pdfOf(rows), `${c}.pdf`),
  },
  'binary-zip': {
    ext: 'zip',
    render: (c: string, rows: readonly Record<string, unknown>[]) =>
      binary(
        'application/zip',
        zipArchive([{ name: `${c}.json`, data: Buffer.from(JSON.stringify(rows)) }]),
        `${c}.zip`,
      ),
  },
} as const

/** Numeric write outcome enum (`0` applied, `2` denied, `3` missing, `4` failed): a refusal rides a 200. */
const DELTA_RESULT = (status: number): number =>
  status >= 200 && status < 300 ? 0 : status === 401 || status === 403 ? 2 : status === 404 ? 3 : 4

const EXPORT_LEVELS = {
  ...EXPORTS,
  'count-only-aggregate': null,
  'numeric-enum-delta': null,
  'delete-204': null,
} as const

export const Q27_EXPORT_DELTA = defineAxis({
  axis: 'Q27',
  levels: keysOf(EXPORT_LEVELS),
  applies: d => d.transport === 'http',
  wrap: (level, inner, fire) =>
    httpOnly(inner, async req => {
      const rest = REST_RE.exec(pathOf(req))
      switch (level) {
        case 'binary-xlsx':
        case 'binary-pdf':
        case 'binary-zip': {
          const { ext, render } = EXPORTS[level]
          if (req.method !== 'GET' || rest?.[2] !== `export.${ext}`) return inner.http(req)
          const collection = rest[1] ?? ''
          const { res, json } = await captureJsonResponse(inner.http, {
            ...req,
            url: `/api/${collection}`,
          })
          if (!is2xx(res) || json === undefined) return res
          return (fire(), render(collection, rowsOf(json)))
        }
        case 'count-only-aggregate': {
          const { res, json } = await captureJsonResponse(inner.http, req)
          if (
            req.method !== 'GET' ||
            !rest ||
            rest[2] !== undefined ||
            !is2xx(res) ||
            !Array.isArray(json)
          )
            return res
          return (fire(), jsonResponse(200, { count: json.length }))
        }
        case 'numeric-enum-delta': {
          if (!rest || (req.method !== 'PUT' && req.method !== 'POST')) return inner.http(req)
          const { res, json } = await captureJsonResponse(inner.http, req)
          const id = recordOr(json)?.['id'] ?? rest[2] ?? null
          return (fire(), jsonResponse(200, { op: id, result: DELTA_RESULT(res.status) }))
        }
        case 'delete-204': {
          const res = await inner.http(req)
          if (req.method !== 'DELETE' || !rest || !is2xx(res) || res.status === 204) return res
          return (fire(), emptyResponse(204))
        }
        default:
          return assertNever(level)
      }
    }),
})

/** Stacking order, innermost first: the transport envelope is outermost so export / delta renders sit under it. */
export const PROTOCOL_EXT_QUIRK_AXES: readonly QuirkAxis[] = [Q27_EXPORT_DELTA, Q26_TRANSPORT]
