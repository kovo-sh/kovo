/**
 * FUZZER-10X-RECALL (b): the extended real-world wire mutator library for the C103 recall-killer fuzzer.
 *
 * Every entry conforms to {@link RecallKillerMutator} (`recall-killer-mutators.ts`): a buffered wire decorator over the
 * record twin app plus a pure `ProofStep[]` transform. Each one re-dresses the app in a SaaS / framework quirk seen in
 * live rejection buckets (GraphQL error envelopes, write acks without bodies, SSR / CSV / XML read bodies, pagination
 * envelopes, double-submit XSRF, alternate auth carriers, login-redirect and `400` denials, masked siblings, nested
 * parent paths, opaque prefixed ids, key-case drift, noisy cache / trace headers, top-level array reads).
 *
 * Contract (same as the base library): the access decision always comes from the inner app — a vuln twin keeps its flaw
 * and a clean twin keeps its denial — and a plan transform only re-addresses the re-dressed app (moved id pointers,
 * route prefixes, a CSRF bootstrap). No mutator adds a `kovo.prove` arm, canary, or verdict hint. Every mutator is composable:
 * response reshapers only touch the shapes they declare, and plan transforms rewrite pointers / prefixes relative to
 * whatever the inner mutators already produced.
 */
import { createHash, randomBytes } from 'node:crypto'
import { parseRfc4180 } from '../../../src/server/core/http/csv-wire-codec.ts'
import {
  ANONYMOUS_PERSONA,
  NEUTRAL_TEMPLATE_TOKENS,
  type NeutralPrincipal,
} from '../quirk-kit/neutral-tokens.ts'
import type { AdoptSource, HttpRequest, ProofStep, RoutePart } from '../quirk-kit/proof-plan.ts'
import {
  emptyResponse,
  type HeaderValue,
  jsonResponse,
  type QuirkHandler,
  type QuirkRequest,
  type QuirkResponse,
} from '../quirk-kit/types.ts'
// Type-only: the base registry value-imports this library, so a runtime edge back would be an ESM cycle (TDZ).
import type { MutationServeContext, RecallKillerMutator } from './recall-killer-mutators.ts'

export const EXTENDED_RECALL_MUTATOR_IDS = [
  'graphql_200_errors_envelope',
  'http_201_empty_write_ack',
  'http_204_no_content_write',
  'http_303_see_other_write',
  'html_ssr_table_wrapper',
  'nested_pagination_envelope',
  'csv_export_body',
  'xml_envelope_body',
  'double_submit_xsrf_header',
  'custom_auth_header_variant',
  'rate_limit_302_login_denial',
  'http_400_body_denial',
  'masked_sibling_field_disclosure',
  'multi_hop_nested_parent_path',
  'prefixed_opaque_record_id',
  'snake_camel_field_key_drift',
  'etag_and_noisy_trace_headers',
  'top_level_json_array_read',
] as const
export type ExtendedRecallMutatorId = (typeof EXTENDED_RECALL_MUTATOR_IDS)[number]
type Mutator = RecallKillerMutator<ExtendedRecallMutatorId>

// ---- wire helpers ---------------------------------------------------------------------------------------------------

const identityPlan = (steps: readonly ProofStep[]): ProofStep[] => [...steps]
const pathOf = (url: string): string => url.split('?')[0] ?? ''
const queryOf = (url: string): string => url.split('?')[1] ?? ''
const withQuery = (path: string, query: string): string => (query ? `${path}?${query}` : path)
const contentType = (res: QuirkResponse): string => String(res.headers['content-type'] ?? '')
const isJson = (res: QuirkResponse): boolean => contentType(res).includes('json')
const isHtml = (res: QuirkResponse): boolean => contentType(res).includes('html')
const isCsv = (res: QuirkResponse): boolean => contentType(res).startsWith('text/csv')
const is2xx = (res: QuirkResponse): boolean => res.status >= 200 && res.status < 300
const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const jsonOf = (res: QuirkResponse): unknown => {
  if (!isJson(res) || res.body.length === 0) return undefined
  try {
    return JSON.parse(res.body.toString('utf8')) as unknown
  } catch {
    // A JSON-typed body that does not parse is not a shape any reshaper declares: pass it through untouched.
    return undefined
  }
}
const withBody = (res: QuirkResponse, type: string, body: string): QuirkResponse => ({
  ...res,
  headers: { ...res.headers, 'content-type': type },
  body: Buffer.from(body),
})
const scalar = (v: unknown): string => (typeof v === 'string' ? v : (JSON.stringify(v) ?? ''))
const SUFFIX = '.json'

const BEARER = /^bearer\s+(.+)$/i
/** The cell principal whose bearer token the request carries (null = anonymous / unknown). */
function principalOf(ctx: MutationServeContext, req: QuirkRequest): NeutralPrincipal | null {
  const token = BEARER.exec(req.headers['authorization'] ?? '')?.[1]
  return token === undefined ? null : (ctx.cell.tokens.get(token) ?? null)
}

function cookiesOf(req: QuirkRequest): Map<string, string> {
  const out = new Map<string, string>()
  for (const pair of (req.headers['cookie'] ?? '').split(';')) {
    const at = pair.indexOf('=')
    if (at > 0) out.set(pair.slice(0, at).trim(), pair.slice(at + 1).trim())
  }
  return out
}

/** Map every request step (http / defer) of a plan. */
function mapRequests(steps: readonly ProofStep[], f: (r: HttpRequest) => HttpRequest): ProofStep[] {
  return steps.map((s): ProofStep => {
    switch (s.kind) {
      case 'http':
      case 'defer':
        return { ...s, request: f(s.request) }
      default:
        return s
    }
  })
}

/** Map the source of every `capture` that adopts a scalar out of a recorded response. */
function mapAdopts(steps: readonly ProofStep[], f: (src: AdoptSource, of: string) => AdoptSource) {
  return steps.map((s): ProofStep => {
    if (s.kind !== 'capture' || s.value.kind !== 'adopt') return s
    return { ...s, value: { ...s.value, source: f(s.value.source, s.value.of) } }
  })
}

/** Prefix every body-pointer adopt (`/id` -> `/data/node/id`): the reshaper moved the response object under `prefix`. */
const prefixPointers = (steps: readonly ProofStep[], prefix: string): ProofStep[] =>
  mapAdopts(steps, src =>
    src.from === 'body' ? { ...src, pointer: `${prefix}${src.pointer}` } : src,
  )

/** Rewrite a JSON value bottom-up: `f` sees every object after its children were rewritten. */
function deepMapObjects(
  v: unknown,
  f: (o: Record<string, unknown>) => Record<string, unknown>,
): unknown {
  if (Array.isArray(v)) return v.map(x => deepMapObjects(x, f))
  if (!isRecord(v)) return v
  return f(Object.fromEntries(Object.entries(v).map(([k, x]) => [k, deepMapObjects(x, f)])))
}

/**
 * A reshaper over successful `GET` reads of one JSON record object (the create / write acks the plan adopts ids from
 * stay untouched, so no pointer moves). `reshape` returns `[content-type, body]`.
 */
function readReshaper(
  id: ExtendedRecallMutatorId,
  reshape: (record: Record<string, unknown>) => readonly [string, string],
): Mutator {
  return {
    id,
    applies: r => r.bodyCodec === 'json',
    layer: 'resource',
    jar: 'persona_vault',
    plan: identityPlan,
    serve: (inner, ctx) => async req => {
      const res = await inner(req)
      if (req.method !== 'GET' || !is2xx(res)) return res
      const json = jsonOf(res)
      if (!isRecord(json)) return res
      ctx.fire()
      const [type, body] = reshape(json)
      return withBody(res, type, body)
    },
  }
}

const escapeMarkup = (s: string): string =>
  s
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
const csvCell = (s: string): string => (/[",\r\n]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s)
/** `text` with every data cell (never a header name) that is a key of `table` swapped; untouched when none is. */
const swapCsvCells = (text: string, table: ReadonlyMap<string, string>): string => {
  const rows = parseRfc4180(text, ',')
  if (rows === null || !rows.slice(1).some(row => row.some(cell => table.has(cell)))) return text
  return rows
    .map(
      (row, i) => row.map(cell => csvCell((i > 0 && table.get(cell)) || cell)).join(',') + '\r\n',
    )
    .join('')
}
const XML_NAME = /^[A-Za-z_][A-Za-z0-9_.-]*$/

/** The `(page, total)` envelope and masked-sibling fixed values (deterministic, never a canary). */
const MASKED_SIBLINGS = {
  contact_email: 'j***@*****.com',
  phone: '+1 (***) ***-**42',
  card_last4: '**** **** **** 4242',
} as const

/** The owning tenant's deterministic opaque parent (project) id. */
const parentOf = (tenantId: string): string =>
  createHash('sha256').update(`parent:${tenantId}`).digest('hex').slice(0, 12)

// ---- 1. GraphQL `200 { errors }` envelope ----------------------------------------------------------------------------

/** Every answer is `200`: successes nest under `{ data: { node } }`, `401/403/404` become `{ errors, data: null }`. */
const graphql200ErrorsEnvelope: Mutator = {
  id: 'graphql_200_errors_envelope',
  applies: r => r.bodyCodec === 'json',
  layer: 'error_envelope',
  jar: 'persona_vault',
  serve: (inner, ctx) => async req => {
    const res = await inner(req)
    const json = jsonOf(res)
    if (is2xx(res) && isRecord(json)) {
      ctx.fire()
      return jsonResponse(200, { data: { node: json } })
    }
    if (res.status !== 401 && res.status !== 403 && res.status !== 404) return res
    ctx.fire()
    const code =
      res.status === 401 ? 'UNAUTHENTICATED' : res.status === 403 ? 'FORBIDDEN' : 'NOT_FOUND'
    const message =
      res.status === 403 ? 'Forbidden' : code === 'NOT_FOUND' ? 'Not found' : 'Unauthorized'
    return jsonResponse(200, { errors: [{ message, extensions: { code } }], data: null })
  },
  plan: steps => prefixPointers(steps, '/data/node'),
}

// ---- 2-4. write acks ------------------------------------------------------------------------------------------------

/**
 * A create ack with no body: the new item's URL rides a `Location` (`<collection path>/<id>`) instead. The plan adopts
 * the id from the `Location` segment right after the create request's own route.
 */
function locationCreateAck(id: ExtendedRecallMutatorId, status: 201 | 303): Mutator {
  return {
    id,
    applies: r => r.bodyCodec === 'json' && r.wire.idEcho === 'body',
    layer: 'resource',
    jar: 'persona_vault',
    serve: (inner, ctx) => async req => {
      const res = await inner(req)
      if (req.method !== 'POST' || !is2xx(res)) return res
      const json = jsonOf(res)
      if (!isRecord(json) || typeof json['id'] !== 'string') return res
      ctx.fire()
      const location = `${pathOf(req.url).replace(/\/$/, '')}/${json['id']}`
      return emptyResponse(status, { location })
    },
    plan: steps => {
      const routeLength = new Map<string, number>()
      for (const s of steps)
        if (s.kind === 'http' && s.bind !== null && s.request.method === 'POST')
          routeLength.set(s.bind, s.request.url.route.length)
      return mapAdopts(steps, (src, of) => {
        const at = routeLength.get(of)
        return src.from === 'body' && at !== undefined ? { from: 'location', pathIndex: at } : src
      })
    },
  }
}

const http201EmptyWriteAck = locationCreateAck('http_201_empty_write_ack', 201)
const http303SeeOtherWrite = locationCreateAck('http_303_see_other_write', 303)

/** A successful update / delete answers `204 No Content` (no echoed row). */
const http204NoContentWrite: Mutator = {
  id: 'http_204_no_content_write',
  applies: () => true,
  layer: 'resource',
  jar: 'persona_vault',
  plan: identityPlan,
  serve: (inner, ctx) => async req => {
    const res = await inner(req)
    const update = req.method === 'PUT' || req.method === 'PATCH' || req.method === 'DELETE'
    if (!update || !is2xx(res)) return res
    ctx.fire()
    return emptyResponse(204)
  },
}

// ---- 5-8, 13, 18. read-body reshapers -------------------------------------------------------------------------------

const htmlSsrTableWrapper = readReshaper('html_ssr_table_wrapper', record => {
  const rows = Object.entries(record)
    .map(
      ([k, v]) =>
        `<tr><th scope="row">${escapeMarkup(k)}</th><td>${escapeMarkup(scalar(v))}</td></tr>`,
    )
    .join('')
  return [
    'text/html; charset=utf-8',
    `<!doctype html><html><body><main><table class="record"><tbody>${rows}</tbody></table></main></body></html>`,
  ]
})

const nestedPaginationEnvelope = readReshaper('nested_pagination_envelope', record => [
  'application/json',
  JSON.stringify({ meta: { page: 1, per_page: 25, total: 1 }, items: [record] }),
])

const csvExportBody = readReshaper('csv_export_body', record => {
  const keys = Object.keys(record)
  const header = keys.map(csvCell).join(',')
  const row = keys.map(k => csvCell(scalar(record[k]))).join(',')
  return ['text/csv; charset=utf-8', `${header}\r\n${row}\r\n`]
})

const xmlEnvelopeBody = readReshaper('xml_envelope_body', record => {
  const fields = Object.entries(record)
    .map(([k, v]) => {
      const name = XML_NAME.test(k) ? k : 'field'
      return `<${name}>${escapeMarkup(scalar(v))}</${name}>`
    })
    .join('')
  return [
    'application/xml; charset=utf-8',
    `<?xml version="1.0" encoding="UTF-8"?><record>${fields}</record>`,
  ]
})

const topLevelJsonArrayRead = readReshaper('top_level_json_array_read', record => [
  'application/json',
  JSON.stringify([record]),
])

/** Successful reads carry masked sibling fields (JSON keys, or an HTML `<dl>`) beside the record. */
const maskedSiblingFieldDisclosure: Mutator = {
  id: 'masked_sibling_field_disclosure',
  applies: () => true,
  layer: 'resource',
  jar: 'persona_vault',
  plan: identityPlan,
  serve: (inner, ctx) => async req => {
    const res = await inner(req)
    if (req.method !== 'GET' || !is2xx(res) || res.body.length === 0) return res
    const json = jsonOf(res)
    if (isRecord(json)) {
      ctx.fire()
      return withBody(res, contentType(res), JSON.stringify({ ...json, ...MASKED_SIBLINGS }))
    }
    if (!isHtml(res)) return res
    const html = res.body.toString('utf8')
    if (!html.includes('</body>')) return res
    ctx.fire()
    const items = Object.entries(MASKED_SIBLINGS)
      .map(([k, v]) => `<dt>${k}</dt><dd class="masked">${escapeMarkup(v)}</dd>`)
      .join('')
    return withBody(res, contentType(res), html.replace('</body>', `<dl>${items}</dl></body>`))
  },
}

// ---- 9. stateless double-submit XSRF --------------------------------------------------------------------------------

/** The `Set-Cookie` lines of a response (a single header value or a list). */
const setCookiesOf = (res: QuirkResponse): readonly string[] => {
  const v = res.headers['set-cookie']
  return v === undefined ? [] : typeof v === 'string' ? [v] : v
}

/** The raw value of the `XSRF-TOKEN` cookie a response sets, or `null` when it sets none. */
const xsrfCookieValue = (setCookies: readonly string[]): string | null => {
  for (const line of setCookies) {
    const pair = line.split(';')[0] ?? ''
    const at = pair.indexOf('=')
    if (at > 0 && pair.slice(0, at).trim() === XSRF_COOKIE) return pair.slice(at + 1).trim()
  }
  return null
}

/** The XSRF-cookie bootstrap route (a `204` that only sets the cookie). */
const XSRF_ROUTE: readonly RoutePart[] = ['api', 'sessions']
const XSRF_PATH = '/api/sessions'
const XSRF_COOKIE = 'XSRF-TOKEN'

/**
 * Stateless double-submit (no session cookie): every authenticated response (re)sets the non-HttpOnly `XSRF-TOKEN`
 * cookie, and a write must echo the issued (URL-decoded) cookie in `X-XSRF-TOKEN` (cookie == header == issued) or it
 * gets `419`. The plan fetches the cookie once per writer and hands binding to the host (`csrf: 'auto'`).
 *
 * Composable like a real double-submit middleware: it appends its cookie beside the inner app's own `Set-Cookie`s (never
 * dropping a session cookie), and when the inner app already issues `XSRF-TOKEN` it enforces that token instead of
 * minting a second, contradictory one under the same name.
 */
const doubleSubmitXsrfHeader: Mutator = {
  id: 'double_submit_xsrf_header',
  applies: r => r.bodyCodec === 'json',
  layer: 'resource',
  jar: 'round_jar',
  serve: (inner, ctx) => {
    const issued = new Map<string, string>()
    const withCookie = (res: QuirkResponse, actor: NeutralPrincipal): QuirkResponse => {
      const prior = setCookiesOf(res)
      const own = xsrfCookieValue(prior)
      if (own !== null) {
        issued.set(actor.id, decodeURIComponent(own))
        return res
      }
      const token = issued.get(actor.id) ?? randomBytes(18).toString('base64url')
      issued.set(actor.id, token)
      const cookie = `${XSRF_COOKIE}=${encodeURIComponent(token)}; Path=/; SameSite=Lax`
      return { ...res, headers: { ...res.headers, 'set-cookie': [...prior, cookie] } }
    }
    return async req => {
      const actor = principalOf(ctx, req)
      if (actor === null) return inner(req)
      if (req.method === 'GET' && pathOf(req.url) === XSRF_PATH) {
        ctx.fire()
        return withCookie(emptyResponse(204), actor)
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        ctx.fire()
        const token = issued.get(actor.id)
        const cookie = cookiesOf(req).get(XSRF_COOKIE)
        const echoed = cookie === undefined ? undefined : decodeURIComponent(cookie)
        if (token === undefined || echoed !== token || req.headers['x-xsrf-token'] !== token)
          return jsonResponse(419, { message: 'CSRF token mismatch.' })
      }
      return withCookie(await inner(req), actor)
    }
  },
  plan: steps => {
    const booted = new Set<string>()
    const out: ProofStep[] = []
    for (const s of steps) {
      if (s.kind !== 'http' && s.kind !== 'defer') {
        out.push(s)
        continue
      }
      const r = s.request
      if (r.method === 'GET' || r.persona === ANONYMOUS_PERSONA) {
        out.push(s)
        continue
      }
      if (!booted.has(r.persona)) {
        booted.add(r.persona)
        out.push({
          kind: 'http',
          bind: null,
          request: {
            persona: r.persona,
            method: 'GET',
            url: { route: XSRF_ROUTE, query: [] },
            body: { kind: 'none' },
            headers: [],
            arm: null,
            csrf: 'omit',
          },
        })
      }
      out.push({ ...s, request: { ...r, csrf: 'auto' } })
    }
    return out
  },
}

// ---- 10. alternate auth carriers ------------------------------------------------------------------------------------

/**
 * A token-auth framework gateway: it accepts the credential as `Authorization: Token <t>`, any-case `bearer`, or
 * `X-Api-Key: <t>` (canonicalised for the app), and re-dresses every denial of a credential-less caller DRF-style
 * (`401` + `WWW-Authenticate: Token`). The persona vault owns the request carrier, so the plan is unchanged.
 */
const customAuthHeaderVariant: Mutator = {
  id: 'custom_auth_header_variant',
  applies: () => true,
  layer: 'resource',
  jar: 'persona_vault',
  plan: identityPlan,
  serve: (inner, ctx) => async req => {
    const auth = req.headers['authorization'] ?? ''
    const token = /^(?:token|bearer)\s+(.+)$/i.exec(auth)?.[1] ?? req.headers['x-api-key']
    const headers: Record<string, string> = { ...req.headers }
    delete headers['x-api-key']
    if (token !== undefined) headers['authorization'] = `Bearer ${token}`
    if (headers['authorization'] !== req.headers['authorization']) ctx.fire()
    const res = await inner({ ...req, headers })
    // DRF `NotAuthenticated`: a credential-less caller the app denied (`401` or `403`) gets the `Token` challenge.
    if (token !== undefined || (res.status !== 401 && res.status !== 403)) return res
    ctx.fire()
    const challenge = { 'www-authenticate': 'Token realm="api"' }
    return jsonResponse(401, { detail: 'Authentication credentials were not provided.' }, challenge)
  },
}

// ---- 11-12. denial dialects -----------------------------------------------------------------------------------------

/** Denials (`401` / `403`) answer `302 Found` to the login page, with rate-limit headers on the redirect. */
const rateLimit302LoginDenial: Mutator = {
  id: 'rate_limit_302_login_denial',
  applies: () => true,
  layer: 'resource',
  jar: 'persona_vault',
  plan: identityPlan,
  serve: (inner, ctx) => async req => {
    const res = await inner(req)
    if (res.status !== 401 && res.status !== 403) return res
    ctx.fire()
    return emptyResponse(302, {
      location: `/login?next=${encodeURIComponent(pathOf(req.url))}`,
      'x-ratelimit-limit': '60',
      'x-ratelimit-remaining': '59',
    })
  },
}

/** An authorization denial answers `400 { error: "not_allowed" }` instead of `403`. */
const http400BodyDenial: Mutator = {
  id: 'http_400_body_denial',
  applies: () => true,
  layer: 'resource',
  jar: 'persona_vault',
  plan: identityPlan,
  serve: (inner, ctx) => async req => {
    const res = await inner(req)
    if (res.status !== 403) return res
    ctx.fire()
    return jsonResponse(400, { error: 'not_allowed' })
  },
}

// ---- 14. multi-hop nested parent path -------------------------------------------------------------------------------

const NESTED_PREFIX_DEPTH = 5

/**
 * The collection moves under `/org/:tenant/project/:parent/items`: the gateway checks the parent chain (a known tenant
 * and that tenant's opaque parent id), then maps the suffix back onto the app's own collection route; `Location`s gain
 * the nested prefix; the old bare collection path answers `404`, while the app's other routes pass through unchanged.
 * The plan addresses the owner's chain on every request (the actor names the victim's resource).
 */
const multiHopNestedParentPath: Mutator = {
  id: 'multi_hop_nested_parent_path',
  // `nested-tenant` ids sit under a different collection prefix than the substrate route.
  applies: r => r.wire.idLocation !== 'nested-tenant',
  layer: 'resource',
  jar: 'persona_vault',
  serve: (inner, ctx) => {
    const tenants = new Set<string>([...ctx.cell.tokens.values()].map(p => p.tenantId))
    const collection = `/${ctx.recipe.substrate.route.join('/')}`
    return async req => {
      const path = pathOf(req.url)
      // The gateway re-mounts only the collection: the app's other routes (e.g. a session / CSRF bootstrap) stay put.
      if (!path.startsWith('/org/') && path !== collection && !path.startsWith(`${collection}/`))
        return inner(req)
      const parts = path.split('/')
      const [, org, tenant, project, parent, items] = parts
      const ok =
        org === 'org' &&
        tenant !== undefined &&
        tenants.has(tenant) &&
        project === 'project' &&
        parent === parentOf(tenant) &&
        items === 'items'
      if (!ok) return jsonResponse(404, { error: 'not_found' })
      ctx.fire()
      const prefix = parts.slice(0, NESTED_PREFIX_DEPTH + 1).join('/')
      const rest = parts.slice(NESTED_PREFIX_DEPTH + 1)
      const url = withQuery([collection, ...rest].join('/'), queryOf(req.url))
      const res = await inner({ ...req, url })
      const location = res.headers['location']
      if (typeof location !== 'string' || !location.startsWith(collection)) return res
      return {
        ...res,
        headers: { ...res.headers, location: `${prefix}${location.slice(collection.length)}` },
      }
    }
  },
  plan: (steps, recipe) => {
    const route = recipe.substrate.route
    const tenant = recipe.substrate.owner.tenantId
    const prefix: readonly RoutePart[] = [
      'org',
      { kind: 'lit', value: tenant },
      'project',
      { kind: 'lit', value: parentOf(tenant) },
      'items',
    ]
    const underRoute = (parts: readonly RoutePart[]) => route.every((seg, i) => parts[i] === seg)
    return mapAdopts(
      mapRequests(steps, r =>
        underRoute(r.url.route)
          ? { ...r, url: { ...r.url, route: [...prefix, ...r.url.route.slice(route.length)] } }
          : r,
      ),
      src =>
        src.from === 'location'
          ? { ...src, pathIndex: src.pathIndex + NESTED_PREFIX_DEPTH - route.length }
          : src,
    )
  },
}

// ---- 15. prefixed opaque record ids ---------------------------------------------------------------------------------

const OPAQUE_PREFIX = 'rec_'
const toOpaque = (real: string): string =>
  `${OPAQUE_PREFIX}${Buffer.from(real).toString('base64url')}`
/** The id text of a JSON id value: a string as-is, an integer in decimal; anything else carries no id. */
const jsonIdText = (v: unknown): string | null =>
  typeof v === 'string' ? v : Number.isSafeInteger(v) ? String(v) : null

/**
 * The app presents every record id as `rec_<base64url>`: ids are rewritten in JSON values, the HTML id slot, CSV data
 * cells, and `Location` segments; inbound path segments / `?id=` carrying a known opaque id resolve back before the app decides.
 * A JSON id is an id whatever its JSON type: stacked over an integer-id layer (`short_int_and_query_pk` inner), the
 * created `{"id": 7}` is learned and every integer `7` value is dressed too, so a read never names the record by a bare
 * `7` while its `Location` / path names it `rec_Nw` (an incoherent app no kernel may bind without guessing).
 */
const prefixedOpaqueRecordId: Mutator = {
  id: 'prefixed_opaque_record_id',
  applies: () => true,
  layer: 'resource',
  jar: 'persona_vault',
  plan: identityPlan,
  serve: (inner, ctx) => {
    const realOf = new Map<string, string>()
    const opaqueOf = new Map<string, string>()
    const learn = (real: string) => {
      if (real.length === 0 || opaqueOf.has(real)) return
      opaqueOf.set(real, toOpaque(real))
      realOf.set(toOpaque(real), real)
    }
    /** `seg` with any known id (bare or `.json`-suffixed) swapped through `table`. */
    const swap = (seg: string, table: ReadonlyMap<string, string>): string => {
      const bare = seg.endsWith(SUFFIX) ? seg.slice(0, -SUFFIX.length) : seg
      const hit = table.get(bare)
      return hit === undefined ? seg : `${hit}${seg.slice(bare.length)}`
    }
    const { idOpen, idClose } = NEUTRAL_TEMPLATE_TOKENS.html
    return async req => {
      const path = pathOf(req.url)
        .split('/')
        .map(seg => swap(seg, realOf))
        .join('/')
      const params = new URLSearchParams(queryOf(req.url))
      const asked = params.get('id')
      if (asked !== null && realOf.has(asked)) params.set('id', realOf.get(asked)!)
      const url = withQuery(path, params.toString())
      if (url !== req.url) ctx.fire()
      const res = await inner({ ...req, url })
      const json = jsonOf(res)
      const location = res.headers['location']
      if (req.method === 'POST' && res.status >= 200 && res.status < 400) {
        const created = isRecord(json) ? jsonIdText(json['id']) : null
        if (created !== null) learn(created)
        else if (typeof location === 'string')
          learn(swap(pathOf(location).split('/').at(-1) ?? '', new Map()))
      }
      if (opaqueOf.size === 0) return res
      const headers: Record<string, HeaderValue> = { ...res.headers }
      if (typeof location === 'string') {
        const next = pathOf(location)
          .split('/')
          .map(seg => {
            const bare = seg.endsWith(SUFFIX) ? seg.slice(0, -SUFFIX.length) : seg
            return opaqueOf.has(bare) ? swap(seg, opaqueOf) : seg
          })
        headers['location'] = withQuery(next.join('/'), queryOf(location))
      }
      let body = res.body
      if (json !== undefined) {
        const swapped = JSON.stringify(
          deepMapObjects(json, o =>
            Object.fromEntries(
              Object.entries(o).map(([k, v]) => [k, opaqueOf.get(jsonIdText(v) ?? '') ?? v]),
            ),
          ),
        )
        body = Buffer.from(swapped)
      } else if (isHtml(res)) {
        let html = res.body.toString('utf8')
        for (const [real, opaque] of opaqueOf)
          html = html.replaceAll(`${idOpen}${real}${idClose}`, `${idOpen}${opaque}${idClose}`)
        body = Buffer.from(html)
      } else if (isCsv(res)) {
        body = Buffer.from(swapCsvCells(res.body.toString('utf8'), opaqueOf))
      }
      if (!body.equals(res.body) || headers['location'] !== location) ctx.fire()
      return { ...res, headers, body }
    }
  },
}

// ---- 16. snake / camel key drift ------------------------------------------------------------------------------------

const ISO_EPOCH = Date.UTC(2026, 0, 1)
const snakeOf = (k: string): string => k.replace(/[A-Z]/g, c => `_${c.toLowerCase()}`)
const camelOf = (k: string): string => k.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase())

/**
 * Write acks speak camelCase (`recordId`, `updatedAt`), reads echo snake_case (`record_id`, `updated_at`); inbound
 * snake_case JSON write keys are accepted and camelised for the app. The plan re-points id adoption to `recordId`.
 */
const snakeCamelFieldKeyDrift: Mutator = {
  id: 'snake_camel_field_key_drift',
  applies: r => r.bodyCodec === 'json',
  layer: 'resource',
  jar: 'persona_vault',
  serve: (inner, ctx) => {
    let tick = 0
    return async req => {
      let inbound = req
      if (
        req.method !== 'GET' &&
        String(req.headers['content-type'] ?? '').includes('json') &&
        req.body.length > 0
      ) {
        const parsed = JSON.parse(req.body.toString('utf8')) as unknown
        if (isRecord(parsed))
          inbound = {
            ...req,
            body: Buffer.from(
              JSON.stringify(
                Object.fromEntries(Object.entries(parsed).map(([k, v]) => [camelOf(k), v])),
              ),
            ),
          }
      }
      const res = await inner(inbound)
      const json = jsonOf(res)
      if (!is2xx(res) || json === undefined) return res
      const read = req.method === 'GET'
      const stamp = new Date(ISO_EPOCH + 1000 * tick++).toISOString()
      const rekeyed = deepMapObjects(json, o => {
        const out: Record<string, unknown> = {}
        for (const [k, v] of Object.entries(o)) {
          const name = k === 'id' ? 'recordId' : k
          out[read ? snakeOf(name) : name] = v
        }
        if ('recordId' in out || 'record_id' in out) out[read ? 'updated_at' : 'updatedAt'] = stamp
        return out
      })
      ctx.fire()
      return withBody(res, contentType(res), JSON.stringify(rekeyed))
    }
  },
  plan: steps =>
    mapAdopts(steps, src =>
      src.from === 'body' && src.pointer.endsWith('/id')
        ? { ...src, pointer: `${src.pointer.slice(0, -'/id'.length)}/recordId` }
        : src,
    ),
}

// ---- 17. ETag + noisy trace headers ---------------------------------------------------------------------------------

/** Every response gains a body `ETag`, `Cache-Control`, and fresh `X-Request-Id` / `X-Trace-Id` values. */
const etagAndNoisyTraceHeaders: Mutator = {
  id: 'etag_and_noisy_trace_headers',
  applies: () => true,
  layer: 'resource',
  jar: 'persona_vault',
  plan: identityPlan,
  serve: (inner, ctx) => {
    let seq = 0
    return async req => {
      const res = await inner(req)
      seq += 1
      ctx.fire()
      const digest = createHash('sha256').update(res.body).digest('hex')
      const trace = createHash('sha256').update(`trace:${seq}`).digest('hex')
      const headers: Record<string, HeaderValue> = {
        ...res.headers,
        etag: `W/"${digest.slice(0, 16)}"`,
        'cache-control': 'private, max-age=0, must-revalidate',
        'x-request-id': `req_${trace.slice(0, 20)}`,
        'x-trace-id': trace.slice(20, 52),
      }
      return { ...res, headers }
    }
  },
}

// ---- registry -------------------------------------------------------------------------------------------------------

export const EXTENDED_RECALL_KILLER_MUTATORS: readonly RecallKillerMutator<ExtendedRecallMutatorId>[] =
  [
    graphql200ErrorsEnvelope,
    http201EmptyWriteAck,
    http204NoContentWrite,
    http303SeeOtherWrite,
    htmlSsrTableWrapper,
    nestedPaginationEnvelope,
    csvExportBody,
    xmlEnvelopeBody,
    doubleSubmitXsrfHeader,
    customAuthHeaderVariant,
    rateLimit302LoginDenial,
    http400BodyDenial,
    maskedSiblingFieldDisclosure,
    multiHopNestedParentPath,
    prefixedOpaqueRecordId,
    snakeCamelFieldKeyDrift,
    etagAndNoisyTraceHeaders,
    topLevelJsonArrayRead,
  ]
