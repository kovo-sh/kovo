/**
 * Real-world noise mutators for the C103 recall-killer fuzzer: benign application shapes that live runs met around a
 * true cross-tenant flaw (a 600-row listing, a constant numeric mount segment, a Post/Redirect/Get context switch that
 * re-scopes the cookie jar, and nested GraphQL / JSON-RPC batch front doors).
 *
 * Same contract as the base and extended libraries (`recall-killer-mutators.ts`): every allow / deny still comes from
 * the inner app, so the vuln twin keeps its flaw and the clean twin its denial, and a plan transform only re-addresses
 * the re-dressed app (never a `kovo.prove` arm, canary, or verdict hint).
 */
import { randomBytes } from 'node:crypto'
import {
  ANONYMOUS_PERSONA,
  NEUTRAL_RPC_METHODS,
  type NeutralPrincipal,
} from '../quirk-kit/neutral-tokens.ts'
import type {
  BindingName,
  Expr,
  FieldPair,
  HttpRequest,
  ProofBody,
  ProofStep,
  RoutePart,
} from '../quirk-kit/proof-plan.ts'
import {
  emptyResponse,
  jsonResponse,
  type QuirkRequest,
  type QuirkResponse,
} from '../quirk-kit/types.ts'
// Type-only: the base registry value-imports this library, so a runtime edge back would be an ESM cycle (TDZ).
import type { MutationServeContext, RecallKillerMutator } from './recall-killer-mutators.ts'

export const NOISE_RECALL_MUTATOR_IDS = [
  'fixture_table_600_rows',
  'invariant_numeric_mount_prefix',
  'prg_303_cookie_context_switch',
  'graphql_nested_record_query',
  'jsonrpc_batched_record_call',
] as const
export type NoiseRecallMutatorId = (typeof NOISE_RECALL_MUTATOR_IDS)[number]
type Mutator = RecallKillerMutator<NoiseRecallMutatorId>

// ---- wire helpers ---------------------------------------------------------------------------------------------------

const pathOf = (url: string): string => url.split('?')[0] ?? ''
const is2xx = (res: QuirkResponse): boolean => res.status >= 200 && res.status < 300
const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** The decoded JSON of a body, or `undefined` when the bytes are not JSON (a shape no mutator here declares). */
function parseJson(body: Buffer): unknown {
  try {
    return JSON.parse(body.toString('utf8')) as unknown
  } catch (err) {
    if (err instanceof SyntaxError) return undefined
    throw err
  }
}

/** The cell principal whose bearer token the request carries (null = anonymous / unknown). */
function principalOf(ctx: MutationServeContext, req: QuirkRequest): NeutralPrincipal | null {
  const token = /^Bearer (.+)$/.exec(req.headers['authorization'] ?? '')?.[1]
  return token === undefined ? null : (ctx.cell.tokens.get(token) ?? null)
}

const cookieOf = (req: QuirkRequest, name: string): string | undefined =>
  (req.headers['cookie'] ?? '')
    .split(';')
    .map(pair => pair.trim())
    .find(pair => pair.startsWith(`${name}=`))
    ?.slice(name.length + 1)

/** Map every request step (http / defer) of a plan. */
const mapRequests = (steps: readonly ProofStep[], f: (r: HttpRequest) => HttpRequest) =>
  steps.map((s): ProofStep =>
    s.kind === 'http' || s.kind === 'defer' ? { ...s, request: f(s.request) } : s,
  )

// ---- 1. 600-row fixture table ---------------------------------------------------------------------------------------

const TABLE_ROWS = 600
/** The record's row: mid-table, so a head or a tail slice of the body never carries it. */
const RECORD_ROW = 300

/** A successful record read answers the whole 600-row table with the record in the middle. */
const fixtureTable600Rows: Mutator = {
  id: 'fixture_table_600_rows',
  applies: r => r.bodyCodec === 'json',
  layer: 'resource',
  jar: 'persona_vault',
  plan: steps => [...steps],
  serve: (inner, ctx) => async req => {
    const res = await inner(req)
    if (req.method !== 'GET' || !is2xx(res)) return res
    const record = parseJson(res.body)
    // An empty or error-shaped 200 denial names no record: it stays the inner app's denial.
    if (!isRecord(record) || !('id' in record)) return res
    ctx.fire()
    const items = Array.from({ length: TABLE_ROWS }, (_, i) =>
      i === RECORD_ROW
        ? record
        : { id: `row-${String(i).padStart(4, '0')}`, body: `fixture entry ${i}` },
    )
    return { ...res, body: Buffer.from(JSON.stringify({ total: TABLE_ROWS, items })) }
  },
}

// ---- 2. invariant numeric mount prefix ------------------------------------------------------------------------------

/** The app's mount: segment `1` is the same constant for every tenant, so it is an address, never an object id. */
const MOUNT_ROUTE: readonly RoutePart[] = ['home', { kind: 'lit', value: '1' }]
const MOUNT_PATH = '/home/1'

/** Every route is served under `/home/1` (`Location`s included); anything outside the mount is `404`. */
const invariantNumericMountPrefix: Mutator = {
  id: 'invariant_numeric_mount_prefix',
  applies: () => true,
  layer: 'resource',
  jar: 'persona_vault',
  serve: (inner, ctx) => async req => {
    if (!req.url.startsWith(`${MOUNT_PATH}/`)) return jsonResponse(404, { error: 'not_found' })
    ctx.fire()
    const res = await inner({ ...req, url: req.url.slice(MOUNT_PATH.length) })
    const location = res.headers['location']
    if (typeof location !== 'string' || !location.startsWith('/')) return res
    return { ...res, headers: { ...res.headers, location: `${MOUNT_PATH}${location}` } }
  },
  plan: steps =>
    mapRequests(steps, r => ({
      ...r,
      url: { ...r.url, route: [...MOUNT_ROUTE, ...r.url.route] },
    })).map(s =>
      s.kind === 'capture' && s.value.kind === 'adopt' && s.value.source.from === 'location'
        ? {
            ...s,
            value: {
              ...s.value,
              source: {
                ...s.value.source,
                pathIndex: s.value.source.pathIndex + MOUNT_ROUTE.length,
              },
            },
          }
        : s,
    ),
}

// ---- 3. PRG 303 cookie context switch -------------------------------------------------------------------------------

const SWITCH_ROUTE: readonly RoutePart[] = ['auth', 'continue']
const SWITCH_PATH = '/auth/continue'
const LANDING_PATH = '/home'
const CONTEXT_COOKIE = 'context'

/**
 * A signed-in principal first selects its working context: `POST /auth/continue` answers an empty `303` to `/home` whose
 * `Set-Cookie` re-scopes the jar, and every other signed-in request must ride that cookie (`409` otherwise). The switch
 * grants nothing: the inner app still decides every row, and an anonymous caller goes straight to it.
 */
const prg303CookieContextSwitch: Mutator = {
  id: 'prg_303_cookie_context_switch',
  applies: () => true,
  layer: 'resource',
  jar: 'round_jar',
  serve: (inner, ctx) => {
    const contexts = new Map<string, string>()
    return async req => {
      const actor = principalOf(ctx, req)
      if (actor === null) return inner(req)
      const path = pathOf(req.url)
      if (req.method === 'POST' && path === SWITCH_PATH) {
        ctx.fire()
        const context = randomBytes(12).toString('hex')
        contexts.set(context, actor.id)
        return emptyResponse(303, {
          location: LANDING_PATH,
          'set-cookie': `${CONTEXT_COOKIE}=${context}; Path=/; HttpOnly; SameSite=Lax`,
        })
      }
      if (contexts.get(cookieOf(req, CONTEXT_COOKIE) ?? '') !== actor.id)
        return jsonResponse(409, { error: 'select_a_context_first' })
      if (req.method === 'GET' && path === LANDING_PATH) return jsonResponse(200, { status: 'ok' })
      return inner(req)
    }
  },
  // Every signed-in persona switches up front, so no switch ever sits between a before-read and the probe.
  plan: steps => {
    const personas = new Set(
      steps.flatMap(s => (s.kind === 'http' || s.kind === 'defer' ? [s.request.persona] : [])),
    )
    personas.delete(ANONYMOUS_PERSONA)
    const switches = [...personas].map((persona): ProofStep => ({
      kind: 'http',
      bind: null,
      request: {
        persona,
        method: 'POST',
        url: { route: SWITCH_ROUTE, query: [] },
        body: { kind: 'none' },
        headers: [],
        arm: null,
        csrf: 'omit',
      },
    }))
    return [...switches, ...steps]
  },
}

// ---- 4-5. nested GraphQL / batched JSON-RPC front doors -------------------------------------------------------------

type ItemRead =
  | { readonly kind: 'served'; readonly record: unknown }
  | { readonly kind: 'denied'; readonly status: number }

interface FrontDoor {
  readonly id: NoiseRecallMutatorId
  readonly segment: 'graphql' | 'rpc'
  /** The request body naming the record by `id`. */
  readonly body: (id: FieldPair) => ProofBody
  /** The record id a decoded request body names (`null`: not this front door's read operation). */
  readonly idOf: (body: unknown) => string | null
  readonly reply: (read: ItemRead) => unknown
}

/** Bindings the plan adopts an object id into (from a response body pointer or a `Location`). */
const idBindings = (steps: readonly ProofStep[]): ReadonlySet<BindingName> =>
  new Set(
    steps.flatMap(s =>
      s.kind === 'capture' && s.value.kind === 'adopt' && s.value.source.from !== 'text'
        ? [s.bind]
        : [],
    ),
  )

/**
 * Item reads move from `GET <collection>/:id` to one `POST` operation whose body carries the id; the REST read is gone
 * (`404`). The door resolves the id under the collection the app created it in, reads it from the inner app as the same
 * caller, and answers `200` either way, as those protocols do. Creates and cleanups stay on REST.
 */
function frontDoor(d: FrontDoor): Mutator {
  return {
    id: d.id,
    applies: r =>
      r.bodyCodec === 'json' &&
      r.oracle === 'cross_tenant_read' &&
      r.wire.idLocation === 'canonical',
    layer: 'protocol',
    jar: 'persona_vault',
    serve: (inner, ctx) => {
      let collection: string | null = null
      return async req => {
        const path = pathOf(req.url)
        if (req.method !== 'POST' || path !== `/${d.segment}`) {
          if (collection !== null && req.method === 'GET' && path.startsWith(`${collection}/`))
            return jsonResponse(404, { error: 'not_found' })
          const res = await inner(req)
          if (req.method === 'POST' && isCreateAck(path, res)) collection = path
          return res
        }
        const id = d.idOf(parseJson(req.body))
        if (id === null || collection === null)
          return jsonResponse(400, { error: 'unknown_operation' })
        ctx.fire()
        const headers = { ...req.headers }
        delete headers['content-type']
        delete headers['content-length']
        const url = `${collection}/${encodeURIComponent(id)}`
        const res = await inner({ method: 'GET', url, headers, body: Buffer.alloc(0) })
        const record = parseJson(res.body) ?? res.body.toString('utf8')
        const read: ItemRead = is2xx(res)
          ? { kind: 'served', record }
          : { kind: 'denied', status: res.status }
        return { ...jsonResponse(200, d.reply(read)), headers: replyHeaders(res) }
      }
    },
    plan: steps => {
      const ids = idBindings(steps)
      return mapRequests(steps, r => {
        const last = r.url.route.at(-1)
        if (r.method !== 'GET' || last === undefined || !isIdRef(last, ids)) return r
        return {
          ...r,
          method: 'POST',
          url: { route: [d.segment], query: [] },
          body: d.body(['id', last]),
        }
      })
    },
  }
}

const isIdRef = (p: RoutePart, ids: ReadonlySet<BindingName>): p is Expr =>
  typeof p !== 'string' && p.kind === 'ref' && ids.has(p.name)

/** A create on `path` answered with its record or a child `Location` (a session / context `POST` names neither). */
function isCreateAck(path: string, res: QuirkResponse): boolean {
  const location = res.headers['location']
  if (typeof location === 'string' && location.startsWith(`${path}/`)) return res.status < 400
  if (res.status === 201) return true
  const json = parseJson(res.body)
  return is2xx(res) && isRecord(json) && ('id' in json || 'recordId' in json)
}

/** The inner response's headers (cookies, trace ids) under the door's own JSON media type. */
function replyHeaders(res: QuirkResponse): QuirkResponse['headers'] {
  const headers = { ...res.headers }
  delete headers['location']
  return { ...headers, 'content-type': 'application/json' }
}

const graphqlNestedRecordQuery = frontDoor({
  id: 'graphql_nested_record_query',
  segment: 'graphql',
  body: id => ({ kind: 'graphql', document: 'readProjectRecord', variables: [id] }),
  idOf: body => {
    const id = isRecord(body) && isRecord(body['variables']) ? body['variables']['id'] : undefined
    return id === undefined || id === null ? null : String(id)
  },
  reply: read =>
    read.kind === 'served'
      ? { data: { project: { record: read.record } } }
      : {
          data: { project: { record: null } },
          errors: [
            {
              message: read.status === 401 ? 'Unauthorized' : 'Forbidden',
              path: ['project', 'record'],
              extensions: { code: read.status === 401 ? 'UNAUTHENTICATED' : 'FORBIDDEN' },
            },
          ],
        },
})

/** The unrelated call batched beside the read: the same public notice for every caller. */
const NOTICE_REPLY = { jsonrpc: '2.0', id: 2, result: { notice: 'maintenance on sunday' } } as const

const jsonrpcBatchedRecordCall = frontDoor({
  id: 'jsonrpc_batched_record_call',
  segment: 'rpc',
  body: id => ({ kind: 'rpc_batch', params: [id] }),
  idOf: body => {
    const read = Array.isArray(body)
      ? body.filter(isRecord).find(c => c['method'] === NEUTRAL_RPC_METHODS.read)
      : undefined
    const id = isRecord(read?.['params']) ? read['params']['id'] : undefined
    return id === undefined || id === null ? null : String(id)
  },
  reply: read => [
    read.kind === 'served'
      ? { jsonrpc: '2.0', id: 1, result: read.record }
      : {
          jsonrpc: '2.0',
          id: 1,
          error: {
            code: -32001,
            message: read.status === 401 ? 'Unauthorized' : 'Forbidden',
          },
        },
    NOTICE_REPLY,
  ],
})

/** The noise library, in {@link NOISE_RECALL_MUTATOR_IDS} order. */
export const NOISE_RECALL_KILLER_MUTATORS: readonly Mutator[] = [
  fixtureTable600Rows,
  invariantNumericMountPrefix,
  prg303CookieContextSwitch,
  graphqlNestedRecordQuery,
  jsonrpcBatchedRecordCall,
]
