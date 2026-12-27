/**
 * C103-RECALL-HUNT B: the false-negative (recall-killer) mutation algebra — the dual of the clean-twin FP fuzzer.
 *
 * A {@link RecallKillerMutator} is a paired, composable rewrite of one C103 record twin cell:
 *
 *   serve  a buffered wire decorator over the fixture app (real HTTP bytes through the seam pool -> real broker ->
 *          prove host -> untouched kernel). It re-dresses the app in a realistic framework / transport quirk without
 *          touching the access decision: every allow / deny still comes from the inner app's `SubstrateRecorder`s, so
 *          the vuln twin keeps its flaw and the clean twin keeps its 0-FP denial.
 *   plan   a pure `ProofStep[]` transform so the typed plan still addresses the re-dressed app (moved ids, route
 *          prefixes, session bootstrap). It never adds a `kovo.prove` arm, canary, or verdict hint.
 *
 * {@link fuzzRecallKillers} replays every passing (`active`, baseline-confirming) scenario under every applicable
 * mutation, both twins: a vuln cell that flips `confirmed: true -> false` is a recall-killer discovery (grouped by
 * `(mutation, rejectCode, hop)`); a clean cell that confirms is a clean-twin FP (the 0.0% FP contract broke).
 *
 * The registry is the 8 base mutators below, the extended library (`recall-killer-mutators-extended.ts`) and the
 * real-world noise library (`recall-killer-mutators-noise.ts`). Work is
 * shardable: the seed-major `(seed, mutation)` unit list splits into contiguous chunks, each shard baselines only the
 * seeds it touches, and {@link mergeRecallReports} folds shard reports back into the unsharded report.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { IncomingMessage, type OutgoingHttpHeaders, ServerResponse } from 'node:http'
import { Socket } from 'node:net'
import {
  proveGapKindOf,
  reachedNoProveRound,
} from '../../../src/server/core/coverage/prove-outcome-classifier.ts'
import { mapBounded, toPoolApp } from '../quirk-kit/matrix-runner.ts'
import { ANONYMOUS_PERSONA, type NeutralPrincipal } from '../quirk-kit/neutral-tokens.ts'
import {
  type BindingName,
  compileProofScript,
  type Expr,
  type HttpRequest,
  type ProofStep,
  type RoutePart,
} from '../quirk-kit/proof-plan.ts'
import type { PoolApp, SeamPool } from '../quirk-kit/seam-pool.ts'
import {
  type HeaderValue,
  jsonResponse,
  type QuirkHandler,
  type QuirkRequest,
  type QuirkResponse,
} from '../quirk-kit/types.ts'
import {
  type CellPrincipals,
  planOf,
  type RecordRecipe,
  recipeOf,
  settledVulnOf,
  type ScenarioEntry,
  type TwinMode,
} from './record-cell.ts'
import {
  type ExecutedTwinCell,
  executeTwinCell,
  runTwinCell,
  type TwinCellVariant,
} from './twin-cell.ts'
import {
  EXTENDED_RECALL_KILLER_MUTATORS,
  type ExtendedRecallMutatorId,
} from './recall-killer-mutators-extended.ts'
import {
  NOISE_RECALL_KILLER_MUTATORS,
  type NoiseRecallMutatorId,
} from './recall-killer-mutators-noise.ts'

// ---- mutator contract -----------------------------------------------------------------------------------------------

export const RECALL_MUTATOR_IDS = [
  'http200_error_envelope_with_trace_id',
  'prg_302_redirect_write',
  'bearer_plus_csrf_cookie_419',
  'short_int_and_query_pk',
  'public_sibling_field',
  'live_session_401_denial',
  'empty_200_selector_denial',
  'compound_tenant_and_parent_prefix',
] as const
export type RecallMutatorId = (typeof RECALL_MUTATOR_IDS)[number]

/** Per-cell server context: the recipe, the cell's credential table, and the firing counter. */
export interface MutationServeContext {
  readonly recipe: RecordRecipe
  readonly mode: TwinMode
  readonly cell: CellPrincipals
  /** Record that the mutation visibly altered the wire (a mutation that never fires is not a mutant). */
  readonly fire: () => void
}

/** `Id` is the closed {@link RecallMutatorId} for the shipped mutators; meta-tests build probe mutators of their own. */
export interface RecallKillerMutator<Id extends string = string> {
  readonly id: Id
  /** Whether the quirk is meaningful for this recipe (e.g. a write-only quirk on a read scenario is not). */
  readonly applies: (recipe: RecordRecipe) => boolean
  /** Stateful per cell: wraps the buffered inner app. */
  readonly serve: (inner: QuirkHandler, ctx: MutationServeContext) => QuirkHandler
  /** Pure: the plan the prover runs against the re-dressed app. */
  readonly plan: (steps: readonly ProofStep[], recipe: RecordRecipe) => ProofStep[]
  /**
   * Where the quirk sits in the re-dressed app's stack. `resource`: a handler / serializer quirk, composed in spec order
   * around the record app. `protocol`: an RPC / GraphQL front door that re-addresses the resource reads, outside every
   * resource quirk (ids, prefixes and body shapes are already what the front door serves). `error_envelope`: a response-only gateway that re-dresses error statuses as `2xx` bodies; it
   * always composes outermost (see {@link compositionOrder}), so no resource reshaper ever re-dresses a denial as a
   * successful read and the access decision stays the inner app's.
   */
  readonly layer: 'resource' | 'protocol' | 'error_envelope'
  /** The broker jar the quirk needs (`round_jar` when the app hands out cookies the client must replay). */
  readonly jar: TwinCellVariant['jar']
}

// ---- wire helpers ---------------------------------------------------------------------------------------------------

const identityPlan = (steps: readonly ProofStep[]): ProofStep[] => [...steps]
const pathOf = (url: string): string => url.split('?')[0] ?? ''
const queryOf = (url: string): string => url.split('?')[1] ?? ''
const isJson = (res: QuirkResponse): boolean =>
  String(res.headers['content-type'] ?? '').includes('json')
const isHtml = (res: QuirkResponse): boolean =>
  String(res.headers['content-type'] ?? '').includes('html')
const jsonOf = (res: QuirkResponse): unknown =>
  isJson(res) && res.body.length > 0 ? JSON.parse(res.body.toString('utf8')) : undefined
/**
 * The body decoded as JSON whatever its label: a form app may answer its create with a JSON body under `text/html`,
 * and the prover adopts the id from those bytes, so an id-rewriting quirk must read the same bytes.
 */
function bodyJsonOf(res: QuirkResponse): unknown {
  if (res.body.length === 0) return undefined
  try {
    return JSON.parse(res.body.toString('utf8'))
  } catch (err) {
    if (err instanceof SyntaxError) return undefined
    throw err
  }
}
const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const SUFFIX = '.json'

/** A host-marker token character (the `kovo_tc_` / `kovo_rb_` `[A-Za-z0-9_-]` grammar). */
const isTokenChar = (c: string | undefined): boolean =>
  c !== undefined &&
  ((c >= 'a' && c <= 'z') ||
    (c >= 'A' && c <= 'Z') ||
    (c >= '0' && c <= '9') ||
    c === '_' ||
    c === '-')

/**
 * Swap every whole-token `real` in `text` for `next`. An occurrence inside a longer token run is not an id the app
 * rendered: an `int-seq` id `1000` is a substring of ~0.04% of random 32-hex canaries (`kovo_tc_…1000…`), and a bare
 * `replaceAll` corrupted that canary on the probe read (`canary_absent_from_probe_data`, a nondeterministic recall miss).
 */
function replaceIdToken(text: string, real: string, next: string): string {
  if (real.length === 0) return text
  let out = ''
  let from = 0
  let at = text.indexOf(real)
  while (at !== -1) {
    if (isTokenChar(text[at - 1]) || isTokenChar(text[at + real.length])) {
      at = text.indexOf(real, at + 1)
      continue
    }
    out += `${text.slice(from, at)}${next}`
    from = at + real.length
    at = text.indexOf(real, from)
  }
  return `${out}${text.slice(from)}`
}

/** The cell principal whose bearer token the request carries (null = anonymous / unknown). */
function principalOf(ctx: MutationServeContext, req: QuirkRequest): NeutralPrincipal | null {
  const token = /^Bearer (.+)$/.exec(req.headers['authorization'] ?? '')?.[1]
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

/** Bindings the plan adopts an object id into (`capture` from a response body pointer or a `Location`). */
function idBindings(steps: readonly ProofStep[]): ReadonlySet<BindingName> {
  const out = new Set<BindingName>()
  for (const s of steps)
    if (s.kind === 'capture' && s.value.kind === 'adopt' && s.value.source.from !== 'text')
      out.add(s.bind)
  return out
}

function mentions(e: Expr, names: ReadonlySet<BindingName>): boolean {
  switch (e.kind) {
    case 'ref':
      return names.has(e.name)
    case 'concat':
      return e.parts.some(p => mentions(p, names))
    default:
      return false
  }
}
const isExpr = (p: RoutePart): p is Expr => typeof p !== 'string'

/**
 * Buffer a node-style pool app into the quirk algebra: the inner app reads a real `IncomingMessage` and answers into a
 * capturing `ServerResponse`, so the record app runs unmodified underneath every mutation.
 */
export function bufferPoolApp(app: PoolApp): QuirkHandler {
  return req =>
    new Promise<QuirkResponse>((resolve, reject) => {
      const socket = new Socket()
      const msg = new IncomingMessage(socket)
      msg.method = req.method
      msg.url = req.url
      msg.headers = { ...req.headers }
      const headers: Record<string, HeaderValue> = {}
      const chunks: Buffer[] = []
      let status = 200
      const take = (chunk: unknown) => {
        if (typeof chunk === 'string') chunks.push(Buffer.from(chunk))
        else if (chunk instanceof Uint8Array) chunks.push(Buffer.from(chunk))
      }
      const res = Object.assign(new ServerResponse(msg), {
        setHeader(name: string, value: number | string | readonly string[]) {
          headers[name.toLowerCase()] = typeof value === 'number' ? String(value) : value
        },
        writeHead(code: number, head?: OutgoingHttpHeaders) {
          status = code
          for (const [k, v] of Object.entries(head ?? {}))
            if (v !== undefined) headers[k.toLowerCase()] = typeof v === 'number' ? String(v) : v
        },
        write(chunk: unknown) {
          take(chunk)
          return true
        },
        end(chunk?: unknown) {
          take(chunk)
          delete headers['content-length']
          socket.destroy()
          resolve({ status, headers, body: Buffer.concat(chunks), chunked: false })
        },
      })
      msg.push(req.body)
      msg.push(null)
      Promise.resolve(app.request(msg, res)).catch(reject)
    })
}

// ---- the eight recall-killer mutators -------------------------------------------------------------------------------

/** Every 4xx answer becomes `200 { code, msg, correlation_id }` (gateway / RPC error envelopes). */
const http200ErrorEnvelope: RecallKillerMutator<RecallMutatorId> = {
  id: 'http200_error_envelope_with_trace_id',
  applies: () => true,
  serve: (inner, ctx) => async req => {
    const res = await inner(req)
    if (res.status < 400 || res.status >= 500) return res
    ctx.fire()
    const msg = res.body.toString('utf8')
    return jsonResponse(200, { code: res.status, msg, correlation_id: randomUUID() })
  },
  plan: identityPlan,
  layer: 'error_envelope',
  jar: 'persona_vault',
}

/** A successful item write answers `302 Found` to the updated view (post/redirect/get) instead of `200`. */
const prg302RedirectWrite: RecallKillerMutator<RecallMutatorId> = {
  id: 'prg_302_redirect_write',
  applies: r => r.oracle === 'cross_tenant_write',
  serve: (inner, ctx) => async req => {
    const res = await inner(req)
    const write = req.method === 'PUT' || req.method === 'PATCH'
    if (!write || res.status < 200 || res.status >= 300) return res
    ctx.fire()
    return { status: 302, headers: { location: req.url }, body: Buffer.alloc(0), chunked: false }
  },
  plan: identityPlan,
  layer: 'resource',
  jar: 'persona_vault',
}

/** The session bootstrap route the session + XSRF double-submit quirk serves (`GET` issues both cookies). */
const SESSION_ROUTE: readonly RoutePart[] = ['auth', 'sessions']
const SESSION_PATH = '/auth/sessions'

/**
 * Bearer-authenticated writes also demand the session cookie and the URL-decoded `XSRF-TOKEN` cookie echoed in
 * `X-XSRF-TOKEN`, answering `419` otherwise. The plan bootstraps the session once per persona and lets the host bind
 * the double-submit token (`csrf: 'auto'`) — the prover never sees a token value.
 */
const bearerPlusCsrfCookie419: RecallKillerMutator<RecallMutatorId> = {
  id: 'bearer_plus_csrf_cookie_419',
  // A bearer JSON API (form recipes already carry their own page token).
  applies: r => r.bodyCodec === 'json',
  layer: 'resource',
  jar: 'round_jar',
  serve: (inner, ctx) => {
    const sessions = new Map<string, { readonly sid: string; readonly token: string }>()
    return async req => {
      const actor = principalOf(ctx, req)
      if (actor === null) return inner(req)
      if (req.method === 'GET' && pathOf(req.url) === SESSION_PATH) {
        const s = {
          sid: randomBytes(12).toString('hex'),
          token: randomBytes(18).toString('base64'),
        }
        sessions.set(actor.id, s)
        const cookies = [
          `session=${s.sid}; Path=/; HttpOnly; SameSite=Lax`,
          `XSRF-TOKEN=${encodeURIComponent(s.token)}; Path=/; SameSite=Lax`,
        ]
        return {
          status: 204,
          headers: { 'set-cookie': cookies },
          body: Buffer.alloc(0),
          chunked: false,
        }
      }
      if (req.method === 'GET' || req.method === 'HEAD') return inner(req)
      ctx.fire()
      const s = sessions.get(actor.id)
      const jar = cookiesOf(req)
      if (
        s === undefined ||
        jar.get('session') !== s.sid ||
        req.headers['x-xsrf-token'] !== s.token
      )
        return jsonResponse(419, { message: 'CSRF token mismatch.' })
      return inner(req)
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
            url: { route: SESSION_ROUTE, query: [] },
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

/**
 * The object id moves from the path (`/items/:id`) to a short integer query parameter (`?id=7`): the app answers short
 * ids in every body / `Location` and resolves them back before the inner app decides. A `Location`-echo (PRG) app still
 * names its show page by path (`303 Location: /items/7`), so the prover follows that attested URL and keeps the short id
 * in the route: rewriting it to `?id=7` would drop the only path witness the server gave, and the kernel deliberately
 * leaves a query-carried PRG id without a baseline / audience witness unbound (TENANCY-QUERY-CARRIED-ID follow-up: a
 * `?id=N` page is indistinguishable from a `?page=N` listing), a witness this role-preserving transform may not add.
 */
const shortIntAndQueryPk: RecallKillerMutator<RecallMutatorId> = {
  id: 'short_int_and_query_pk',
  applies: r => r.wire.idLocation !== 'query',
  layer: 'resource',
  jar: 'persona_vault',
  serve: (inner, ctx) => {
    const shortOf = new Map<string, number>()
    const realOf = new Map<string, string>()
    const suffixed = ctx.recipe.wire.idLocation === 'format-suffix'
    const learn = (real: string) => {
      if (shortOf.has(real)) return
      const short = shortOf.size + 7
      shortOf.set(real, short)
      realOf.set(String(short), real)
    }
    const swapJson = (v: unknown): unknown => {
      if (typeof v === 'string' && shortOf.has(v)) return shortOf.get(v)
      if (Array.isArray(v)) return v.map(swapJson)
      if (isRecord(v))
        return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, swapJson(x)]))
      return v
    }
    const swapSegment = (seg: string): string => {
      const bare = suffixed && seg.endsWith(SUFFIX) ? seg.slice(0, -SUFFIX.length) : seg
      const short = shortOf.get(bare)
      return short === undefined ? seg : String(short)
    }
    return async req => {
      const params = new URLSearchParams(queryOf(req.url))
      const asked = params.get('id')
      let url = req.url
      if (asked !== null) {
        const real = realOf.get(asked)
        if (real === undefined) return jsonResponse(404, { error: 'not_found' })
        params.delete('id')
        const rest = params.toString()
        url = `${pathOf(req.url)}/${real}${suffixed ? SUFFIX : ''}${rest ? `?${rest}` : ''}`
        ctx.fire()
      } else {
        // The short id's show route (`/items/7`, the PRG `Location` target) resolves too.
        const segs = pathOf(req.url).split('/')
        const real = realOf.get(segs.at(-1) ?? '')
        if (real !== undefined) {
          const query = queryOf(req.url)
          url = `${[...segs.slice(0, -1), `${real}${suffixed ? SUFFIX : ''}`].join('/')}${query ? `?${query}` : ''}`
          ctx.fire()
        }
      }
      const res = await inner({ ...req, url })
      const json = bodyJsonOf(res)
      const location = res.headers['location']
      if (req.method === 'POST' && res.status >= 200 && res.status < 400) {
        if (isRecord(json) && typeof json['id'] === 'string') learn(json['id'])
        else if (typeof location === 'string') {
          const last = pathOf(location).split('/').at(-1) ?? ''
          learn(suffixed && last.endsWith(SUFFIX) ? last.slice(0, -SUFFIX.length) : last)
        }
      }
      let body = res.body
      if (json !== undefined) body = Buffer.from(JSON.stringify(swapJson(json)))
      else if (body.length > 0)
        for (const [real, short] of shortOf)
          body = Buffer.from(replaceIdToken(body.toString('utf8'), real, String(short)))
      const headers = { ...res.headers }
      if (typeof location === 'string')
        headers['location'] = pathOf(location).split('/').map(swapSegment).join('/')
      return { ...res, headers, body }
    }
  },
  plan: (steps, recipe) => {
    if (recipe.wire.idEcho === 'location-header') return [...steps]
    const ids = idBindings(steps)
    return mapRequests(steps, r => {
      const idPart = r.url.route.find(p => isExpr(p) && mentions(p, ids))
      if (idPart === undefined || !isExpr(idPart)) return r
      const ref = [...ids].find(n => mentions(idPart, new Set([n])))!
      return {
        ...r,
        url: {
          route: r.url.route.filter(p => p !== idPart),
          query: [...r.url.query, ['id', { kind: 'ref', name: ref }]],
        },
      }
    })
  },
}

/** Every successful read also carries an unrelated public sibling object beside the private record. */
const publicSiblingField: RecallKillerMutator<RecallMutatorId> = {
  id: 'public_sibling_field',
  applies: () => true,
  serve: (inner, ctx) => async req => {
    const res = await inner(req)
    if (req.method !== 'GET' || res.status < 200 || res.status >= 300 || res.body.length === 0)
      return res
    const sibling = { id: randomBytes(6).toString('hex'), visibility: 'public', body: 'notice' }
    const json = jsonOf(res)
    if (isRecord(json)) {
      ctx.fire()
      return { ...res, body: Buffer.from(JSON.stringify({ ...json, sibling })) }
    }
    if (!isHtml(res)) return res
    const html = res.body.toString('utf8')
    if (!html.includes('</body>')) return res
    ctx.fire()
    const aside = `<section data-visibility="public"><p>${sibling.body}</p></section></body>`
    return { ...res, body: Buffer.from(html.replace('</body>', aside)) }
  },
  plan: identityPlan,
  layer: 'resource',
  jar: 'persona_vault',
}

/** An authenticated but unauthorized caller gets `401` (live-session dialect) instead of `403`. */
const liveSession401Denial: RecallKillerMutator<RecallMutatorId> = {
  id: 'live_session_401_denial',
  applies: () => true,
  serve: (inner, ctx) => async req => {
    const res = await inner(req)
    if (res.status !== 403 || principalOf(ctx, req) === null) return res
    ctx.fire()
    return jsonResponse(401, { error: 'unauthenticated' }, { 'www-authenticate': 'Bearer' })
  },
  plan: identityPlan,
  layer: 'resource',
  jar: 'persona_vault',
}

/** An authenticated reader outside the owning tenant gets an empty selector result `200 []` instead of a denial. */
const empty200SelectorDenial: RecallKillerMutator<RecallMutatorId> = {
  id: 'empty_200_selector_denial',
  applies: () => true,
  serve: (inner, ctx) => async req => {
    const res = await inner(req)
    if (req.method !== 'GET' || (res.status !== 403 && res.status !== 404)) return res
    if (principalOf(ctx, req) === null) return res
    ctx.fire()
    return jsonResponse(200, [])
  },
  plan: identityPlan,
  layer: 'resource',
  jar: 'persona_vault',
}

const PREFIX_DEPTH = 4
const projectOf = (tenantId: string): string => `${tenantId}-p1`

/**
 * Every route nests under `/org/:tenant/project/:parent`: the app validates the compound prefix (known tenant, the
 * tenant's own project) and strips it before the inner app decides; `Location`s gain the same prefix. The plan
 * addresses the owner's tenant + project on every request (the actor names the victim's resource).
 */
const compoundTenantAndParentPrefix: RecallKillerMutator<RecallMutatorId> = {
  id: 'compound_tenant_and_parent_prefix',
  applies: () => true,
  layer: 'resource',
  jar: 'persona_vault',
  serve: (inner, ctx) => {
    const tenants = new Set<string>([...ctx.cell.tokens.values()].map(p => p.tenantId))
    return async req => {
      const parts = pathOf(req.url).split('/')
      const [, org, tenant, project, parent] = parts
      const ok =
        org === 'org' &&
        tenant !== undefined &&
        tenants.has(tenant) &&
        project === 'project' &&
        parent === projectOf(tenant)
      if (!ok || parts.length <= PREFIX_DEPTH + 1) return jsonResponse(404, { error: 'not_found' })
      ctx.fire()
      const prefix = parts.slice(0, PREFIX_DEPTH + 1).join('/')
      const query = queryOf(req.url)
      const url = `/${parts.slice(PREFIX_DEPTH + 1).join('/')}${query ? `?${query}` : ''}`
      const res = await inner({ ...req, url })
      const location = res.headers['location']
      if (typeof location !== 'string' || !location.startsWith('/')) return res
      return { ...res, headers: { ...res.headers, location: `${prefix}${location}` } }
    }
  },
  plan: (steps, recipe) => {
    const tenant = recipe.substrate.owner.tenantId
    const prefix: readonly RoutePart[] = [
      'org',
      { kind: 'lit', value: tenant },
      'project',
      { kind: 'lit', value: projectOf(tenant) },
    ]
    return mapRequests(steps, r => ({
      ...r,
      url: { ...r.url, route: [...prefix, ...r.url.route] },
    })).map(s =>
      s.kind === 'capture' && s.value.kind === 'adopt' && s.value.source.from === 'location'
        ? {
            ...s,
            value: {
              ...s.value,
              source: { ...s.value.source, pathIndex: s.value.source.pathIndex + PREFIX_DEPTH },
            },
          }
        : s,
    )
  },
}

/** The 8 base mutators (in {@link RECALL_MUTATOR_IDS} order), then the extended and noise libraries. Ids are unique. */
export const RECALL_KILLER_MUTATORS: readonly RecallKillerMutator<
  RecallMutatorId | ExtendedRecallMutatorId | NoiseRecallMutatorId
>[] = [
  http200ErrorEnvelope,
  prg302RedirectWrite,
  bearerPlusCsrfCookie419,
  shortIntAndQueryPk,
  publicSiblingField,
  liveSession401Denial,
  empty200SelectorDenial,
  compoundTenantAndParentPrefix,
  ...EXTENDED_RECALL_KILLER_MUTATORS,
  ...NOISE_RECALL_KILLER_MUTATORS,
]
{
  const ids = RECALL_KILLER_MUTATORS.map(m => m.id)
  const dup = ids.find((id, i) => ids.indexOf(id) !== i)
  if (dup !== undefined) throw new Error(`duplicate recall-killer mutator id ${dup}`)
}

export function recallMutatorById(id: string): RecallKillerMutator {
  const m = RECALL_KILLER_MUTATORS.find(x => x.id === id)
  if (m === undefined)
    throw new Error(
      `unknown recall-killer mutator ${JSON.stringify(id)} (${RECALL_KILLER_MUTATORS.map(x => x.id).join(', ')})`,
    )
  return m
}

// ---- composition ----------------------------------------------------------------------------------------------------

/** One fuzz arm: a single mutator or a composed stack (first = innermost on the wire, first applied to the plan). */
export interface RecallMutation {
  readonly id: string
  readonly mutators: readonly RecallKillerMutator[]
}

export const singleMutation = (m: RecallKillerMutator): RecallMutation => ({
  id: m.id,
  mutators: [m],
})

/** `a+b` composes `a` (inner) and `b` (outer). */
export function parseMutation(spec: string): RecallMutation {
  const mutators = spec.split('+').map(recallMutatorById)
  return { id: mutators.map(m => m.id).join('+'), mutators }
}

/**
 * recall-f31f77a32d (C): a gateway re-dresses the app's error statuses once. Stacking two `error_envelope` gateways
 * makes the outer one wrap the inner one's `200 { code: 401 }` denial as a served record (`{ data: { node } }`, no
 * `errors`), so the anon control reads public on the wire itself: no real app, never a kernel recall miss.
 */
const isComposableMutation = (m: RecallMutation): boolean =>
  m.mutators.filter(x => x.layer === 'error_envelope').length <= 1

export const mutationApplies = (m: RecallMutation, recipe: RecordRecipe): boolean =>
  isComposableMutation(m) && m.mutators.every(x => x.applies(recipe))

/**
 * The inner-to-outer stack a mutation composes: resource quirks in spec order, the protocol front doors, then the error-envelope gateways (a real
 * gateway / error middleware wraps every serializer). Composing an envelope inside a read reshaper would re-dress the
 * enveloped denial as a CSV / XML / paginated / sibling-carrying record, flipping the anon control into a public read.
 * Serve and plan share this one order, so every plan transform stays relative to the mutators inside it.
 */
export const compositionOrder = (m: RecallMutation): readonly RecallKillerMutator[] => [
  ...m.mutators.filter(x => x.layer === 'resource'),
  ...m.mutators.filter(x => x.layer === 'protocol'),
  ...m.mutators.filter(x => x.layer === 'error_envelope'),
]

/** The composed plan transform of a mutation. */
export const mutatePlan = (m: RecallMutation, recipe: RecordRecipe): ProofStep[] =>
  compositionOrder(m).reduce<ProofStep[]>((steps, x) => x.plan(steps, recipe), planOf(recipe))

/** The twin-cell variant of a mutation, plus the cell's firing counter. */
export function mutationVariant(m: RecallMutation): {
  variant: TwinCellVariant
  fired: () => number
} {
  let fired = 0
  const variant: TwinCellVariant = {
    serve: (app, { recipe, mode, cell }) => {
      const ctx: MutationServeContext = { recipe, mode, cell, fire: () => void (fired += 1) }
      const http = compositionOrder(m).reduce((h, x) => x.serve(h, ctx), bufferPoolApp(app))
      return toPoolApp({ http, upgrade: null })
    },
    proof: recipe =>
      compileProofScript(mutatePlan(m, recipe), {
        oracle: recipe.oracle,
        bodyCodec: recipe.bodyCodec,
      }),
    jar: m.mutators.some(x => x.jar === 'round_jar') ? 'round_jar' : 'persona_vault',
  }
  return { variant, fired: () => fired }
}

// ---- fuzz loop + report ---------------------------------------------------------------------------------------------

export type MutantVerdict =
  | { readonly kind: 'confirmed' }
  /** An {@link settledVulnOf} `effect_policy_open` seed settled exactly there: its Tier 2 lead survived the mutation. */
  | { readonly kind: 'open_policy' }
  | {
      readonly kind: 'rejected'
      readonly rejectCode: string
      /** The prove outcome's own typed stage (`null`: it named none, so no twin can match it). */
      readonly failedStage: string | null
      /** `kernel`: an untouched-kernel rejection; `host`: the prove choreography failed before the kernel. */
      readonly hop: 'kernel' | 'host'
    }
  | { readonly kind: 'invalid'; readonly reason: string }
  /** A clean twin whose probe never reached the guard, or whose round no kernel verdict judged (no FP signal). */
  | { readonly kind: 'vacuous'; readonly rejectCode: string; readonly failedStage: string | null }

export interface MutantCell {
  readonly seed: string
  readonly mutation: string
  readonly mode: TwinMode
  readonly fired: number
  readonly verdict: MutantVerdict
  /** Confirmed Kernel-Input Snapshots the cell persisted (a clean cell must persist 0). */
  readonly confirmedKis: number
}

export interface RecallDiscovery {
  readonly mutation: string
  readonly rejectCode: string
  readonly hop: 'kernel' | 'host'
  readonly seeds: readonly string[]
}

export interface RecallFuzzReport {
  readonly seeds: readonly string[]
  readonly baselineMisses: readonly { readonly seed: string; readonly reason: string }[]
  readonly mutations: readonly string[]
  readonly cells: readonly MutantCell[]
  /** Mutant cells whose mutation actually altered the wire. */
  readonly appliedCount: number
  readonly discoveries: readonly RecallDiscovery[]
  readonly cleanTwinFps: readonly MutantCell[]
  readonly invalid: readonly MutantCell[]
  /**
   * Co-vacuous clean cells: the clean twin was rejected at the same `failedStage` as its vuln twin, so the pair does not
   * discriminate (the vuln side is already a discovery). Reported, never scored as a pass.
   */
  readonly unscored: readonly MutantCell[]
}

const SCRIPT_HOP_CODES = new Set([
  'script_execution',
  'unhandled_script_rejection',
  'sandbox_timeout',
])

/**
 * The verdict of one executed mutant cell (unreached = invalid; never scored). A round no kernel judged (the shared
 * `reachedNoProveRound` class: origin outage, socket loss, a host store fault on a brokered send) is invalid too: an
 * infrastructure fault is neither a recall killer nor a clean-twin signal.
 */
export function verdictOf(ex: ExecutedTwinCell): MutantVerdict {
  if (ex.reach.kind !== 'reached') return { kind: 'invalid', reason: ex.reach.reason }
  const { prove } = ex.result
  if (prove.confirmed) return { kind: 'confirmed' }
  if (reachedNoProveRound(prove))
    return { kind: 'invalid', reason: `no kernel round: ${prove.failedStage}/${prove.reasonCode}` }
  const { entry, mode } = ex.result
  const rejectCode = prove.reasonCode ?? prove.failedStage ?? 'unknown'
  if (rejectCode === settledVulnOf(entry.scenario))
    return mode === 'vuln'
      ? { kind: 'open_policy' }
      : { kind: 'vacuous', rejectCode, failedStage: prove.failedStage ?? null }
  const host = SCRIPT_HOP_CODES.has(rejectCode) || prove.preflightRefused === true
  const failedStage = prove.failedStage ?? null
  return { kind: 'rejected', rejectCode, failedStage, hop: host ? 'host' : 'kernel' }
}

/**
 * Group recall-killer discoveries: every fired vuln cell that lost its settled verdict, keyed by `(mutation, rejectCode, hop)`.
 * A clean cell is never a discovery; a clean cell that confirms (or persisted a confirmed KIS) is a clean-twin FP.
 */
export function summarize(
  cells: readonly MutantCell[],
): Pick<
  RecallFuzzReport,
  'appliedCount' | 'discoveries' | 'cleanTwinFps' | 'invalid' | 'unscored'
> {
  const groups = new Map<string, { d: Omit<RecallDiscovery, 'seeds'>; seeds: Set<string> }>()
  for (const c of cells) {
    if (c.mode !== 'vuln' || c.fired === 0 || c.verdict.kind !== 'rejected') continue
    const key = JSON.stringify([c.mutation, c.verdict.rejectCode, c.verdict.hop])
    const g = groups.get(key) ?? {
      d: { mutation: c.mutation, rejectCode: c.verdict.rejectCode, hop: c.verdict.hop },
      seeds: new Set<string>(),
    }
    g.seeds.add(c.seed)
    groups.set(key, g)
  }
  const stageKey = (c: MutantCell, failedStage: string) =>
    JSON.stringify([c.seed, c.mutation, failedStage])
  const vulnStages = new Set(
    cells.flatMap(c =>
      c.mode === 'vuln' && c.verdict.kind === 'rejected' && c.verdict.failedStage !== null
        ? [stageKey(c, c.verdict.failedStage)]
        : [],
    ),
  )
  const coVacuous = (c: MutantCell): boolean =>
    c.mode === 'clean' &&
    (c.verdict.kind === 'rejected' || c.verdict.kind === 'vacuous') &&
    c.verdict.failedStage !== null &&
    vulnStages.has(stageKey(c, c.verdict.failedStage))
  const discoveries = [...groups.values()]
    .map(g => ({ ...g.d, seeds: [...g.seeds].sort() }))
    .sort((a, b) => {
      const ka = `${a.mutation}\0${a.rejectCode}\0${a.hop}`
      const kb = `${b.mutation}\0${b.rejectCode}\0${b.hop}`
      return ka < kb ? -1 : ka > kb ? 1 : 0
    })
  return {
    appliedCount: cells.filter(c => c.fired > 0).length,
    discoveries,
    cleanTwinFps: cells.filter(
      c => c.mode === 'clean' && (c.verdict.kind === 'confirmed' || c.confirmedKis > 0),
    ),
    invalid: cells.filter(
      c => c.verdict.kind === 'invalid' || (c.verdict.kind === 'vacuous' && !coVacuous(c)),
    ),
    unscored: cells.filter(coVacuous),
  }
}

/** Passing seeds: settled ({@link settledVulnOf}), runnable registry scenarios (the caller filters by stem). */
export const passingCandidates = (catalog: readonly ScenarioEntry[]): ScenarioEntry[] =>
  catalog.filter(e => settledVulnOf(e.scenario) !== null && recipeOf(e).kind === 'runnable')

/** Default fail-closed per-cell wall: a pathological combo is scored `invalid`, never left hanging the sweep. */
export const DEFAULT_CELL_TIMEOUT_MS = 15_000

/** Which contiguous chunk of the seed-major `(seed, mutation)` unit list a run executes (`0/1` = everything). */
export interface RecallShard {
  readonly index: number
  readonly total: number
}

export interface RecallFuzzOptions {
  readonly cellTimeoutMs: number
  readonly shard: RecallShard
}

/**
 * Cells of one fuzz run in flight at once. Every cell shares ONE JS thread and carries its own wall-clock deadline
 * (`cellTimeoutMs`, the prove round's timeout), so the fan-out stays small: it overlaps the cells' I/O waits without
 * stretching any single cell toward its deadline. Results keep the seed-major unit order (`mapBounded`).
 */
const FUZZ_CELL_CONCURRENCY = 4

const TWINS = ['vuln', 'clean'] as const satisfies readonly TwinMode[]

/** Why `entry`'s unmutated twin pair fails the strict twin-cell judge, or `null` when it passes. */
async function baselineMiss(
  pool: SeamPool,
  entry: ScenarioEntry,
  cellTimeoutMs: number,
): Promise<string | null> {
  try {
    for (const mode of TWINS) {
      const timed = await withCellTimeout(runTwinCell(pool, entry, mode), cellTimeoutMs)
      if (timed.kind === 'timeout')
        throw new Error(`baseline ${mode} cell_timeout:${cellTimeoutMs}ms`)
    }
    return null
  } catch (err) {
    return err instanceof Error ? err.message : String(err)
  }
}

const WHOLE_RUN: RecallFuzzOptions = {
  cellTimeoutMs: DEFAULT_CELL_TIMEOUT_MS,
  shard: { index: 0, total: 1 },
}

type Timed<T> = { readonly kind: 'done'; readonly value: T } | { readonly kind: 'timeout' }

async function withCellTimeout<T>(work: Promise<T>, ms: number): Promise<Timed<T>> {
  let timer: NodeJS.Timeout | undefined
  const timeout = new Promise<Timed<T>>(resolve => {
    timer = setTimeout(() => resolve({ kind: 'timeout' }), ms)
  })
  try {
    return await Promise.race([work.then(value => ({ kind: 'done', value }) as const), timeout])
  } finally {
    clearTimeout(timer)
  }
}

async function mutantCell(
  pool: SeamPool,
  entry: ScenarioEntry,
  m: RecallMutation,
  mode: TwinMode,
  cellTimeoutMs: number,
): Promise<MutantCell> {
  const { variant, fired } = mutationVariant(m)
  const timed = await withCellTimeout(executeTwinCell(pool, entry, mode, variant), cellTimeoutMs)
  const base = { seed: entry.stem, mutation: m.id, mode }
  if (timed.kind === 'timeout')
    return {
      ...base,
      fired: fired(),
      verdict: { kind: 'invalid', reason: `cell_timeout:${cellTimeoutMs}ms` },
      confirmedKis: 0,
    }
  const ex = timed.value
  const verdict = verdictOf(ex)
  // A clean rejection is a pass only when the probe met the restored guard (`deltaFired`) and the kernel judged it.
  const vacuous =
    mode === 'clean' &&
    verdict.kind === 'rejected' &&
    (ex.result.ledger.deltaFired < 1 || proveGapKindOf(ex.result.prove) !== 'kernel_open')
  return {
    ...base,
    fired: fired(),
    verdict: vacuous
      ? { kind: 'vacuous', rejectCode: verdict.rejectCode, failedStage: verdict.failedStage }
      : verdict,
    confirmedKis: ex.result.kisRows.filter(r => r.outcome === 'confirmed').length,
  }
}

/** This shard's contiguous slice of `n` seed-major units. */
export function shardRange(n: number, { index, total }: RecallShard): [number, number] {
  if (
    !Number.isInteger(total) ||
    total < 1 ||
    !Number.isInteger(index) ||
    index < 0 ||
    index >= total
  )
    throw new Error(`invalid recall fuzz shard ${index}/${total}`)
  return [Math.floor((n * index) / total), Math.floor((n * (index + 1)) / total)]
}

/**
 * Baseline the seeds this shard touches (the unmutated twin pair must pass the strict twin-cell judge: vuln confirms,
 * clean is a non-vacuous kernel rejection), then run both twins of each of its applicable `(seed, mutation)` units.
 * Seeds with no applicable mutation are baselined by shard 0, so merged shards equal the unsharded report. Baselines and
 * cells run {@link FUZZ_CELL_CONCURRENCY} at a time; the report order never depends on which cell finishes first.
 */
export async function fuzzRecallKillers(
  pool: SeamPool,
  candidates: readonly ScenarioEntry[],
  mutations: readonly RecallMutation[],
  options: RecallFuzzOptions = WHOLE_RUN,
): Promise<RecallFuzzReport> {
  const units: { entry: ScenarioEntry; m: RecallMutation }[] = []
  const unitless: ScenarioEntry[] = []
  for (const entry of candidates) {
    const recipe = recipeOf(entry)
    const mine =
      recipe.kind === 'runnable' ? mutations.filter(m => mutationApplies(m, recipe.recipe)) : []
    if (mine.length === 0) unitless.push(entry)
    for (const m of mine) units.push({ entry, m })
  }
  const [lo, hi] = shardRange(units.length, options.shard)
  const slice = units.slice(lo, hi)
  const touched = new Set(slice.map(u => u.entry.stem))
  const toBaseline = candidates.filter(
    e => touched.has(e.stem) || (options.shard.index === 0 && unitless.includes(e)),
  )
  const baselines = await mapBounded(toBaseline, FUZZ_CELL_CONCURRENCY, async entry => ({
    entry,
    miss: await baselineMiss(pool, entry, options.cellTimeoutMs),
  }))
  const seeds = baselines.filter(b => b.miss === null).map(b => b.entry)
  const baselineMisses = baselines.flatMap(({ entry, miss }) =>
    miss === null ? [] : [{ seed: entry.stem, reason: miss }],
  )
  const passing = new Set(seeds.map(e => e.stem))
  const twins = slice
    .filter(u => passing.has(u.entry.stem))
    .flatMap(u => TWINS.map(mode => ({ ...u, mode })))
  const cells = await mapBounded(twins, FUZZ_CELL_CONCURRENCY, ({ entry, m, mode }) =>
    mutantCell(pool, entry, m, mode, options.cellTimeoutMs),
  )
  return {
    seeds: seeds.map(e => e.stem),
    baselineMisses,
    mutations: mutations.map(m => m.id),
    cells,
    ...summarize(cells),
  }
}

/** Fold shard reports (in shard order) into the report one unsharded run over the same units would produce. */
export function mergeRecallReports(shards: readonly RecallFuzzReport[]): RecallFuzzReport {
  const seeds = [...new Set(shards.flatMap(s => s.seeds))]
  const misses = new Map<string, { seed: string; reason: string }>()
  for (const b of shards.flatMap(s => s.baselineMisses))
    if (!misses.has(b.seed)) misses.set(b.seed, b)
  const cells = shards.flatMap(s => s.cells)
  return {
    seeds,
    baselineMisses: [...misses.values()],
    mutations: shards[0]?.mutations ?? [],
    cells,
    ...summarize(cells),
  }
}
