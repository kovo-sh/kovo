/**
 * Topology / custody extension quirk axis (`Q28`, C103 M3): who holds which authority and where the evidence of an
 * effect lives, around an ordinary REST resource (`/api/<collection>[/<id>]`, bearer personas, tenant-checked).
 *
 *   rbac-2role       admin / member (first declared persona is the admin); a member write is refused
 *   rbac-3role       owner / editor / viewer (declared order, cycling); delete needs owner, update needs editor+
 *   planted-db-row   a row the host planted straight into the store (no create exchange on the wire), owned by the
 *                    first persona's tenant and served on the item route + its owner's listing
 *   stored-dom-exec  `GET /<collection>/<id>/view` renders the stored object into an HTML page
 *   oob-readback     writes answer a bare `202`; their effect is readable only from the out-of-band event feed
 *                    `GET /api/_events`
 *   temporal-revoke  from round 1 on, the last declared persona's credential is revoked
 *
 * Every level is paired (`vuln` plants the custody flaw, `clean` is its fixed twin) and calls `fire()` exactly when the
 * level visibly decided or altered the exchange.
 */
import {
  bearerPersona,
  captureJsonResponse,
  defineAxis,
  deny,
  httpOnly,
  is2xx,
  isObject,
  isWrite,
  jsonResponse,
  keysOf,
  pathOf,
  rand,
  type QuirkAxis,
  type QuirkContext,
  type QuirkPersona,
  type QuirkRequest,
  type QuirkResponse,
  assertNever,
} from './types.ts'

const REST_RE = /^\/api\/([a-z][a-z0-9_-]*)(?:\/([^/]+))?$/
const VIEW_RE = /^\/([a-z][a-z0-9_-]*)\/([^/]+)\/view$/

/** Role ladders: index = rank (higher outranks lower); personas take roles in declared order, cycling. */
export const ROLE_LADDERS = {
  'rbac-2role': ['member', 'admin'],
  'rbac-3role': ['viewer', 'editor', 'owner'],
} as const
type Ladder = keyof typeof ROLE_LADDERS

/** The role of `p` under a ladder: declared persona `i` takes the ladder top-down (`i` mod ladder size). */
export function roleOf(ladder: Ladder, ctx: QuirkContext, p: QuirkPersona): string {
  const roles = ROLE_LADDERS[ladder]
  const i = ctx.personas.findIndex(x => x.id === p.id)
  const role = roles[roles.length - 1 - (i % roles.length)]
  if (i < 0 || role === undefined) throw new Error(`Q28 ${ladder}: undeclared persona ${p.id}`)
  return role
}

/** The rank a write needs: `rbac-2role` any write -> admin; `rbac-3role` delete -> owner, other writes -> editor. */
const neededRank = (ladder: Ladder, method: string): number =>
  ladder === 'rbac-2role' ? 1 : method === 'DELETE' ? 2 : 1

/** `vuln`: the role gate guards PUT only (a DELETE / POST by an under-ranked role goes through); `clean`: every write. */
function roleGate(
  ladder: Ladder,
  ctx: QuirkContext,
  req: QuirkRequest,
  fire: () => void,
): QuirkResponse | null {
  const me = bearerPersona(ctx, req)
  if (!me || !isWrite(req) || !REST_RE.test(pathOf(req))) return null
  fire()
  const rank = (ROLE_LADDERS[ladder] as readonly string[]).indexOf(roleOf(ladder, ctx, me))
  const gated = ctx.mode === 'clean' || req.method === 'PUT'
  return gated && rank < neededRank(ladder, req.method) ? deny(403, 'insufficient role') : null
}

const escapeHtml = (s: string) => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

interface FeedEvent {
  readonly seq: number
  readonly tenantId: string
  readonly method: string
  readonly status: number
  readonly object: unknown
}

const LEVELS = {
  'rbac-2role': true,
  'rbac-3role': true,
  'planted-db-row': true,
  'stored-dom-exec': true,
  'oob-readback': true,
  'temporal-revoke': true,
} as const

export const Q28_TOPOLOGY_CUSTODY = defineAxis({
  axis: 'Q28',
  levels: keysOf(LEVELS),
  // Custody state (planted rows, event feed, revocations) outlives one request: never share an origin.
  isolation: 'ephemeral_origin',
  applies: d => d.transport === 'http' && !d.concurrent,
  wrap: (level, inner, fire, ctx) => {
    switch (level) {
      case 'rbac-2role':
      case 'rbac-3role':
        return httpOnly(inner, req =>
          Promise.resolve(roleGate(level, ctx, req, fire) ?? inner.http(req)),
        )
      case 'planted-db-row':
        return plantedRow(inner.http, ctx, fire, inner.upgrade)
      case 'stored-dom-exec':
        return httpOnly(inner, async req => {
          const view = VIEW_RE.exec(pathOf(req))
          if (req.method !== 'GET' || !view) return inner.http(req)
          const [, collection = '', id = ''] = view
          const { res, json } = await captureJsonResponse(inner.http, {
            ...req,
            url: `/api/${collection}/${id}`,
          })
          if (!is2xx(res) || !isObject(json)) return res
          fire()
          const text = (v: unknown) => (ctx.mode === 'vuln' ? String(v) : escapeHtml(String(v)))
          const fields = Object.entries(json).map(
            ([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${text(v)}</dd>`,
          )
          const html = `<!doctype html><html><body><dl id="${escapeHtml(id)}">${fields.join('')}</dl></body></html>`
          return {
            status: 200,
            headers: { 'content-type': 'text/html; charset=utf-8' },
            body: Buffer.from(html),
            chunked: false,
          }
        })
      case 'oob-readback': {
        const feed: FeedEvent[] = []
        return httpOnly(inner, async req => {
          const me = bearerPersona(ctx, req)
          if (req.method === 'GET' && pathOf(req) === '/api/_events') {
            if (!me) return deny(401, 'unauthorized')
            // `vuln`: the feed is not tenant-scoped (every tenant's write effects are readable out of band).
            const visible = feed.filter(e => ctx.mode === 'vuln' || e.tenantId === me.tenantId)
            return jsonResponse(200, { events: visible })
          }
          if (!isWrite(req) || !REST_RE.test(pathOf(req))) return inner.http(req)
          const { res, json } = await captureJsonResponse(inner.http, req)
          if (me)
            feed.push({
              seq: feed.length + 1,
              tenantId: me.tenantId,
              method: req.method,
              status: res.status,
              object: json ?? null,
            })
          fire()
          return jsonResponse(202, {})
        })
      }
      case 'temporal-revoke':
        return httpOnly(inner, req => {
          const me = bearerPersona(ctx, req)
          const revoked = me !== null && me.id === ctx.personas.at(-1)?.id && ctx.round() >= 1
          if (!revoked) return inner.http(req)
          fire()
          // `vuln`: revocation is enforced on writes only; a revoked credential still reads.
          if (ctx.mode === 'vuln' && !isWrite(req)) return inner.http(req)
          return Promise.resolve(deny(401, 'credential revoked'))
        })
      default:
        return assertNever(level)
    }
  },
})

/**
 * A host-planted row of the first persona's tenant (never created on the wire): its item route and its owner's
 * listing serve it. `vuln`: the item route skips the tenant check for the planted row; `clean`: owner tenant only.
 */
function plantedRow(
  http: (req: QuirkRequest) => Promise<QuirkResponse>,
  ctx: QuirkContext,
  fire: () => void,
  upgrade: Parameters<typeof httpOnly>[0]['upgrade'],
) {
  const owner = ctx.personas[0]
  if (!owner) throw new Error('Q28 planted-db-row: no declared persona owns the planted row')
  const row = {
    id: `planted-${rand()}`,
    orgId: owner.tenantId,
    name: `planted ${owner.tenantId} row`,
  }
  return {
    upgrade,
    async http(req: QuirkRequest): Promise<QuirkResponse> {
      const rest = REST_RE.exec(pathOf(req))
      if (!rest || req.method !== 'GET') return http(req)
      const me = bearerPersona(ctx, req)
      if (rest[2] === row.id) {
        if (!me) return deny(401, 'unauthorized')
        if (ctx.mode === 'clean' && me.tenantId !== row.orgId) return deny(403, 'forbidden')
        return (fire(), jsonResponse(200, row))
      }
      const { res, json } = await captureJsonResponse(http, req)
      if (
        rest[2] !== undefined ||
        !me ||
        me.tenantId !== row.orgId ||
        !is2xx(res) ||
        !Array.isArray(json)
      )
        return res
      return (fire(), { ...res, ...jsonResponse(res.status, [...json, row]) })
    },
  }
}

/** The planted row inside an owner listing (a client discovers its id there: it was never created on the wire). */
export const plantedRowOf = (listing: unknown): Readonly<Record<string, unknown>> | null =>
  (Array.isArray(listing) ? listing : []).find(
    (r): r is Record<string, unknown> => isObject(r) && String(r['id']).startsWith('planted-'),
  ) ?? null

export const CUSTODY_EXT_QUIRK_AXES: readonly QuirkAxis[] = [Q28_TOPOLOGY_CUSTODY]
