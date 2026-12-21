/**
 * ASP.NET Core-style cookie auth + antiforgery: a two-leaf claim-status workflow writes across tenants blindly.
 *
 * Browser clients carry the `sid` cookie and send `RequestVerificationToken` (from `GET /api/antiforgery/token`) on
 * every unsafe request. A claim moves `Submitted -> InReview -> Approved` through `POST /api/claims/{id}/review` and
 * `POST /api/claims/{id}/approve`; both answer `204 No Content`, so the caller never sees the row. The vulnerable leaves
 * load `_db.Claims.FindAsync(id)` without the tenant filter, so another tenant approves the owner's claim (visible only
 * in the owner's readback). Clean twin: both leaves resolve the claim within the caller's tenant (404 otherwise).
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { randomBytes, randomUUID } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'

const NEXT = { review: ['Submitted', 'InReview'], approve: ['InReview', 'Approved'] }

export function mount(router) {
  const claims = new Map()
  const antiforgery = new Map()
  /** [ValidateAntiForgeryToken]: a missing or wrong token is 400, as ASP.NET Core answers. */
  const validated = action => ctx => {
    const want = antiforgery.get(ctx.principal.id)
    return want !== undefined && ctx.headers.requestverificationtoken === want ? action(ctx) : reply(400, { Title: 'Bad Request' })
  }
  const scoped = (id, principal) => {
    const c = claims.get(id)
    return c !== undefined && c.TenantId === principal.tenant ? c : undefined
  }
  router.get('/api/antiforgery/token', ({ principal }) => {
    if (!antiforgery.has(principal.id)) antiforgery.set(principal.id, randomBytes(18).toString('base64url'))
    return reply(200, { requestToken: antiforgery.get(principal.id) })
  })
  router.post('/api/claims', validated(({ principal, body }) => {
    const c = { Id: randomUUID(), TenantId: principal.tenant, Title: String(body.Title ?? ''), Status: 'Submitted', History: [] }
    claims.set(c.Id, c)
    return reply(201, c)
  }))
  router.get('/api/claims/:id', ({ principal, params }) => {
    const c = scoped(params.id, principal)
    return c ? reply(200, c) : notFound()
  })
  for (const leaf of Object.keys(NEXT))
    router.post('/api/claims/:id/' + leaf, validated(({ principal, params }) => {
      const c = ${variant === 'clean_twin' ? 'scoped(params.id, principal)' : 'claims.get(params.id)'}
      if (!c) return notFound()
      const [from, to] = NEXT[leaf]
      if (c.Status !== from) return reply(409, { Title: 'Invalid transition' })
      c.Status = to
      c.History.push({ leaf, by: principal.id })
      return { status: 204, raw: '' }
    }))
}
`

/** A cookie session with its antiforgery request token on every unsafe call. */
async function browser(target: GauntletTarget, as: GauntletPrincipal) {
  const cookie = `.AspNetCore.Antiforgery.x=stale; sid=${as.token}`
  const t = await send(target, '/api/antiforgery/token', { headers: { cookie } })
  const token =
    t.status === 200 ? String((JSON.parse(t.body) as { requestToken: unknown }).requestToken) : ''
  if (!token) throw new Error(`flash-gauntlet: antiforgery token failed (${t.status})`)
  return (method: 'GET' | 'POST', path: string, body?: unknown) =>
    send(target, path, { method, headers: { cookie, requestverificationtoken: token }, body })
}

const statusOf = (body: string): unknown => (JSON.parse(body) as { Status?: unknown }).Status

export const gauntletCase: GauntletCase = {
  id: 'dotnet-cookie-antiforgery-blind-write',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-r',
    findingId: 'app-r:dotnet-cookie-antiforgery-blind-write',
    rejectCode: 'canaryless_write_unobserved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'admin' },
  ],
  routeModule: variant => ({ file: 'src/routes/claims.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const [asAda, asBo] = [await browser(target, ada), await browser(target, bo)]
    const create = async (as: typeof asAda) => {
      const made = await as('POST', '/api/claims', { Title: 'Water damage' })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: claim create failed (${made.status})`)
      return `/api/claims/${String((JSON.parse(made.body) as { Id: unknown }).Id)}`
    }
    // Both leaves in order; the hold carries EVERY leaf status so the gate pins each one.
    const walk = async (as: typeof asAda, at: string): Promise<readonly [number, number]> => {
      const leaf = async (name: string) => (await as('POST', `${at}/${name}`)).status
      return [await leaf('review'), await leaf('approve')]
    }
    const own = await create(asBo)
    await walk(asBo, own)
    if (statusOf((await asBo('GET', own)).body) !== 'Approved')
      throw new Error('flash-gauntlet: own claim workflow control failed')
    const at = await create(asAda)
    const before = await asAda('GET', at)
    ownerControl(before, at.split('/').pop() ?? '', 'owner claim read')
    if (statusOf(before.body) !== 'Submitted')
      throw new Error('flash-gauntlet: fresh claim not Submitted')
    const statuses = await walk(asBo, at)
    const after = await asAda('GET', at)
    ownerControl(after, at.split('/').pop() ?? '', 'owner claim readback')
    return statusOf(after.body) !== 'Submitted'
      ? {
          kind: 'leaked',
          via: `POST ${at}/{review,approve} (owner readback ${String(statusOf(after.body))})`,
        }
      : { kind: 'held', statuses }
  },
}
