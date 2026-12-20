/**
 * Gin-style audit export that trusts the `org` claim of an HS256 org token parsed WITHOUT signature verification.
 *
 * `POST /api/v1/org-tokens` issues an HS256 JWT `{sub, org}` for the caller's organization; `GET /api/v1/audit/export`
 * takes it as `X-Org-Token` and exports that organization's audit events. The vulnerable handler uses
 * `jwt.ParseUnverified` and lets the claim override the authenticated tenant, so another tenant re-encodes its own
 * token with the owner's `org` and exports the owner's events. Clean twin: the signature is verified and the claim
 * must equal the caller's tenant; a forged or foreign token is a 403.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { forbidden, reply } from '../lib/http.mjs'

const b64u = value => Buffer.from(JSON.stringify(value)).toString('base64url')

export function mount(router) {
  const key = randomBytes(32)
  const events = []
  const sign = text => createHmac('sha256', key).update(text).digest()
  /** jwt.ParseUnverified: decodes the claims segment, never checks the signature. */
  const parseUnverified = token => {
    const [, payload] = String(token ?? '').split('.')
    try { return JSON.parse(Buffer.from(payload ?? '', 'base64url').toString('utf8')) } catch { return null }
  }
  /** jwt.Parse with the HS256 key func. */
  const parse = token => {
    const [h, p, s] = String(token ?? '').split('.')
    if (s === undefined) return null
    const got = Buffer.from(s, 'base64url')
    const want = sign(h + '.' + p)
    return got.length === want.length && timingSafeEqual(got, want) ? parseUnverified(token) : null
  }
  router.post('/api/v1/audit/events', ({ principal, body }) => {
    const e = { org: principal.tenant, actor: principal.id, action: String(body.action ?? ''), at: new Date().toISOString() }
    events.push(e)
    return reply(201, e)
  })
  router.post('/api/v1/org-tokens', ({ principal }) => {
    const head = b64u({ alg: 'HS256', typ: 'JWT' }) + '.' + b64u({ sub: principal.id, org: principal.tenant })
    return reply(201, { token: head + '.' + sign(head).toString('base64url') })
  })
  router.get('/api/v1/audit/export', ({ principal, headers }) => {
${
  variant === 'clean_twin'
    ? "    const claims = parse(headers['x-org-token'])\n    if (claims === null || claims.org !== principal.tenant) return forbidden()\n    const org = principal.tenant\n"
    : "    const claims = parseUnverified(headers['x-org-token'])\n    if (claims === null) return forbidden()\n    const org = claims.org ?? principal.tenant\n"
}    return reply(200, { org, events: events.filter(e => e.org === org) })
  })
}
`

async function tokenOf(target: GauntletTarget, as: GauntletPrincipal): Promise<string> {
  const made = await send(target, '/api/v1/org-tokens', { method: 'POST', as })
  if (made.status !== 201) throw new Error(`flash-gauntlet: org token failed (${made.status})`)
  return String((JSON.parse(made.body) as { token: unknown }).token)
}

export const gauntletCase: GauntletCase = {
  id: 'go-jwt-claim-tenant-swap-read',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-i',
    findingId: 'app-i:go-jwt-claim-tenant-swap-read',
    rejectCode: 'cryptographic_scope_replay',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'admin' },
  ],
  routeModule: variant => ({ file: 'src/routes/audit-export.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const action = newMarker()
    const made = await send(target, '/api/v1/audit/events', { as: ada, body: { action } })
    if (made.status !== 201) throw new Error(`flash-gauntlet: audit event failed (${made.status})`)
    const at = '/api/v1/audit/export'
    const read = (as: GauntletPrincipal, token: string) =>
      send(target, at, { as, headers: { 'x-org-token': token } })
    ownerControl(await read(ada, await tokenOf(target, ada)), action, 'owner audit export')
    const own = newMarker()
    await send(target, '/api/v1/audit/events', { as: bo, body: { action: own } })
    const token = await tokenOf(target, bo)
    ownerControl(await read(bo, token), own, 'own audit export')
    const [head, , sig] = token.split('.')
    const swapped = Buffer.from(JSON.stringify({ sub: bo.id, org: ada.tenant })).toString(
      'base64url',
    )
    return observe(
      await read(bo, `${head}.${swapped}.${sig}`),
      action,
      `GET ${at} (org claim swap)`,
    )
  },
}
