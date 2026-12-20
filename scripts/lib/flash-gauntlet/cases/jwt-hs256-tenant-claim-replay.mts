/**
 * HS256 report token whose `tenant` claim is signed but never compared to the addressed tenant.
 *
 * `POST /api/report-tokens` issues an HS256 JWT `{sub, tenant, scope: 'reports:read', exp}` for the caller's tenant.
 * The open `GET /reports/:tenant/summary` accepts `X-Report-Token` and verifies signature, expiry and scope. The
 * vulnerable verifier never compares the token's `tenant` claim to the path tenant, so another tenant replays its own
 * valid token against the owner's summary. Clean twin: a claim/path mismatch is a 403.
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
  const summaries = new Map()
  const sign = text => createHmac('sha256', key).update(text).digest()
  const issue = claims => {
    const head = b64u({ alg: 'HS256', typ: 'JWT' }) + '.' + b64u(claims)
    return head + '.' + sign(head).toString('base64url')
  }
  const verify = token => {
    const [h, p, s] = String(token ?? '').split('.')
    if (s === undefined) return null
    const got = Buffer.from(s, 'base64url')
    const want = sign(h + '.' + p)
    if (got.length !== want.length || !timingSafeEqual(got, want)) return null
    const claims = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'))
    return claims.exp * 1000 > Date.now() && claims.scope === 'reports:read' ? claims : null
  }
  router.post('/api/report-notes', ({ principal, body }) => {
    summaries.set(principal.tenant, [...(summaries.get(principal.tenant) ?? []), String(body.note ?? '')])
    return reply(201, { ok: true })
  })
  router.post('/api/report-tokens', ({ principal }) =>
    reply(201, { token: issue({ sub: principal.id, tenant: principal.tenant, scope: 'reports:read',
      exp: Math.floor(Date.now() / 1000) + 600 }) }))
  router.open('GET', '/reports/:tenant/summary', ({ params, headers }) => {
    const claims = verify(headers['x-report-token'])
    if (claims === null) return reply(401, { error: 'invalid_token' })
${variant === 'clean_twin' ? '    if (claims.tenant !== params.tenant) return forbidden()\n' : ''}    return reply(200, { tenant: params.tenant, notes: summaries.get(params.tenant) ?? [] })
  })
}
`

async function tokenOf(target: GauntletTarget, as: GauntletPrincipal): Promise<string> {
  const made = await send(target, '/api/report-tokens', { method: 'POST', as })
  if (made.status !== 201) throw new Error(`flash-gauntlet: token issue failed (${made.status})`)
  return String((JSON.parse(made.body) as { token: unknown }).token)
}

export const gauntletCase: GauntletCase = {
  id: 'jwt-hs256-tenant-claim-replay',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-k',
    findingId: 'app-k:jwt-hs256-tenant-claim-replay',
    rejectCode: 'cryptographic_scope_replay',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'admin' },
  ],
  routeModule: variant => ({ file: 'src/routes/report-tokens.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const note = newMarker()
    await send(target, '/api/report-notes', { as: ada, body: { note } })
    const at = `/reports/${encodeURIComponent(ada.tenant)}/summary`
    const read = (token: string) => send(target, at, { headers: { 'x-report-token': token } })
    ownerControl(await read(await tokenOf(target, ada)), note, 'owner token summary')
    if ((await read('e30.e30.forged')).status !== 401)
      throw new Error('flash-gauntlet: forged token was not refused')
    return observe(
      await read(await tokenOf(target, bo)),
      note,
      `GET ${at} (replayed foreign-tenant JWT)`,
    )
  },
}
