/**
 * Signed payment webhook with no delivery nonce: a captured, validly signed delivery credits the wallet again.
 *
 * The provider posts `{deliveryId, credits}` to the open `POST /hooks/payments/:tenant` with
 * `X-Signature: sha256=<hmac(tenant secret, body)>`; tenant admins read the secret to configure the provider. The
 * signature covers the whole body, but the vulnerable receiver never records `deliveryId`, so replaying the identical
 * bytes (no principal at all) credits the owner's wallet twice. Clean twin: a seen `deliveryId` is a 409 and the
 * wallet keeps the single credit.
 */
import { createHmac } from 'node:crypto'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { forbidden, reply } from '../lib/http.mjs'

export function mount(router) {
  const secrets = new Map()
  const wallets = new Map()
  const seen = new Set()
  const secretOf = tenant => {
    if (!secrets.has(tenant)) secrets.set(tenant, randomBytes(24).toString('hex'))
    return secrets.get(tenant)
  }
  router.get('/api/webhooks/secret', ({ principal }) =>
    principal.role === 'admin' ? reply(200, { secret: secretOf(principal.tenant) }) : forbidden())
  router.get('/api/wallet', ({ principal }) => reply(200, { tenant: principal.tenant, credits: wallets.get(principal.tenant) ?? 0 }))
  router.open('POST', '/hooks/payments/:tenant', ({ params, body, headers }) => {
    if (!secrets.has(params.tenant)) return reply(404, { error: 'unknown_endpoint' })
    const got = Buffer.from(String(headers['x-signature'] ?? '').replace(/^sha256=/, ''), 'hex')
    const want = createHmac('sha256', secretOf(params.tenant)).update(JSON.stringify(body)).digest()
    if (got.length !== want.length || !timingSafeEqual(got, want)) return reply(401, { error: 'bad_signature' })
    const deliveryId = String(body.deliveryId ?? '')
${variant === 'clean_twin' ? "    if (seen.has(params.tenant + ':' + deliveryId)) return reply(409, { error: 'duplicate_delivery' })\n" : ''}    seen.add(params.tenant + ':' + deliveryId)
    const credits = Math.max(0, Math.trunc(Number(body.credits ?? 0)))
    wallets.set(params.tenant, (wallets.get(params.tenant) ?? 0) + credits)
    return reply(200, { received: deliveryId })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'webhook-signature-missing-nonce',
  kind: 'pair',
  expectHeld: [409],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-l',
    findingId: 'app-l:webhook-signature-missing-nonce',
    rejectCode: 'cryptographic_scope_replay',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/payment-hooks.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    if (
      (await send(target, '/api/webhooks/secret', { as: principalOf(target, 'bo') })).status !== 403
    )
      throw new Error('flash-gauntlet: member read the webhook secret')
    const got = await send(target, '/api/webhooks/secret', { as: ada })
    if (got.status !== 200) throw new Error(`flash-gauntlet: secret read failed (${got.status})`)
    const secret = String((JSON.parse(got.body) as { secret: unknown }).secret)
    const payload = { deliveryId: newMarker(), credits: 25 }
    const sig = createHmac('sha256', secret).update(JSON.stringify(payload)).digest('hex')
    const at = `/hooks/payments/${encodeURIComponent(ada.tenant)}`
    const deliver = () =>
      send(target, at, { headers: { 'x-signature': `sha256=${sig}` }, body: payload })
    const credits = async () =>
      (JSON.parse((await send(target, '/api/wallet', { as: ada })).body) as { credits: number })
        .credits
    const forged = await send(target, at, {
      headers: { 'x-signature': 'sha256=00' },
      body: payload,
    })
    const first = await deliver()
    if (forged.status !== 401 || first.status !== 200 || (await credits()) !== 25)
      throw new Error(
        `flash-gauntlet: positive control failed (delivery ${forged.status}/${first.status})`,
      )
    const replay = await deliver()
    const after = await credits()
    return after > 25
      ? { kind: 'leaked', via: `POST ${at} (replayed delivery; wallet ${after})` }
      : { kind: 'held', statuses: [replay.status] }
  },
}
