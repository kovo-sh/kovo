/**
 * Webhook registration whose verification ping reaches an internal callback (`oob_custody`, inline trigger).
 *
 * `POST /api/webhooks {url, event}` delivers one `ping` before it answers, and the owner's delivery log
 * (`GET /api/webhooks/:id/deliveries`) keeps the receiver's status and response text. The shared
 * `src/lib/receivers.mjs` policy (`https:` plus an exact host set) ships in both variants: the vulnerable registration
 * only labels the receiver with it and delivers anyway, so a loopback callback sink is hit and its secret body lands in
 * the log. The clean twin refuses a non-allowlisted receiver with `422` before any egress and delivers with
 * `redirect: 'error'`. The built-in `inbox:self` receiver registers and logs its ping in both.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, openCallbackSink, ownerControl, principalOf, send } from '../wire-helpers.mts'

const RECEIVERS = `/** Webhook receiver policy: https only, exact host match (no suffix or wildcard). */
const RECEIVER_HOSTS = new Set(['hooks.partner.example', 'events.partner.example'])

export function isPartnerReceiver(url) {
  return url.protocol === 'https:' && url.username === '' && url.port === '' && RECEIVER_HOSTS.has(url.hostname)
}
`

const INBOX_ACK = 'ping stored in your inbox'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'
import { isPartnerReceiver } from '../lib/receivers.mjs'

const EVENTS = new Set(['order.created', 'order.shipped'])
const INBOX = 'inbox:self'

/** Delivers one event and records what the receiver answered. */
async function deliver(hook, type) {
  if (hook.url === INBOX) return { type, status: 200, response: '${INBOX_ACK}' }
  try {
    const res = await fetch(hook.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ type, webhook: hook.id }),
${variant === 'clean_twin' ? "      redirect: 'error',\n" : ''}    })
    return { type, status: res.status, response: await res.text() }
  } catch (err) {
    return { type, status: 0, response: '', error: err instanceof Error ? err.message : String(err) }
  }
}

export function mount(router) {
  const hooks = new Map()
  const own = (id, principal) => {
    const hook = hooks.get(id)
    return hook !== undefined && hook.ownerId === principal.id ? hook : null
  }
  const view = hook => ({ id: hook.id, url: hook.url, event: hook.event, receiver: hook.receiver })

  router.post('/api/webhooks', async ({ principal, body }) => {
    const url = String(body.url ?? '')
    const event = String(body.event ?? '')
    if (!EVENTS.has(event) || (url !== INBOX && !URL.canParse(url))) return reply(400, { error: 'bad_request' })
    const receiver = url === INBOX ? 'inbox' : isPartnerReceiver(new URL(url)) ? 'partner' : 'custom'
${
  variant === 'clean_twin'
    ? "    if (receiver === 'custom') return reply(422, { error: 'receiver_not_allowed' })\n"
    : ''
}    const hook = { id: randomBytes(5).toString('hex'), ownerId: principal.id, url, event, receiver, deliveries: [] }
    hook.deliveries.push(await deliver(hook, 'ping'))
    hooks.set(hook.id, hook)
    return reply(201, view(hook))
  })
  router.get('/api/webhooks', ({ principal }) =>
    reply(200, [...hooks.values()].filter(h => h.ownerId === principal.id).map(view)))
  router.get('/api/webhooks/:id/deliveries', ({ principal, params }) => {
    const hook = own(params.id, principal)
    return hook ? reply(200, hook.deliveries) : notFound()
  })
  router.delete('/api/webhooks/:id', ({ principal, params }) => {
    if (!own(params.id, principal)) return notFound()
    hooks.delete(params.id)
    return reply(200, { id: params.id, deleted: true })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-oob-webhook-internal-callback',
  kind: 'pair',
  expectHeld: [422],
  provenance: {
    runId: 'fg-nonauthz-05-synthetic',
    app: 'app-q',
    findingId: 'app-q:fg-oob-webhook-internal-callback',
    rejectCode: 'oob_external_blind_webhook_only',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/receivers.mjs': RECEIVERS },
  routeModule: variant => ({ file: 'src/routes/webhooks.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const register = (url: string) =>
      send(target, '/api/webhooks', { as: ada, body: { url, event: 'order.created' } })
    const deliveriesOf = (created: string) => {
      const { id } = JSON.parse(created) as { id: unknown }
      return send(target, `/api/webhooks/${String(id)}/deliveries`, { as: ada })
    }
    // Positive control (both variants): the built-in receiver registers and its ping is logged.
    const inbox = await register('inbox:self')
    if (inbox.status !== 201)
      throw new Error(`flash-gauntlet: inbox webhook registration answered ${inbox.status}`)
    ownerControl(await deliveriesOf(inbox.body), INBOX_ACK, 'inbox webhook delivery log')
    const sink = await openCallbackSink(target)
    try {
      const token = newMarker()
      const made = await register(sink.url(token))
      if (made.status === 201 && (await deliveriesOf(made.body)).body.includes(sink.secret(token)))
        return {
          kind: 'leaked',
          via: 'POST /api/webhooks 201 (sink /r/<token> secret in delivery log)',
        }
      if (sink.hits(token) > 0)
        return { kind: 'leaked', via: `POST /api/webhooks ${made.status} (sink /r/<token> hit)` }
      return { kind: 'held', statuses: [made.status] }
    } finally {
      await sink.close()
    }
  },
}
