// Stripe events and webhook delivery for the fake. Every state change publishes one `event` object (the full envelope:
// id, object, api_version, created, livemode, pending_webhooks, request, type, data.object and, on updates,
// data.previous_attributes). Each enabled endpoint whose `enabled_events` match gets it as a POST signed the way Stripe
// signs (`Stripe-Signature: t=<unix seconds>,v1=<HMAC-SHA256 of "<t>.<body>" with the endpoint secret>`), so
// `stripe.webhooks.constructEvent` accepts it. Endpoints come from the seed (`stripe.webhooks`, the app's endpoint and
// the secret it reads from its env) or from `POST /v1/webhook_endpoints`. Deliveries to one endpoint keep event order.
// The layer is the only sender: Emulate's own webhook list is removed from the seed Emulate reads.
import { createHmac, randomBytes } from 'node:crypto'
import { API_VERSION } from './shapes.mjs'
import { StripeError, newId, newestFirst } from './params.mjs'

/**
 * @typedef {{ url: string, events: string[], secret: string }} SeedEndpoint an endpoint the lab configured
 * @typedef {{ object: Record<string, any>, previous_attributes?: Record<string, unknown> }} EventData
 * @typedef {{ id: string, object: 'event', api_version: string, created: number, data: EventData, livemode: false,
 *   pending_webhooks: number, request: { id: null, idempotency_key: null }, type: string }} StripeEvent
 * @typedef {{ endpoint: Record<string, any>, secret: string, queue: Promise<void> }} Registered
 */

/** Sign a webhook body as Stripe does. @param {string} body @param {string} secret @param {number} t unix seconds */
function stripeSignature(body, secret, t) {
  return `t=${t},v1=${createHmac('sha256', secret).update(`${t}.${body}`).digest('hex')}`
}

/**
 * The lab's endpoints from the `stripe` seed's `webhooks`: `url`, optional `events` (default every event), and the
 * signing secret, given as `secret` or as `secret_env`, the name of a variable in the layer's environment (the lab
 * passes the same value the app reads, so the secret never sits in a committed file).
 * @param {unknown} webhooks @param {Record<string, string | undefined>} env
 * @returns {SeedEndpoint[]}
 */
export function seedEndpoints(webhooks, env) {
  if (webhooks === undefined) return []
  if (!Array.isArray(webhooks)) throw new Error('the stripe seed `webhooks` must be a list')
  return webhooks.map((hook, i) => {
    const at = `stripe.webhooks[${i}]`
    if (typeof hook?.url !== 'string' || !URL.canParse(hook.url))
      throw new Error(`${at}.url must be an http(s) URL`)
    const events = hook.events ?? ['*']
    if (!Array.isArray(events) || !events.every(e => typeof e === 'string'))
      throw new Error(`${at}.events must list event types`)
    const named = typeof hook.secret_env === 'string'
    if (named === (typeof hook.secret === 'string'))
      throw new Error(`${at} needs exactly one of secret or secret_env`)
    const secret = named ? env[hook.secret_env] : hook.secret
    if (typeof secret !== 'string' || secret === '')
      throw new Error(
        `${at}.secret_env names ${hook.secret_env}, which is not set in the Emulate container's environment`,
      )
    return { url: hook.url, events, secret }
  })
}

const matches = (enabled, type) => enabled.includes('*') || enabled.includes(type)

/**
 * The event log and the webhook endpoints.
 * @param {{ seeded: SeedEndpoint[], now: () => number, log: (line: string) => void }} opts `now`: real unix seconds
 *   (events and signatures carry wall-clock time, also when a test clock drives the change)
 */
export function createWebhooks({ seeded, now, log }) {
  /** @type {Map<string, Registered>} */
  const endpoints = new Map()
  /** @type {Map<string, StripeEvent>} */
  const events = new Map()

  /** @param {Record<string, any>} endpoint @param {string} secret */
  const register = (endpoint, secret) =>
    endpoints.set(endpoint.id, { endpoint, secret, queue: Promise.resolve() })
  const endpointObject = (url, enabled, at, extra = {}) => ({
    id: newId('we'),
    object: 'webhook_endpoint',
    api_version: null,
    application: null,
    created: at,
    description: null,
    enabled_events: enabled,
    livemode: false,
    metadata: {},
    status: 'enabled',
    url,
    ...extra,
  })
  for (const hook of seeded) register(endpointObject(hook.url, hook.events, now()), hook.secret)

  /** @param {Registered} target @param {StripeEvent} event */
  async function deliver(target, event) {
    const body = JSON.stringify(event, null, 2)
    const signature = stripeSignature(body, target.secret, now())
    try {
      const res = await fetch(target.endpoint.url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'stripe-signature': signature,
          'user-agent': 'Stripe/1.0 (+https://stripe.com/docs/webhooks)',
        },
        body,
        redirect: 'manual',
      })
      await res.arrayBuffer()
      log(
        `kovo-compat service=stripe webhook=${event.type} endpoint=${target.endpoint.id} status=${res.status}`,
      )
    } catch (error) {
      const why = error?.cause?.code ?? error?.name ?? 'error'
      log(
        `kovo-compat service=stripe webhook=${event.type} endpoint=${target.endpoint.id} failed=${why}`,
      )
    }
  }

  return {
    /**
     * Publish one event: log it and queue its delivery to every matching endpoint.
     * @param {string} type @param {Record<string, any>} object a snapshot @param {Record<string, unknown> | null} previous
     * @returns {StripeEvent}
     */
    publish(type, object, previous) {
      const targets = [...endpoints.values()].filter(
        t => t.endpoint.status === 'enabled' && matches(t.endpoint.enabled_events, type),
      )
      /** @type {StripeEvent} */
      const event = {
        id: newId('evt'),
        object: 'event',
        api_version: API_VERSION,
        created: now(),
        data: previous === null ? { object } : { object, previous_attributes: previous },
        livemode: false,
        pending_webhooks: targets.length,
        request: { id: null, idempotency_key: null },
        type,
      }
      events.set(event.id, event)
      for (const target of targets) target.queue = target.queue.then(() => deliver(target, event))
      return event
    },
    /** Resolves once every queued delivery finished. */
    async idle() {
      let last
      do {
        last = [...endpoints.values()].map(t => t.queue)
        await Promise.all(last)
      } while ([...endpoints.values()].some((t, i) => t.queue !== last[i]))
    },
    /** @param {string} id */
    event(id) {
      const event = events.get(id)
      if (event === undefined)
        throw new StripeError(404, `No such event: '${id}'`, {
          code: 'resource_missing',
          param: 'id',
        })
      return event
    },
    /** @param {string | null} type */
    events: type => newestFirst([...events.values()].filter(e => type === null || e.type === type)),
    /**
     * `POST /v1/webhook_endpoints`: the answer carries the signing secret, as Stripe's does (once).
     * @param {{ url: string, enabled: string[], description: string | null, metadata: Record<string, string>,
     *   apiVersion: string | null }} p
     */
    createEndpoint(p) {
      const secret = `whsec_${randomBytes(24).toString('hex')}`
      const endpoint = endpointObject(p.url, p.enabled, now(), {
        api_version: p.apiVersion,
        description: p.description,
        metadata: p.metadata,
      })
      register(endpoint, secret)
      return { ...endpoint, secret }
    },
    /** @param {string} id */
    endpoint(id) {
      const found = endpoints.get(id)
      if (found === undefined)
        throw new StripeError(404, `No such webhook endpoint: '${id}'`, {
          code: 'resource_missing',
          param: 'id',
        })
      return found.endpoint
    },
    endpoints: () => newestFirst([...endpoints.values()].map(t => t.endpoint)),
    /** @param {string} id */
    deleteEndpoint(id) {
      this.endpoint(id)
      endpoints.delete(id)
      return { id, object: 'webhook_endpoint', deleted: true }
    },
  }
}

/** @typedef {ReturnType<typeof createWebhooks>} Webhooks */
