// Stripe events and webhook delivery for the fake. Every state change publishes one `event` object (the full envelope:
// id, object, api_version, created, livemode, pending_webhooks, request, type, data.object and, on updates,
// data.previous_attributes). Each enabled endpoint whose `enabled_events` match gets it as a POST signed the way Stripe
// signs (`Stripe-Signature: t=<unix seconds>,v1=<HMAC-SHA256 of "<t>.<body>" with the endpoint secret>`), so
// `stripe.webhooks.constructEvent` accepts it. Endpoints come from the seed (`stripe.webhooks`, the app's endpoint and
// the secret it reads from its env) or from `POST /v1/webhook_endpoints`. Deliveries to one endpoint keep event order.
// A delivery that fails (a non-2xx answer, no answer within the timeout, or no connection) is retried as Stripe retries
// it, with backoff, on a lab-short schedule of real time (`DELIVERY`); a retry does not hold up later events. An event's
// `pending_webhooks` counts the endpoints it has not reached yet, so `GET /v1/events/:id` shows a delivery still owed.
// The layer is the only sender: Emulate's own webhook list is removed from the seed Emulate reads.
// Each delivery is also recorded with the endpoint's last answer (`deliveriesOf`), so `kovo persona subscribe` can say
// what the app answered, and can be sent again (`resend`), as Stripe's dashboard and `stripe events resend` do.
import { createHmac, randomBytes } from 'node:crypto'
import { API_VERSION } from './shapes.mjs'
import { StripeError, newId, newestFirst, replaceEntries } from './params.mjs'

/**
 * @typedef {{ url: string, events: string[], secret: string }} SeedEndpoint an endpoint the lab configured
 * @typedef {{ object: Record<string, any>, previous_attributes?: Record<string, unknown> }} EventData
 * @typedef {{ id: string, object: 'event', api_version: string, created: number, data: EventData, livemode: false,
 *   pending_webhooks: number, request: { id: null, idempotency_key: null }, type: string }} StripeEvent
 * @typedef {{ endpoint: Record<string, any>, secret: string, seeded: number | null, queue: Promise<void> }} Registered
 *   `seeded`: its place in the seed's `webhooks`, null for one the app created
 * @typedef {{ endpoints: { endpoint: Record<string, any>, seeded: number | null, secret: string | null }[],
 *   events: Map<string, StripeEvent>, sent: { record: Delivery, payload: StripeEvent }[] }} SavedWebhooks `secret`: only of
 *   an endpoint the app created; a seeded one's comes from the seed and the environment again
 * @typedef {{ retryDelaysMs: readonly number[], timeoutMs: number }} DeliveryPolicy `retryDelaysMs`: the wait before
 *   each retry after a failed attempt (one entry per retry); `timeoutMs`: how long an attempt waits for an answer
 * @typedef {{ kind: 'none' } | { kind: 'http', status: number, body: string, bodyChars: number }
 *   | { kind: 'error', reason: string }} DeliveryAnswer the endpoint's answer to the last attempt: `body` is its start, or
 *   the title of an HTML page (`answerExcerpt`; the signing secret removed), and `bodyChars` the whole length; `error` when
 *   no HTTP answer came
 * @typedef {{ event: string, type: string, customer: string | null, endpoint: string, url: string,
 *   state: 'pending' | 'delivered' | 'failed', attempts: number, answer: DeliveryAnswer }} Delivery one event to one
 *   endpoint: `pending` while an attempt or a retry is still to come, `failed` once the retries ran out
 * @typedef {{ record: Delivery, target: Registered, payload: StripeEvent }} Sent
 */

/**
 * The lab's delivery policy. Stripe retries a failed delivery for up to three days with exponential backoff; a lab run
 * is minutes long, so the same backoff runs on seconds. An attempt times out as Stripe's does when the endpoint
 * does not answer.
 * @type {DeliveryPolicy}
 */
export const DELIVERY = { retryDelaysMs: [1_000, 5_000, 25_000], timeoutMs: 10_000 }

/** How much of an endpoint's answer a delivery keeps (`DeliveryAnswer.bodyChars` says how long it was). */
const ANSWER_EXCERPT_CHARS = 600

/**
 * What a delivery keeps of an endpoint's answer: its start, and of an HTML page only the title, because a page starts with
 * markup that says nothing of the error. @param {string} text
 */
export function answerExcerpt(text) {
  if (!/^\s*<(?:!doctype\s+html|html)\b/i.test(text)) return text.slice(0, ANSWER_EXCERPT_CHARS)
  const title = /<title\b[^>]*>([^<]*)/i.exec(text)?.[1].replace(/\s+/g, ' ').trim() ?? ''
  return title === '' ? '[HTML page without a title]' : `[HTML page: ${title.slice(0, ANSWER_EXCERPT_CHARS)}]`
}

/** A signing secret as Stripe makes one. */
const newSecret = () => `whsec_${randomBytes(24).toString('hex')}`

/** Sign a webhook body as Stripe does. @param {string} body @param {string} secret @param {number} t unix seconds */
function stripeSignature(body, secret, t) {
  return `t=${t},v1=${createHmac('sha256', secret).update(`${t}.${body}`).digest('hex')}`
}

/**
 * The lab's endpoints from the `stripe` seed's `webhooks`: `url`, optional `events` (default every event), and the
 * signing secret, given as `secret` or as `secret_env`, the name of a variable in the layer's environment (the lab
 * passes the same value the app reads, so the secret never sits in a committed file). An app that never verifies needs
 * neither: the endpoint then gets a made-up secret, because Stripe signs every delivery.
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
    if (hook.secret === undefined && hook.secret_env === undefined)
      return { url: hook.url, events, secret: newSecret() }
    const named = typeof hook.secret_env === 'string'
    if (named === (typeof hook.secret === 'string'))
      throw new Error(`${at} takes one of secret or secret_env, as text`)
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
 * @param {{ seeded: SeedEndpoint[], now: () => number, log: (line: string) => void, outward: (text: string) => string,
 *   delivery: DeliveryPolicy }} opts `now`: real unix seconds (events and signatures carry wall-clock time, also when
 *   a test clock drives the change); `outward`: the edge's id translation (`ids.mjs`), applied to every body sent
 */
export function createWebhooks({ seeded, now, log, outward, delivery }) {
  /** @type {Map<string, Registered>} */
  const endpoints = new Map()
  /** @type {Map<string, StripeEvent>} */
  const events = new Map()
  /** @type {Sent[]} every delivery, oldest first */
  const sent = []
  /** Deliveries queued, in flight or waiting to retry; `idle()` resolves when none is left. */
  let busy = 0
  /** @type {(() => void)[]} */
  const waiters = []
  /** A delivery changed something no request made (`onSettled`). */
  let settled = () => {}
  const settle = () => {
    busy -= 1
    settled()
    if (busy === 0) for (const wake of waiters.splice(0)) wake()
  }

  /** @param {Record<string, any>} endpoint @param {string} secret @param {number | null} place */
  const register = (endpoint, secret, place) =>
    endpoints.set(endpoint.id, { endpoint, secret, seeded: place, queue: Promise.resolve() })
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
  for (const [i, hook] of seeded.entries()) register(endpointObject(hook.url, hook.events, now()), hook.secret, i)

  /**
   * One delivery attempt; whether the endpoint answered 2xx.
   * @param {Sent} item @param {number} attempt 1 for the first
   */
  async function send({ record, target, payload: event }, attempt) {
    record.attempts += 1
    const body = outward(JSON.stringify(event, null, 2))
    const signature = stripeSignature(body, target.secret, now())
    const where = `webhook=${event.type} endpoint=${target.endpoint.id} attempt=${attempt}`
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
        signal: AbortSignal.timeout(delivery.timeoutMs),
      })
      const text = (await res.text()).replaceAll(target.secret, '[webhook secret]')
      record.answer = {
        kind: 'http',
        status: res.status,
        body: answerExcerpt(text),
        bodyChars: text.length,
      }
      log(`kovo-compat service=stripe ${where} status=${res.status}`)
      return res.status >= 200 && res.status < 300
    } catch (error) {
      const why = error?.cause?.code ?? error?.name ?? 'error'
      record.answer = { kind: 'error', reason: String(why) }
      log(`kovo-compat service=stripe ${where} failed=${why}`)
      return false
    }
  }

  /**
   * Deliver, and on failure retry after the policy's next wait (off the endpoint's queue, so later events go on).
   * @param {Sent} item @param {number} attempt
   */
  async function deliver(item, attempt) {
    const { record, target, payload: event } = item
    if (await send(item, attempt)) {
      event.pending_webhooks -= 1
      record.state = 'delivered'
      return
    }
    const wait = delivery.retryDelaysMs[attempt - 1]
    if (wait === undefined) {
      record.state = 'failed'
      log(`kovo-compat service=stripe webhook=${event.type} endpoint=${target.endpoint.id} retries=exhausted`)
      return
    }
    busy += 1
    const timer = setTimeout(() => {
      // An endpoint deleted meanwhile gets no more attempts, as in Stripe.
      const live = endpoints.get(target.endpoint.id) === target
      if (!live) record.state = 'failed'
      const next = live ? deliver(item, attempt + 1) : Promise.resolve()
      void next.finally(settle)
    }, wait)
    timer.unref()
  }

  /** Queue a delivery's first attempt behind the endpoint's earlier events. @param {Sent} item */
  function enqueue(item) {
    busy += 1
    const { target } = item
    target.queue = target.queue.then(() => deliver(item, 1)).finally(settle)
  }

  return {
    /** @returns {SavedWebhooks} */
    save: () => ({
      endpoints: [...endpoints.values()].map(({ endpoint, seeded: place, secret }) => ({
        endpoint,
        seeded: place,
        secret: place === null ? secret : null,
      })),
      events,
      sent: sent.map(({ record, payload }) => ({ record, payload })),
    }),
    /** @param {SavedWebhooks} saved */
    load(saved) {
      endpoints.clear()
      for (const { endpoint, seeded: place, secret } of saved.endpoints) {
        const signs = place === null ? secret : seeded[place]?.secret
        if (typeof signs !== 'string') throw new Error(`the webhook endpoint ${endpoint.id} has no signing secret`)
        register(endpoint, signs, place)
      }
      replaceEntries(events, saved.events)
      for (const { record, payload } of saved.sent) {
        // A delivery to an endpoint deleted since keeps its record and is never sent.
        const gone = { endpoint: { id: record.endpoint, url: record.url }, secret: '', seeded: null, queue: Promise.resolve() }
        sent.push({ record, payload, target: endpoints.get(record.endpoint) ?? gone })
      }
    },
    /** Send what a stop of the lab left undelivered, and tell `changed` of every delivery from now on. */
    start(changed) {
      settled = changed
      for (const item of sent) {
        if (item.record.state !== 'pending') continue
        if (endpoints.get(item.target.endpoint.id) === item.target) enqueue(item)
        else item.record.state = 'failed'
      }
    },
    /**
     * Publish one event: log it and queue its delivery to every matching endpoint.
     * @param {string} type @param {Record<string, any>} object a snapshot @param {Record<string, unknown> | null} previous
     * @param {string | null} customer whom the event is about (`ledger.mjs`), for `deliveriesOf` and `resend`
     * @returns {StripeEvent}
     */
    publish(type, object, previous, customer) {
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
      for (const target of targets) {
        /** @type {Delivery} */
        const record = {
          event: event.id,
          type,
          customer,
          endpoint: target.endpoint.id,
          url: target.endpoint.url,
          state: 'pending',
          attempts: 0,
          answer: { kind: 'none' },
        }
        const item = { record, target, payload: event }
        sent.push(item)
        enqueue(item)
      }
      return event
    },
    /** Every delivery about one customer, oldest first. @param {string} customer @returns {Delivery[]} */
    deliveriesOf: customer => sent.filter(s => s.record.customer === customer).map(s => s.record),
    /**
     * Send a customer's settled deliveries again, in order: the failed ones, or every one (`all`). A delivery still
     * pending, or to a deleted endpoint, is left alone.
     * @param {string} customer @param {'failed' | 'all'} which
     */
    resend(customer, which) {
      for (const item of sent) {
        const { record, target, payload } = item
        if (record.customer !== customer || record.state === 'pending') continue
        if (endpoints.get(target.endpoint.id) !== target) continue
        if (record.state === 'delivered') {
          if (which === 'failed') continue
          payload.pending_webhooks += 1
        }
        Object.assign(record, { state: 'pending', attempts: 0, answer: { kind: 'none' } })
        enqueue(item)
      }
    },
    /** Resolves once every delivery, retries included, succeeded or ran out of retries. */
    idle: () => (busy === 0 ? Promise.resolve() : new Promise(resolve => waiters.push(() => resolve(undefined)))),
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
      const secret = newSecret()
      const endpoint = endpointObject(p.url, p.enabled, now(), {
        api_version: p.apiVersion,
        description: p.description,
        metadata: p.metadata,
      })
      register(endpoint, secret, null)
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
