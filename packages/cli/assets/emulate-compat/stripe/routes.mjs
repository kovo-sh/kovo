// The Stripe API routes the layer answers itself (Emulate has none of them): subscriptions, subscription schedules,
// invoices, invoice payments, payment methods, customer search, the account, billing portal sessions, test clocks,
// webhook endpoints and events. Each route reads its decoded params and answers a Stripe object or list; the caller
// (`services/stripe.mjs`) expands, publishes the queued events and sends it. `/kovo/webhook_deliveries` is Kovo's own
// (Stripe has no such API route): what the app's endpoint answered to each event about one customer, and sending those
// events again, for `kovo persona subscribe`.
import {
  StripeError,
  bool,
  int,
  isParams,
  list,
  listPage,
  mergeMetadata,
  newId,
  newestFirst,
  str,
} from './params.mjs'
import { sessionLines } from './inline-prices.mjs'
import { noSuch } from './ledger.mjs'
import { ACCOUNT_ID, account } from './shapes.mjs'

/**
 * @typedef {import('./ledger.mjs').StripeObject} StripeObject
 * @typedef {import('./ledger.mjs').EmulatePort} EmulatePort
 * @typedef {import('./params.mjs').Params} Params
 * @typedef {{ io: EmulatePort, params: Params, ids: string[], path: string }} RouteContext `ids`: the path's `:id`
 *   segments in order; `path`: the request path (list `url`)
 * @typedef {(ctx: RouteContext) => Promise<StripeObject> | StripeObject} Route
 * @typedef {{ method: string, pattern: string[], route: Route, feature: string }} RouteEntry `feature`: the
 *   `vendor.features` id (`services/stripe.mjs`) a lab lists in `vendors.stripe.uses` for this route
 */

/** Stripe answers an unauthenticated API request with 401 and this message. */
export const MISSING_KEY =
  'You did not provide an API key. You need to provide your API key in the Authorization header, ' +
  "using Bearer auth (e.g. 'Authorization: Bearer YOUR_SECRET_KEY')."
const BILLING_PORTAL_CONFIGURATION = 'bpc_kovolab0000000001'
const SUBSCRIPTION_STATUSES = [
  'active',
  'all',
  'canceled',
  'ended',
  'incomplete',
  'incomplete_expired',
  'past_due',
  'paused',
  'trialing',
  'unpaid',
]

/** A search clause: `field:'value'` (exact) or `field~'value'` (contains), `-` negates, `metadata['key']`. */
function parseClause(text) {
  const negate = text.startsWith('-')
  const body = negate ? text.slice(1) : text
  const op = [...body].findIndex(
    (ch, i) => (ch === ':' || ch === '~') && !body.slice(0, i).includes("'"),
  )
  if (op <= 0) throw new StripeError(400, `Invalid search query: ${text}`, { param: 'query' })
  const field = body.slice(0, op)
  const raw = body.slice(op + 1)
  if (!raw.startsWith("'") || !raw.endsWith("'") || raw.length < 2)
    throw new StripeError(400, `Invalid search query: ${text}`, { param: 'query' })
  const value = raw.slice(1, -1).replaceAll("\\'", "'")
  return { negate, field, op: body[op], value }
}

/** Split a query on top-level ` AND ` / ` OR ` (outside quotes). */
function splitQuery(query) {
  const parts = []
  const joins = new Set()
  let quoted = false
  let start = 0
  for (let i = 0; i < query.length; i++) {
    if (query[i] === "'" && query[i - 1] !== '\\') quoted = !quoted
    if (quoted) continue
    for (const join of [' AND ', ' OR ', ' and ', ' or ']) {
      if (query.startsWith(join, i)) {
        parts.push(query.slice(start, i).trim())
        joins.add(join.trim().toUpperCase())
        start = i + join.length
        i = start - 1
        break
      }
    }
  }
  parts.push(query.slice(start).trim())
  if (joins.size > 1)
    throw new StripeError(400, 'A search query cannot mix AND and OR.', { param: 'query' })
  return { clauses: parts.map(parseClause), any: joins.has('OR') }
}

const SEARCH_FIELDS = new Set(['email', 'name', 'phone', 'description', 'test_clock'])

/** Whether a customer matches one clause. @param {StripeObject} c */
function matchClause(c, { negate, field, op, value }) {
  let actual
  if (field.startsWith("metadata['") && field.endsWith("']"))
    actual = c.metadata?.[field.slice(10, -2)]
  else if (SEARCH_FIELDS.has(field)) actual = c[field]
  else
    throw new StripeError(
      400,
      `Field \`${field}\` is an unsupported search field for resource \`customers\`.`,
      { param: 'query' },
    )
  const have = typeof actual === 'string' ? actual.toLowerCase() : null
  const want = value.toLowerCase()
  const hit = have !== null && (op === ':' ? have === want : have.includes(want))
  return negate ? !hit : hit
}

/**
 * @param {{ ledger: import('./ledger.mjs').Ledger, subs: import('./subscriptions.mjs').Subscriptions,
 *   webhooks: import('./webhooks.mjs').Webhooks, portalOrigin: string, now: () => number }} deps `portalOrigin`: where
 *   a browser opens the billing portal (`https://billing.stripe.com` when the lab routes that host to the layer)
 * @returns {{ routes: RouteEntry[], portals: Map<string, StripeObject> }} `portals`: billing portal sessions, by id
 */
export function billingRoutes({ ledger, subs, webhooks, portalOrigin, now }) {
  /** @type {Map<string, StripeObject>} */
  const portals = new Map()
  const subscriptionOf = inv => inv.parent?.subscription_details?.subscription ?? null

  /** One customer's webhook deliveries, and how many endpoints the lab has at all. @param {string} customer */
  const deliveries = customer => ({
    object: 'kovo.webhook_deliveries',
    endpoints: webhooks.endpoints().length,
    data: webhooks.deliveriesOf(customer),
  })
  /** @param {Params} params */
  const customerParam = params => {
    const customer = str(params.customer, 'customer')
    if (customer === null)
      throw new StripeError(400, 'Missing required param: customer.', { param: 'customer' })
    return customer
  }

  /** @param {Params} params @param {string} key */
  const filter = (params, key) => str(params[key], key)

  /** The served routes, keyed by the `vendor.features` id each one belongs to. @type {Record<string, [string, string, Route][]>} */
  const byFeature = {
    // Subscriptions.
    subscriptions: [
      [
        'GET',
        '/v1/subscriptions',
        ({ params, path }) => {
          const status = filter(params, 'status')
          if (status !== null && !SUBSCRIPTION_STATUSES.includes(status))
            throw new StripeError(
              400,
              `Invalid status: must be one of ${SUBSCRIPTION_STATUSES.join(', ')}`,
              { param: 'status' },
            )
          const customer = filter(params, 'customer')
          const price = filter(params, 'price')
          const clock = filter(params, 'test_clock')
          const collection = filter(params, 'collection_method')
          const found = [...ledger.subscriptions.values()].filter(
            s =>
              (customer === null || s.customer === customer) &&
              (price === null || s.items.data.some(i => i.price.id === price)) &&
              (clock === null || s.test_clock === clock) &&
              (collection === null || s.collection_method === collection) &&
              (status === 'all' ||
                (status === null && s.status !== 'canceled' && s.status !== 'incomplete_expired') ||
                (status === 'ended' &&
                  (s.status === 'canceled' || s.status === 'incomplete_expired')) ||
                s.status === status),
          )
          return listPage(newestFirst(found), params, path)
        },
      ],
      ['POST', '/v1/subscriptions', ({ io, params }) => subs.create(io, params)],
      ['GET', '/v1/subscriptions/:id', ({ ids }) => subs.byId(ids[0])],
      ['POST', '/v1/subscriptions/:id', ({ io, ids, params }) => subs.update(io, ids[0], params)],
      ['DELETE', '/v1/subscriptions/:id', ({ ids, params }) => subs.cancel(ids[0], params)],
      ['POST', '/v1/subscriptions/:id/resume', ({ io, ids }) => subs.resume(io, ids[0])],
    ],
    // Subscription schedules.
    subscription_schedules: [
      [
        'GET',
        '/v1/subscription_schedules',
        ({ params, path }) => {
          const customer = filter(params, 'customer')
          const found = [...subs.schedules.values()].filter(
            s => customer === null || s.customer === customer,
          )
          return listPage(newestFirst(found), params, path)
        },
      ],
      ['POST', '/v1/subscription_schedules', ({ io, params }) => subs.createSchedule(io, params)],
      ['GET', '/v1/subscription_schedules/:id', ({ ids }) => subs.scheduleById(ids[0])],
      [
        'POST',
        '/v1/subscription_schedules/:id',
        ({ io, ids, params }) => subs.updateSchedule(io, ids[0], params),
      ],
      ['POST', '/v1/subscription_schedules/:id/release', ({ ids }) => subs.release(ids[0])],
      ['POST', '/v1/subscription_schedules/:id/cancel', ({ ids }) => subs.cancelSchedule(ids[0])],
    ],
    // Invoices and their payments.
    invoices: [
      [
        'GET',
        '/v1/invoices',
        ({ params, path }) => {
          const [customer, subscription, status, collection] = [
            'customer',
            'subscription',
            'status',
            'collection_method',
          ].map(k => filter(params, k))
          const found = [...ledger.invoices.values()].filter(
            i =>
              (customer === null || i.customer === customer) &&
              (subscription === null || subscriptionOf(i) === subscription) &&
              (status === null || i.status === status) &&
              (collection === null || i.collection_method === collection),
          )
          return listPage(newestFirst(found), params, path)
        },
      ],
      ['GET', '/v1/invoices/:id', ({ ids }) => ledger.invoiceById(ids[0])],
      [
        'GET',
        '/v1/invoices/:id/lines',
        ({ ids, params, path }) => listPage(ledger.invoiceById(ids[0]).lines.data, params, path),
      ],
      [
        'POST',
        '/v1/invoices/:id/void',
        ({ ids }) => {
          const inv = ledger.voidInvoice(ids[0], ledger.timeOf(ledger.invoiceById(ids[0]).customer))
          const sub = subscriptionOf(inv)
          if (sub !== null) subs.settleStatus(sub)
          return inv
        },
      ],
      [
        'POST',
        '/v1/invoices/:id/finalize',
        ({ ids }) => {
          const inv = ledger.invoiceById(ids[0])
          ledger.finalize(inv, ledger.timeOf(inv.customer))
          return inv
        },
      ],
      [
        'POST',
        '/v1/invoices/:id/mark_uncollectible',
        ({ ids }) =>
          ledger.markUncollectible(ids[0], ledger.timeOf(ledger.invoiceById(ids[0]).customer)),
      ],
      [
        'POST',
        '/v1/invoices/:id/pay',
        async ({ io, ids, params }) => {
          const inv = ledger.invoiceById(ids[0])
          if (inv.status !== 'open')
            throw new StripeError(400, `Invoice is already ${inv.status}.`, {
              code: 'invoice_unexpected_state',
            })
          const at = ledger.timeOf(inv.customer)
          const ref = str(params.payment_method, 'payment_method')
          const sub = subscriptionOf(inv)
          const fallback = sub === null ? null : ledger.chargeMethod(subs.byId(sub))
          const pm = ref === null ? fallback : ledger.attach(ref, inv.customer, at)
          if (!(await ledger.collect(io, inv, pm, at))) {
            if (pm === null)
              throw new StripeError(
                400,
                'This customer has no attached payment source or default payment method.',
                { code: 'resource_missing' },
              )
            throw new StripeError(402, 'Your card was declined.', {
              type: 'card_error',
              code: 'card_declined',
              decline_code: 'generic_decline',
            })
          }
          if (sub !== null) subs.settleStatus(sub)
          return inv
        },
      ],
    ],
    // Invoice payments.
    invoice_payments: [
      [
        'GET',
        '/v1/invoice_payments',
        ({ params, path }) => {
          const invoice = filter(params, 'invoice')
          const status = filter(params, 'status')
          const payment = isParams(params.payment) ? params.payment : {}
          const intent = str(payment.payment_intent, 'payment[payment_intent]')
          const found = [...ledger.payments.values()].filter(
            p =>
              (invoice === null || p.invoice === invoice) &&
              (status === null || p.status === status) &&
              (intent === null || p.payment.payment_intent === intent),
          )
          return listPage(newestFirst(found), params, path)
        },
      ],
      [
        'GET',
        '/v1/invoice_payments/:id',
        ({ ids }) => {
          const found = ledger.payments.get(ids[0])
          if (found === undefined) throw noSuch('invoice_payment', ids[0])
          return found
        },
      ],
    ],
    // Payment methods.
    payment_methods: [
      [
        'GET',
        '/v1/payment_methods',
        ({ params, path }) => {
          const customer = filter(params, 'customer')
          const type = filter(params, 'type')
          const found = [...ledger.methods.values()].filter(
            pm =>
              pm.customer !== null &&
              (customer === null || pm.customer === customer) &&
              (type === null || pm.type === type),
          )
          return listPage(newestFirst(found), params, path)
        },
      ],
      [
        'GET',
        '/v1/customers/:id/payment_methods',
        ({ ids, params, path }) => {
          const type = filter(params, 'type')
          const found = [...ledger.methods.values()].filter(
            pm => pm.customer === ids[0] && (type === null || pm.type === type),
          )
          return listPage(newestFirst(found), params, path)
        },
      ],
      [
        'GET',
        '/v1/payment_methods/:id',
        ({ ids }) => {
          const found = ledger.methods.get(ids[0])
          if (found === undefined) throw noSuch('PaymentMethod', ids[0])
          return found
        },
      ],
      [
        'POST',
        '/v1/payment_methods/:id/attach',
        async ({ io, ids, params }) => {
          const customer = str(params.customer, 'customer')
          if (customer === null)
            throw new StripeError(400, 'Missing required param: customer.', { param: 'customer' })
          if ((await io.customer(customer)) === null) throw noSuch('customer', customer, 'customer')
          return ledger.attach(ids[0], customer, ledger.timeOf(customer), 'id')
        },
      ],
      ['POST', '/v1/payment_methods/:id/detach', ({ ids }) => ledger.detach(ids[0])],
    ],
    // Checkout: the line items (Emulate serves the rest).
    checkout_sessions: [
      [
        'GET',
        '/v1/checkout/sessions/:id/line_items',
        async ({ io, ids, params, path }) => {
          if ((await io.session(ids[0])) === null) throw noSuch('checkout session', ids[0], 'session')
          return listPage(await sessionLines(ledger, io, ids[0]), params, path)
        },
      ],
    ],
    // Customers: search (Emulate serves the rest).
    customer_search: [
      [
        'GET',
        '/v1/customers/search',
        async ({ io, params, path }) => {
          const query = str(params.query, 'query')
          if (query === null || query.trim() === '')
            throw new StripeError(400, 'Missing required param: query.', { param: 'query' })
          const { clauses, any } = splitQuery(query.trim())
          const found = (await io.customers()).filter(c =>
            any ? clauses.some(cl => matchClause(c, cl)) : clauses.every(cl => matchClause(c, cl)),
          )
          const page = listPage(found, { limit: params.limit ?? '10' }, path)
          return {
            object: 'search_result',
            data: page.data,
            has_more: page.has_more,
            next_page: null,
            url: path,
          }
        },
      ],
    ],
    // Account.
    account: [
      ['GET', '/v1/account', () => account(now())],
      [
        'GET',
        '/v1/accounts/:id',
        ({ ids }) => {
          if (ids[0] !== ACCOUNT_ID) throw noSuch('account', ids[0])
          return account(now())
        },
      ],
    ],
    // Billing portal.
    billing_portal: [
      [
        'POST',
        '/v1/billing_portal/sessions',
        async ({ io, params }) => {
          const customer = str(params.customer, 'customer')
          if (customer === null)
            throw new StripeError(400, 'Missing required param: customer.', { param: 'customer' })
          if ((await io.customer(customer)) === null) throw noSuch('customer', customer, 'customer')
          const id = newId('bps')
          const session = {
            id,
            object: 'billing_portal.session',
            configuration:
              str(params.configuration, 'configuration') ?? BILLING_PORTAL_CONFIGURATION,
            created: now(),
            customer,
            customer_account: null,
            flow: null,
            livemode: false,
            locale: str(params.locale, 'locale'),
            on_behalf_of: null,
            return_url: str(params.return_url, 'return_url'),
            url: `${portalOrigin}/p/session/${id}`,
          }
          portals.set(id, session)
          return session
        },
      ],
    ],
    // Test clocks.
    test_clocks: [
      [
        'GET',
        '/v1/test_helpers/test_clocks',
        ({ params, path }) => listPage(newestFirst(ledger.clocks.values()), params, path),
      ],
      [
        'POST',
        '/v1/test_helpers/test_clocks',
        ({ params }) => {
          const frozen = int(params.frozen_time, 'frozen_time')
          if (frozen === null)
            throw new StripeError(400, 'Missing required param: frozen_time.', {
              param: 'frozen_time',
            })
          return ledger.createClock(frozen, str(params.name, 'name'))
        },
      ],
      ['GET', '/v1/test_helpers/test_clocks/:id', ({ ids }) => ledger.clockById(ids[0])],
      [
        'DELETE',
        '/v1/test_helpers/test_clocks/:id',
        ({ ids }) => {
          ledger.clockById(ids[0])
          ledger.clocks.delete(ids[0])
          return { id: ids[0], object: 'test_helpers.test_clock', deleted: true }
        },
      ],
      [
        'POST',
        '/v1/test_helpers/test_clocks/:id/advance',
        async ({ io, ids, params }) => {
          const clock = ledger.clockById(ids[0])
          const to = int(params.frozen_time, 'frozen_time')
          if (to === null)
            throw new StripeError(400, 'Missing required param: frozen_time.', {
              param: 'frozen_time',
            })
          if (to <= clock.frozen_time)
            throw new StripeError(
              400,
              'The frozen_time must be after the current frozen_time of the test clock.',
              { param: 'frozen_time' },
            )
          clock.status = 'advancing'
          const answer = structuredClone(clock)
          ledger.emit('test_helpers.test_clock.advancing', clock)
          try {
            await subs.advance(io, clock.id, to)
            clock.frozen_time = to
          } finally {
            clock.status = 'ready'
          }
          ledger.emit('test_helpers.test_clock.ready', clock)
          return { ...answer, frozen_time: to }
        },
      ],
    ],
    // Webhook endpoints and events.
    webhooks: [
      [
        'GET',
        '/v1/webhook_endpoints',
        ({ params, path }) => listPage(webhooks.endpoints(), params, path),
      ],
      [
        'POST',
        '/v1/webhook_endpoints',
        ({ params }) => {
          const url = str(params.url, 'url')
          if (url === null || !URL.canParse(url))
            throw new StripeError(400, 'Invalid URL: must be an http(s) URL.', { param: 'url' })
          const enabled = list(params.enabled_events, 'enabled_events').filter(
            e => typeof e === 'string',
          )
          if (enabled.length === 0)
            throw new StripeError(400, 'Missing required param: enabled_events.', {
              param: 'enabled_events',
            })
          return webhooks.createEndpoint({
            url,
            enabled: /** @type {string[]} */ (enabled),
            description: str(params.description, 'description'),
            metadata: mergeMetadata({}, params.metadata),
            apiVersion: str(params.api_version, 'api_version'),
          })
        },
      ],
      ['GET', '/v1/webhook_endpoints/:id', ({ ids }) => webhooks.endpoint(ids[0])],
      [
        'POST',
        '/v1/webhook_endpoints/:id',
        ({ ids, params }) => {
          const endpoint = webhooks.endpoint(ids[0])
          const url = str(params.url, 'url')
          if (url !== null) endpoint.url = url
          if (params.enabled_events !== undefined)
            endpoint.enabled_events = list(params.enabled_events, 'enabled_events')
          const disabled = bool(params.disabled, 'disabled')
          if (disabled !== null) endpoint.status = disabled ? 'disabled' : 'enabled'
          if (params.description !== undefined)
            endpoint.description = str(params.description, 'description') || null
          endpoint.metadata = mergeMetadata(endpoint.metadata, params.metadata)
          return endpoint
        },
      ],
      ['DELETE', '/v1/webhook_endpoints/:id', ({ ids }) => webhooks.deleteEndpoint(ids[0])],
      [
        'GET',
        '/v1/events',
        ({ params, path }) => listPage(webhooks.events(filter(params, 'type')), params, path),
      ],
      ['GET', '/v1/events/:id', ({ ids }) => webhooks.event(ids[0])],
      ['GET', '/kovo/webhook_deliveries', ({ params }) => deliveries(customerParam(params))],
      [
        'POST',
        '/kovo/webhook_deliveries/resend',
        ({ params }) => {
          const customer = customerParam(params)
          const which = str(params.which, 'which')
          if (which !== 'failed' && which !== 'all')
            throw new StripeError(400, 'Invalid which: must be failed or all.', { param: 'which' })
          webhooks.resend(customer, which)
          return deliveries(customer)
        },
      ],
    ],
  }
  return {
    routes: Object.entries(byFeature).flatMap(([feature, rows]) =>
      rows.map(([method, path, route]) => ({ method, pattern: path.split('/'), route, feature })),
    ),
    portals,
  }
}

/**
 * The route for a request, with its `:id` segments; null when the layer does not serve it (Emulate does). A literal
 * segment wins over `:id` (`/v1/customers/search` before Emulate's `/v1/customers/:id`).
 * @param {RouteEntry[]} routes @param {string} method @param {string} path
 * @returns {{ route: Route, ids: string[] } | null}
 */
export function matchRoute(routes, method, path) {
  const segments = path.split('/')
  for (const entry of routes) {
    if (entry.method !== method || entry.pattern.length !== segments.length) continue
    const ids = []
    const hit = entry.pattern.every((part, i) => {
      if (part !== ':id') return part === segments[i]
      if (segments[i] === '') return false
      ids.push(decodeURIComponent(segments[i]))
      return true
    })
    if (hit) return { route: entry.route, ids }
  }
  return null
}
