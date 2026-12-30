// Stripe API (`stripe` for Node). Stripe takes the secret key as a Bearer token, or as the Basic user name (curl -u).
// Emulate serves customers, products, prices, payment intents and checkout sessions; the layer fills the fields
// Emulate drops from them and serves Stripe Billing itself (`../stripe/`: subscriptions, schedules, invoices, invoice
// payments, payment methods, test clocks, the billing portal, customer search, the account, webhook endpoints and
// events, and the hosted Checkout and portal pages). Emulate reads `expand[]` only from the query and only on a few
// routes, while the SDK sends `expand[0]=...` in the query (reads) or the form body (writes): the layer strips every
// `expand` and inlines the objects itself. The layer is the only webhook sender (`emulateSeed` drops the seed's
// `webhooks` from what Emulate reads): every change, Emulate's or the layer's, goes out as a full, signed Stripe event,
// in Stripe's order, retried when the endpoint fails. Every id goes out Stripe-shaped (`../stripe/ids.mjs`: Emulate's own
// ids carry `-`), and a hosted page's `url` names the vendor host when the lab routes it to the layer.
import {
  authorizationCredential,
  credentialGate,
  noSelfProvingCredentials,
  seedTokenKeys,
  vendorJson,
} from '../credential-gate.mjs'
import { isObject, mediaType, replaceJson, successJson } from '../fix-json.mjs'
import { checkoutForm, productExtra, sessionLines } from '../stripe/inline-prices.mjs'
import { cardDeclined, changedFields, createLedger, noSuch } from '../stripe/ledger.mjs'
import { billingPages } from '../stripe/pages.mjs'
import {
  StripeError,
  bool,
  decodeParams,
  int,
  isParams,
  list,
  listPage,
  replaceEntries,
  str,
} from '../stripe/params.mjs'
import { MISSING_KEY, billingRoutes, matchRoute } from '../stripe/routes.mjs'
import { lineAmount } from '../stripe/shapes.mjs'
import { createSubscriptions } from '../stripe/subscriptions.mjs'
import { createIdAliases, withStripeIds } from '../stripe/ids.mjs'
import { DELIVERY, createWebhooks, seedEndpoints } from '../stripe/webhooks.mjs'

export const service = 'stripe'

/**
 * What a lab's `.kovo/lab.json` `vendors.stripe.uses` can list, and whether each feature works through this layer
 * (`docs/emulate-compat.md`, "With Kovo layer"). `kovo lab boot` fakes Stripe without asking when every listed feature
 * works; `other` is any call this list does not name. `testKey`: the variable and documented prefixes of a test key.
 * `webhookSecret`: the webhook signing secret Kovo mints for the lab (`vendors.stripe.webhookSecretEnv`), and that the fake signs.
 */
export const vendor = {
  label: 'Stripe',
  // API host names the app's SDK calls: with `use: 'fake'` the lab routes them to this fake over HTTPS (transparent
  // mode); with `use: 'test'` the egress gate lets them out to the real vendor. `checkout.stripe.com` and
  // `billing.stripe.com` serve the hosted Checkout and portal pages a session's `url` opens in the app's browser.
  hosts: ['api.stripe.com', 'checkout.stripe.com', 'billing.stripe.com'],
  runtimeOnlyHosts: [],
  seedHosts: () => [],
  assetHosts: [],
  testKey: { env: 'STRIPE_SECRET_KEY', prefixes: ['sk_test_', 'rk_test_'] },
  accountless: false,
  webhookSecret: { prefix: 'whsec_', encoding: 'hex', signedIn: 'fake' },
  fakeKeys: [],
  dataPages: 'checkout, billing and subscription pages, and any page that shows a customer or an invoice',
  features: [
    { id: 'customers', fake: 'works' },
    { id: 'payment_intents', fake: 'works' },
    { id: 'checkout_sessions', fake: 'works' },
    { id: 'one_time_prices', fake: 'works' },
    { id: 'inline_prices', fake: 'works' },
    { id: 'expand', fake: 'works' },
    { id: 'customer_search', fake: 'works' },
    { id: 'recurring_prices', fake: 'works' },
    { id: 'subscriptions', fake: 'works' },
    { id: 'subscription_schedules', fake: 'works' },
    { id: 'invoices', fake: 'works' },
    { id: 'invoice_payments', fake: 'works' },
    { id: 'payment_methods', fake: 'works' },
    { id: 'billing_portal', fake: 'works' },
    { id: 'webhooks', fake: 'works' },
    { id: 'test_clocks', fake: 'works' },
    { id: 'account', fake: 'works' },
    { id: 'payment_links', fake: 'lacks', gap: 'no Payment Links API or page', signIn: false },
    { id: 'invoice_items', fake: 'lacks', gap: 'no invoice items, and no invoice the app creates itself', signIn: false },
    { id: 'subscription_items', fake: 'lacks', gap: 'only the `items` of a subscription', signIn: false },
    { id: 'quotes', fake: 'lacks', gap: 'no Quotes API', signIn: false },
    { id: 'other', fake: 'lacks', gap: 'not checked against the fake', signIn: false },
  ],
  // Used features the vendor's test mode cannot exercise in the lab (`kovo lab boot` reports them untested).
  testGaps: [],
}

/** Seconds a Checkout Session stays open when the request sets no `expires_at` (Stripe's default: 24 hours). */
const CHECKOUT_DEFAULT_TTL_S = 24 * 60 * 60
/** Emulate's own Stripe routes, by the id prefix of what each one returns (`cus_...`). @type {ReadonlyMap<string, string>} */
const EMULATE_PATH = new Map([
  ['cus', '/v1/customers/'],
  ['prod', '/v1/products/'],
  ['price', '/v1/prices/'],
  ['pi', '/v1/payment_intents/'],
  ['ch', '/v1/charges/'],
  ['cs', '/v1/checkout/sessions/'],
])

/**
 * The seed with an explicit id on every price (`price_seed<N>` when the seed gave none), so the layer knows which
 * Emulate price each seeded `recurring` belongs to. Emulate attaches a seeded price to the seeded product whose `name`
 * equals its `product_name` and drops a price that names its product any other way without a word, so a price
 * that names its product the Stripe way (`product`: a seeded product's id) gets that product's name, and a `product`
 * that is no seeded product fails the seed (the layer does not start) instead of vanishing.
 * @param {Record<string, any>} seed
 */
function withPriceIds(seed) {
  if (!Array.isArray(seed.prices)) return seed
  const products = Array.isArray(seed.products) ? seed.products : []
  return { ...seed, prices: seed.prices.map((p, i) => seededPrice(p, i, products)) }
}

/** @param {any} price @param {number} i @param {any[]} products */
function seededPrice(price, i, products) {
  const id = typeof price?.id === 'string' ? price.id : `price_seed${i}`
  if (typeof price?.product_name === 'string' || price?.product === undefined) return { ...price, id }
  const product = products.find(p => typeof price.product === 'string' && p?.id === price.product)
  if (typeof product?.name !== 'string') {
    const ids = products.map(p => p?.id).filter(x => typeof x === 'string')
    throw new Error(
      `stripe.prices[${i}] (${id}) names product ${JSON.stringify(price.product)}, which is not the id of a seeded ` +
        `product with a name (seeded product ids: ${ids.length ? ids.join(', ') : 'none'}). Add it to stripe.products ` +
        'with an id and a name, or give the price that product\'s `product_name`.',
    )
  }
  const { product: _stripeField, ...rest } = price
  return { ...rest, id, product_name: product.name }
}

/**
 * The `stripe` seed Emulate reads: every price with an id, and no `webhooks` (the layer delivers every event).
 * @param {Record<string, any>} seed
 */
export function emulateSeed(seed) {
  const { webhooks: _layerOwned, ...rest } = withPriceIds(seed)
  return rest
}

/** Whether a query or form key is an `expand` parameter: `expand`, `expand[]` or `expand[<index>]`. @param {string} key */
function isExpandKey(key) {
  if (key === 'expand') return true
  if (!key.startsWith('expand[') || !key.endsWith(']')) return false
  const index = key.slice('expand['.length, -1)
  return [...index].every(ch => ch >= '0' && ch <= '9')
}

/**
 * Split the `expand` parameters out of a query or form: the paths, and the parameters left for Emulate.
 * @param {URLSearchParams} params
 * @returns {{ paths: string[], rest: URLSearchParams }}
 */
function splitExpand(params) {
  const paths = []
  const rest = new URLSearchParams()
  for (const [key, value] of params) {
    if (isExpandKey(key)) paths.push(value)
    else rest.append(key, value)
  }
  return { paths, rest }
}

/** @param {string[]} paths */
function checkPaths(paths) {
  const empty = paths.find(p => p === '' || p.split('.').includes(''))
  if (empty !== undefined) throw new Error(`expand path ${JSON.stringify(empty)} is empty`)
}

/**
 * Expand one dotted path in place: an id string at a step is replaced by the object it names (`load`), an array at a
 * step expands each element, and the rest of the path continues inside. A null or absent field stays as it is, as in
 * Stripe, except a Checkout Session's `line_items`, which Stripe leaves out until they are asked for (`lines`).
 * @param {unknown} node @param {string[]} steps @param {(id: string) => Promise<unknown>} load
 * @param {(session: string) => Promise<object>} lines
 */
async function expandPath(node, steps, load, lines) {
  const [head, ...rest] = steps
  if (head === undefined || !isObject(node)) return
  if (head === 'line_items' && node.object === 'checkout.session' && !(head in node))
    node[head] = await lines(String(node.id))
  if (!(head in node)) return
  if (typeof node[head] === 'string') node[head] = await load(node[head])
  if (rest.length === 0) return
  const value = node[head]
  for (const child of Array.isArray(value) ? value : [value]) await expandPath(child, rest, load, lines)
}

/** A Stripe error as the API answers it. @param {StripeError} error */
const errorResponse = error => vendorJson(error.status, error.body, 'application/json')

/** The request's params: the query for reads, the form body for writes. @param {import('../proxy.mjs').FixRequest} req */
async function requestParams(req) {
  if (req.method === 'GET' || req.method === 'DELETE') return decodeParams(req.url.search.slice(1))
  const body = (await req.body()).toString('utf8')
  const media = mediaType(req.headers.get('content-type'))
  if (body === '' || media === 'application/x-www-form-urlencoded') return decodeParams(body)
  throw new StripeError(
    400,
    `Invalid request: the Stripe API takes form-encoded bodies, not ${media}.`,
  )
}

/**
 * The origin a browser opens a hosted page on: the vendor host when the layer's HTTPS front serves it (the lab
 * resolves that name to the layer), else null.
 * @param {readonly string[]} fronted @param {string} host
 */
const vendorOrigin = (fronted, host) => (fronted.includes(host) ? `https://${host}` : null)

/**
 * @param {{ seed: Record<string, any>, tokens: unknown, env: Record<string, string | undefined>,
 *   log: (line: string) => void, fronted: readonly string[] }} ctx the `stripe` seed entry, the seed's top-level
 *   tokens, the layer's environment (webhook secrets named by `secret_env`), its log, and the vendor host names the
 *   layer's HTTPS front serves (transparent mode; none otherwise)
 * @returns {import('../proxy.mjs').Fix[]}
 */
export function fixes({ seed, tokens, env, log, fronted }) {
  const apiKeys = Array.isArray(seed.api_keys) ? seed.api_keys : []
  const seededKeys = [...apiKeys, ...seedTokenKeys(tokens)]
  const now = () => Math.floor(Date.now() / 1000)
  const baseUrl =
    typeof seed.baseUrl === 'string'
      ? seed.baseUrl.replace(/\/+$/, '')
      : `http://localhost:${seed.port}`
  const ledger = createLedger({
    now,
    checkoutTtl: CHECKOUT_DEFAULT_TTL_S,
    checkoutOrigin: vendorOrigin(fronted, 'checkout.stripe.com'),
  })
  const ids = createIdAliases(seed)
  for (const price of withPriceIds(seed).prices ?? []) {
    const r = price?.recurring
    if (!isObject(r)) continue
    const recurring = {
      interval: String(r.interval),
      interval_count: Number(r.interval_count ?? 1),
    }
    ledger.setPrice(price.id, {
      recurring,
      lookup_key: price.lookup_key ?? null,
      nickname: price.nickname ?? null,
    })
  }
  const webhooks = createWebhooks({
    seeded: seedEndpoints(seed.webhooks, env),
    now,
    log,
    outward: ids.outward,
    delivery: DELIVERY,
  })
  const subs = createSubscriptions(ledger)
  const { routes, portals } = billingRoutes({
    ledger,
    subs,
    webhooks,
    portalOrigin: vendorOrigin(fronted, 'billing.stripe.com') ?? baseUrl,
    now,
  })
  const pages = billingPages({ ledger, subs, portals, now })
  const flush = () => ledger.flush(e => webhooks.publish(e.type, e.object, e.previous, e.customer))

  /** Emulate on loopback, as the ledger reads and writes it, with a seeded key. @param {import('../proxy.mjs').FixRequest} req */
  function port(req) {
    const key = seededKeys[0]
    const call = (method, path, form = null) => {
      if (key === undefined)
        throw new Error('the stripe seed has no api_keys, so the layer cannot read Emulate')
      const headers = new Headers({ accept: 'application/json', authorization: `Bearer ${key}` })
      if (form !== null) headers.set('content-type', 'application/x-www-form-urlencoded')
      return req.emulate(path, {
        method,
        headers,
        body: form === null ? null : new URLSearchParams(form).toString(),
      })
    }
    const read = async path => {
      const res = await call('GET', path)
      if (res.status === 404) return null
      if (!res.ok) throw new Error(`Emulate answered ${res.status} to GET ${path.split('?')[0]}`)
      const obj = await res.json()
      ledger.decorate(obj)
      return obj
    }
    const write = async (path, form) => {
      const res = await call('POST', path, form)
      const obj = await res.json()
      if (!res.ok)
        throw new StripeError(
          res.status,
          obj?.error?.message ?? `Emulate answered ${res.status}`,
          obj?.error ?? {},
        )
      ledger.decorate(obj)
      return obj
    }
    const enc = encodeURIComponent
    return {
      customer: id => read(`/v1/customers/${enc(id)}`),
      async customers() {
        const all = []
        for (let after = ''; ;) {
          const page = await read(
            `/v1/customers?limit=100${after === '' ? '' : `&starting_after=${enc(after)}`}`,
          )
          all.push(...page.data)
          if (!page.has_more) return all
          after = page.data.at(-1).id
        }
      },
      price: id => read(`/v1/prices/${enc(id)}`),
      product: id => read(`/v1/products/${enc(id)}`),
      createProduct: fields => write('/v1/products', fields),
      createPrice: fields => write('/v1/prices', fields),
      createCustomer: fields => write('/v1/customers', fields),
      createPaymentIntent: fields => write('/v1/payment_intents', fields),
      confirmPaymentIntent: (id, pm) =>
        write(`/v1/payment_intents/${enc(id)}/confirm`, { payment_method: pm }),
      paymentIntent: id => read(`/v1/payment_intents/${enc(id)}`),
      session: id => read(`/v1/checkout/sessions/${enc(id)}`),
      async completeSession(id) {
        const res = await call('POST', `/checkout/${enc(id)}/complete`)
        await res.arrayBuffer()
        if (res.status >= 400)
          throw new Error(`Emulate answered ${res.status} completing checkout session ${id}`)
      },
      /** @param {string} pi */
      async charge(pi) {
        const page = await read(`/v1/charges?payment_intent=${enc(pi)}&limit=1`)
        return page?.data?.[0] ?? null
      },
      read,
    }
  }

  /** Any Stripe object by id, for `expand`: the layer's own (a copy), or Emulate's (with the ledger's fields). */
  const loader = io => async id => {
    /** @type {[string, (id: string) => unknown][]} */
    const own = [
      ['sub_sched_', subs.scheduleById],
      ['sub_', subs.byId],
      ['inpay_', i => ledger.payments.get(i) ?? null],
      ['in_', ledger.invoiceById],
      ['pm_', i => ledger.methods.get(i) ?? null],
      ['clock_', ledger.clockById],
      ['we_', webhooks.endpoint],
      ['evt_', webhooks.event],
    ]
    const mine = own.find(([prefix]) => id.startsWith(prefix))
    if (mine !== undefined) {
      const found = mine[1](id)
      if (found === null) throw noSuch('object', id)
      return structuredClone(found)
    }
    const cut = id.indexOf('_')
    const path = EMULATE_PATH.get(cut > 0 ? id.slice(0, cut) : id)
    if (path === undefined)
      throw new Error(
        `cannot expand ${id}: neither Emulate nor the layer serves Stripe ${id.slice(0, cut)}_ ids`,
      )
    const found = await io.read(`${path}${encodeURIComponent(id)}`)
    if (found === null) throw new Error(`cannot expand ${id}: Emulate answered 404`)
    return found
  }

  /** A Checkout Session's `line_items`, for `expand`: the first page. */
  const expandedLines = io => async session =>
    listPage(await sessionLines(ledger, io, session), {}, `/v1/checkout/sessions/${session}/line_items`)

  /** What each Emulate write the layer watches records and emits, once Emulate answered it. */
  const captured = new WeakMap()
  /** @type {WeakMap<import('../proxy.mjs').FixRequest, string[]>} the expand paths each request asked for */
  const expanding = new WeakMap()

  /** Answer a route the layer serves. @param {import('../proxy.mjs').FixRequest} req */
  async function serve(req, route, ids) {
    const io = port(req)
    try {
      await subs.advance(io, null, now())
      const params = await requestParams(req)
      const paths = list(params.expand, 'expand').map(p => String(p))
      delete params.expand
      checkPaths(paths)
      const answer = structuredClone(await route({ io, params, ids, path: req.url.pathname }))
      const load = loader(io)
      const lines = expandedLines(io)
      for (const path of paths) await expandPath(answer, path.split('.'), load, lines)
      return vendorJson(200, answer, 'application/json')
    } catch (error) {
      if (error instanceof StripeError) return errorResponse(error)
      throw error
    } finally {
      flush()
    }
  }

  /** A hosted page (Checkout, billing portal). @param {import('../proxy.mjs').FixRequest} req */
  async function servePage(req) {
    const io = port(req)
    const [, kind, id, action] = req.url.pathname.split('/')
    try {
      await subs.advance(io, null, now())
      const form = () => req.body().then(b => new URLSearchParams(b.toString('utf8')))
      if (kind === 'checkout' && req.method === 'GET' && action === undefined)
        return await pages.checkoutPage(io, id)
      if (kind === 'checkout' && req.method === 'POST' && action === 'complete')
        return await pages.completeCheckout(io, id, await form())
      return null
    } finally {
      flush()
    }
  }

  /** Portal pages live under `/p/session/<id>[/<action>]`. @param {import('../proxy.mjs').FixRequest} req */
  async function servePortal(req) {
    const [, , , id, action] = req.url.pathname.split('/')
    const io = port(req)
    try {
      await subs.advance(io, null, now())
      if (req.method === 'GET' && action === undefined) return pages.portalPage(id)
      if (req.method === 'POST' && (action === 'cancel' || action === 'resume'))
        return await pages.portalAction(
          io,
          id,
          action,
          new URLSearchParams((await req.body()).toString('utf8')),
        )
      return null
    } finally {
      flush()
    }
  }

  /** @param {import('../proxy.mjs').FixRequest} req */
  const rawForm = async req => new URLSearchParams((await req.body()).toString('utf8'))

  /** Capture what an Emulate write needs before it is forwarded. @param {import('../proxy.mjs').FixRequest} req */
  async function capture(req) {
    const path = req.url.pathname
    const parts = path.split('/')
    const io = port(req)
    if (req.method === 'POST' && path === '/v1/customers') {
      const params = await requestParams(req)
      const clock = str(params.test_clock, 'test_clock')
      if (clock !== null) ledger.clockById(clock, 'test_clock')
      const settings = isParams(params.invoice_settings) ? params.invoice_settings : {}
      // Resolve (and refuse a declined card) before Emulate creates the customer; attach once it exists.
      const usable = ref => {
        if (ref === null || ref === '') return null
        const pm = ledger.paymentMethod(ref, now())
        if (ledger.outcomes.get(pm.id) === 'declined') throw cardDeclined()
        if (pm.customer !== null)
          throw new StripeError(
            400,
            'This PaymentMethod was previously attached to another customer.',
          )
        return pm.id
      }
      const attach = usable(str(params.payment_method, 'payment_method'))
      const preferred = usable(
        str(settings.default_payment_method, 'invoice_settings[default_payment_method]'),
      )
      return { kind: 'customer_created', clock, attach, preferred }
    }
    if (
      parts.length === 4 &&
      parts[2] === 'customers' &&
      parts[3] !== 'search' &&
      (req.method === 'POST' || req.method === 'DELETE')
    ) {
      const before = await io.customer(decodeURIComponent(parts[3]))
      if (req.method === 'DELETE') return { kind: 'customer_deleted', before }
      const params = await requestParams(req)
      const settings = isParams(params.invoice_settings) ? params.invoice_settings : {}
      const ref = str(settings.default_payment_method, 'invoice_settings[default_payment_method]')
      if (before !== null && ref !== null && ref !== '') {
        const pm = ledger.methods.get(ref)
        if (pm === undefined || pm.customer !== before.id)
          throw new StripeError(
            400,
            `The customer does not have a payment method with the ID ${ref}.`,
            { param: 'invoice_settings[default_payment_method]' },
          )
      }
      return { kind: 'customer_updated', params, before }
    }
    if (req.method === 'POST' && path === '/v1/prices') {
      const params = await requestParams(req)
      return { kind: 'price_created', params, form: await subs.inline.priceForm(io, params, await rawForm(req)) }
    }
    if (req.method === 'POST' && path === '/v1/products') {
      const params = await requestParams(req)
      const data = params.default_price_data
      const rules = /** @type {const} */ ({ recurring: 'allowed', productData: 'allowed' })
      // The product does not exist yet: check the rest of its price now, and make it once Emulate named the product.
      const price = isParams(data)
        ? subs.inline.draft({ ...data, product: 'prod_new' }, 'default_price_data', rules)
        : null
      return { kind: 'product_created', extra: productExtra(params, ''), price }
    }
    if (req.method === 'POST' && path === '/v1/payment_intents')
      return { kind: 'created', type: 'payment_intent.created' }
    if (req.method === 'POST' && path === '/v1/checkout/sessions') {
      const params = await requestParams(req)
      const found = await subs.inline.checkoutLines(io, params)
      if (found.kind === 'emulate_answers') return null
      const { lines } = found
      const form = found.inline ? checkoutForm(await rawForm(req), lines) : null
      return { kind: 'session_created', params, lines, form }
    }
    if (req.method === 'POST' && parts[2] === 'payment_intents' && parts[4] === 'confirm')
      return { kind: 'intent_confirmed' }
    if (req.method === 'POST' && parts[2] === 'payment_intents' && parts[4] === 'cancel')
      return { kind: 'created', type: 'payment_intent.canceled' }
    if (req.method === 'POST' && parts[3] === 'sessions' && parts[5] === 'expire')
      return { kind: 'created', type: 'checkout.session.expired' }
    return null
  }

  /** Record an Emulate write and queue its event. @param {any} seen @param {Record<string, any>} obj */
  async function record(io, seen, obj) {
    const at = now()
    switch (seen.kind) {
      case 'customer_created': {
        ledger.customers.set(obj.id, { test_clock: seen.clock })
        for (const pm of [seen.attach, seen.preferred])
          if (pm !== null) ledger.attach(pm, obj.id, at)
        const preferred = seen.preferred ?? seen.attach
        if (preferred !== null) ledger.customers.set(obj.id, { default_payment_method: preferred })
        ledger.decorate(obj)
        return ledger.emit('customer.created', obj)
      }
      case 'customer_updated': {
        const settings = isParams(seen.params.invoice_settings) ? seen.params.invoice_settings : {}
        const ref = str(settings.default_payment_method, 'invoice_settings[default_payment_method]')
        if (ref !== null)
          ledger.customers.set(obj.id, { default_payment_method: ref === '' ? null : ref })
        ledger.decorate(obj)
        return ledger.emit(
          'customer.updated',
          obj,
          seen.before === null ? null : changedFields(seen.before, obj),
        )
      }
      case 'customer_deleted':
        return seen.before === null ? undefined : ledger.emit('customer.deleted', seen.before)
      case 'price_created': {
        const r = seen.params.recurring
        ledger.setPrice(obj.id, {
          recurring: isParams(r)
            ? {
                interval: str(r.interval, 'recurring[interval]') ?? 'month',
                interval_count: int(r.interval_count, 'recurring[interval_count]') ?? 1,
              }
            : null,
          lookup_key: str(seen.params.lookup_key, 'lookup_key'),
          nickname: str(seen.params.nickname, 'nickname'),
          unit_amount_decimal: obj.unit_amount === null ? str(seen.params.unit_amount_decimal, 'unit_amount_decimal') : null,
          tax_behavior: str(seen.params.tax_behavior, 'tax_behavior') ?? 'unspecified',
        })
        ledger.decorate(obj)
        return ledger.emit('price.created', obj)
      }
      case 'product_created': {
        ledger.products.set(obj.id, seen.extra)
        const { price } = seen
        const made =
          price === null
            ? null
            : await subs.inline.make(io, { ...price, product: { kind: 'existing', id: obj.id } }, true)
        ledger.products.set(obj.id, { ...seen.extra, default_price: made?.id ?? null })
        ledger.decorate(obj)
        return ledger.emit('product.created', obj)
      }
      case 'session_created': {
        const p = seen.params
        const total = seen.lines.reduce((sum, li) => sum + lineAmount(li.price, li.quantity), 0)
        const currency = seen.lines[0]?.price.currency ?? null
        ledger.sessions.set(obj.id, {
          mode: String(p.mode),
          line_items: seen.lines.map(li => ({ ...li, price: li.price.id })),
          subscription_data: isParams(p.subscription_data) ? p.subscription_data : {},
          allow_promotion_codes: bool(p.allow_promotion_codes, 'allow_promotion_codes'),
          client_reference_id: str(p.client_reference_id, 'client_reference_id'),
          customer_email: str(p.customer_email, 'customer_email'),
          currency,
          amount_subtotal: total,
          amount_total: total,
          customer: null,
          subscription: null,
          invoice: null,
          payment_intent: null,
          payment_status: null,
          status: null,
          customer_details: null,
        })
        return undefined
      }
      case 'intent_confirmed': {
        ledger.decorate(obj)
        ledger.emit('payment_intent.succeeded', obj)
        const charge = await io.charge(obj.id)
        return charge === null ? undefined : ledger.emit('charge.succeeded', charge)
      }
      case 'created':
        ledger.decorate(obj)
        return ledger.emit(seen.type, obj)
      default:
        throw new Error(`unknown captured write ${JSON.stringify(seen.kind)}`)
    }
  }

  return withStripeIds(ids, [
    credentialGate({
      id: 'stripe-credential-gate',
      probe: 'auth: made-up secret key refused',
      seeded: seededKeys,
      clientAuth: () => false,
      presented: req =>
        authorizationCredential(req.headers.get('authorization'), ['bearer'], ({ user }) => [user]),
      verify: noSelfProvingCredentials,
      issuer: () => null,
      // Stripe's answer to an unknown key. Stripe echoes a masked key in the message; the layer echoes none of it.
      refusal: () =>
        vendorJson(
          401,
          { error: { message: 'Invalid API Key provided.', type: 'invalid_request_error' } },
          'application/json',
          { 'www-authenticate': 'Basic realm="Stripe"' },
        ),
    }),
    {
      id: 'stripe-billing',
      probe: 'subscriptions.create',
      appliesTo: () => true,
      kept: {
        save: () => ({ ledger: ledger.save(), subs: subs.save(), webhooks: webhooks.save(), portals }),
        load(saved) {
          ledger.load(saved.ledger)
          subs.load(saved.subs)
          webhooks.load(saved.webhooks)
          replaceEntries(portals, saved.portals)
        },
        start: webhooks.start,
      },
      async onRequest(req) {
        const path = req.url.pathname
        if (path.startsWith('/checkout/') || path.startsWith('/p/session/')) {
          const response = path.startsWith('/p/') ? await servePortal(req) : await servePage(req)
          return response === null
            ? { kind: 'forward' }
            : { kind: 'respond', response, note: 'served-billing-page' }
        }
        if (!path.startsWith('/v1/') && !path.startsWith('/kovo/')) return { kind: 'forward' }
        const hit = matchRoute(routes, req.method, path)
        if (hit !== null) {
          // The credential gate checked any key the request carries; a request with none is refused as Stripe does.
          if (req.headers.get('authorization') === null)
            return {
              kind: 'respond',
              response: errorResponse(new StripeError(401, MISSING_KEY)),
              note: 'refused-missing-key',
            }
          return {
            kind: 'respond',
            response: await serve(req, hit.route, hit.ids),
            note: 'served-billing-route',
          }
        }
        try {
          await subs.advance(port(req), null, now())
          const seen = await capture(req)
          if (seen !== null) captured.set(req, seen)
          if (!seen?.form) return { kind: 'forward' }
          const headers = new Headers(req.headers)
          headers.delete('content-length')
          const body = Buffer.from(seen.form.toString())
          return { kind: 'rewrite', url: req.url, headers, body, note: 'made-inline-prices' }
        } catch (error) {
          if (error instanceof StripeError)
            return {
              kind: 'respond',
              response: errorResponse(error),
              note: 'refused-billing-param',
            }
          throw error
        } finally {
          flush()
        }
      },
      async onResponse(res, req) {
        const seen = captured.get(req)
        if (seen === undefined) return { kind: 'pass' }
        const answer = await successJson(res)
        if (!isObject(answer)) return { kind: 'pass' }
        try {
          await record(port(req), seen, structuredClone(answer))
        } finally {
          flush()
        }
        return { kind: 'pass' }
      },
    },
    {
      id: 'stripe-object-shape',
      probe: 'checkout.sessions.create (subscription mode)',
      appliesTo: req => req.url.pathname.startsWith('/v1/'),
      async onResponse(res) {
        const answer = await successJson(res)
        if (!isObject(answer) || !ledger.decorate(answer)) return { kind: 'pass' }
        return replaceJson(res, answer, 'filled-stripe-fields')
      },
    },
    {
      id: 'stripe-expand',
      probe: 'expand[] on retrieve (prices.retrieve expand product)',
      appliesTo: req => req.url.pathname.startsWith('/v1/'),
      async onRequest(req) {
        const query = splitExpand(req.url.searchParams)
        const form =
          mediaType(req.headers.get('content-type')) === 'application/x-www-form-urlencoded'
        const body = form
          ? splitExpand(new URLSearchParams((await req.body()).toString('utf8')))
          : null
        const paths = [...query.paths, ...(body?.paths ?? [])]
        if (paths.length === 0) return { kind: 'forward' }
        checkPaths(paths)
        expanding.set(req, paths)
        const url = new URL(req.url)
        url.search = query.rest.toString()
        const headers = new Headers(req.headers)
        headers.delete('content-length')
        const out = body === null ? await req.body() : Buffer.from(body.rest.toString())
        return { kind: 'rewrite', url, headers, body: out, note: 'took-expand-params' }
      },
      async onResponse(res, req) {
        const paths = expanding.get(req)
        if (paths === undefined) return { kind: 'pass' }
        const answer = await successJson(res)
        if (!isObject(answer)) return { kind: 'pass' }
        const load = loader(port(req))
        /** @type {Map<string, Promise<unknown>>} */
        const loaded = new Map()
        const once = id => {
          if (!loaded.has(id)) loaded.set(id, load(id))
          return loaded.get(id)
        }
        const lines = expandedLines(port(req))
        for (const path of paths) await expandPath(answer, path.split('.'), once, lines)
        return replaceJson(res, answer, 'inlined-expanded-objects')
      },
    },
  ])
}
