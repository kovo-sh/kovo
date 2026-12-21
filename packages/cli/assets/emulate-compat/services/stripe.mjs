// Stripe API (`stripe` for Node). Stripe takes the secret key as a Bearer token, or as the Basic user name (curl -u).
// Emulate reads `expand[]` only from the query and only on a few routes, while the SDK sends `expand[0]=...` in the
// query (reads) or the form body (writes): the layer strips every `expand` and inlines the objects itself, read from
// Emulate by id. Emulate's checkout session lacks fields Stripe always returns; the layer fills them.
import {
  authorizationCredential,
  credentialGate,
  noSelfProvingCredentials,
  seedTokenKeys,
  vendorJson,
} from '../credential-gate.mjs'
import { isObject, mediaType, replaceJson, successJson } from '../fix-json.mjs'

export const service = 'stripe'

/**
 * What a lab's `.kovo/lab.json` `vendors.stripe.uses` can list, and whether each feature works through this layer
 * (`docs/emulate-compat.md`, "With Kovo layer"). `kovo lab boot` fakes Stripe without asking when every listed feature
 * works; `other` is any call this list does not name. `testKey`: the variable and documented prefixes of a test key.
 */
export const vendor = {
  label: 'Stripe',
  // API host names the app's SDK calls: with `use: 'fake'` the lab routes them to this fake over HTTPS (transparent
  // mode); with `use: 'test'` the egress gate lets them out to the real vendor.
  hosts: ['api.stripe.com'],
  testKey: { env: 'STRIPE_SECRET_KEY', prefixes: ['sk_test_', 'rk_test_'] },
  features: [
    { id: 'customers', fake: 'works' },
    { id: 'payment_intents', fake: 'works' },
    { id: 'checkout_sessions', fake: 'works' },
    { id: 'one_time_prices', fake: 'works' },
    { id: 'expand', fake: 'works' },
    { id: 'customer_search', fake: 'lacks', gap: 'no GET /v1/customers/search' },
    { id: 'recurring_prices', fake: 'lacks', gap: 'prices lose their recurring interval' },
    { id: 'subscriptions', fake: 'lacks', gap: 'no /v1/subscriptions' },
    { id: 'billing_portal', fake: 'lacks', gap: 'no POST /v1/billing_portal/sessions' },
    { id: 'invoices', fake: 'lacks', gap: 'no GET /v1/invoices' },
    { id: 'webhooks', fake: 'lacks', gap: 'no webhook endpoints; events fail stripe.webhooks.constructEvent' },
    { id: 'test_clocks', fake: 'lacks', gap: 'no /v1/test_helpers/test_clocks' },
    { id: 'other', fake: 'lacks', gap: 'not checked against the fake' },
  ],
}

/**
 * Stripe ids name their resource in the prefix (`cus_...`); the retrieve path for each one Emulate serves.
 * @type {ReadonlyMap<string, string>}
 */
const RETRIEVE_PATH = new Map([
  ['cus', '/v1/customers/'],
  ['prod', '/v1/products/'],
  ['price', '/v1/prices/'],
  ['pi', '/v1/payment_intents/'],
  ['ch', '/v1/charges/'],
  ['cs', '/v1/checkout/sessions/'],
])
/** Seconds a Checkout Session stays open when the request sets no `expires_at` (Stripe's default: 24 hours). */
const CHECKOUT_DEFAULT_TTL_S = 24 * 60 * 60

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

/**
 * Expand one dotted path in place: an id string at a step is replaced by the object it names (`load`), an array at a
 * step expands each element, and the rest of the path continues inside. A null or absent field stays as it is, as in
 * Stripe.
 * @param {unknown} node @param {string[]} steps @param {(id: string) => Promise<unknown>} load
 */
async function expandPath(node, steps, load) {
  const [head, ...rest] = steps
  if (head === undefined || !isObject(node) || !(head in node)) return
  if (typeof node[head] === 'string') node[head] = await load(node[head])
  if (rest.length === 0) return
  const value = node[head]
  for (const child of Array.isArray(value) ? value : [value]) await expandPath(child, rest, load)
}

/**
 * Stripe fields Emulate's `checkout.session` omits, with the value Stripe returns when the request did not set them.
 * @param {Record<string, unknown>} session
 */
function checkoutSessionDefaults(session) {
  if (typeof session.created !== 'number') throw new Error('the checkout session has no created time')
  return {
    automatic_tax: { enabled: false, liability: null, provider: null, status: null },
    custom_fields: [],
    custom_text: { after_submit: null, shipping_address: null, submit: null, terms_of_service_acceptance: null },
    expires_at: session.created + CHECKOUT_DEFAULT_TTL_S,
    payment_method_types: ['card'],
    shipping_options: [],
  }
}

/**
 * @param {{ seed: Record<string, any>, tokens: unknown }} ctx the `stripe` seed entry and the seed's top-level tokens
 * @returns {import('../proxy.mjs').Fix[]}
 */
export function fixes({ seed, tokens }) {
  const apiKeys = Array.isArray(seed.api_keys) ? seed.api_keys : []
  /** @type {WeakMap<import('../proxy.mjs').FixRequest, string[]>} the expand paths each request asked for */
  const expanding = new WeakMap()
  return [
    credentialGate({
      id: 'stripe-credential-gate',
      probe: 'auth: made-up secret key refused',
      seeded: [...apiKeys, ...seedTokenKeys(tokens)],
      clientAuth: () => false,
      presented: req => authorizationCredential(req.headers.get('authorization'), ['bearer'], ({ user }) => [user]),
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
      id: 'stripe-expand',
      probe: 'expand[] on retrieve (prices.retrieve expand product)',
      appliesTo: req => req.url.pathname.startsWith('/v1/'),
      async onRequest(req) {
        const query = splitExpand(req.url.searchParams)
        const form = mediaType(req.headers.get('content-type')) === 'application/x-www-form-urlencoded'
        const body = form ? splitExpand(new URLSearchParams((await req.body()).toString('utf8'))) : null
        const paths = [...query.paths, ...(body?.paths ?? [])]
        if (paths.length === 0) return { kind: 'forward' }
        if (paths.some(path => path === '' || path.split('.').includes('')))
          throw new Error(`expand path ${JSON.stringify(paths.find(p => p === '' || p.split('.').includes('')))} is empty`)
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
        const authorization = req.headers.get('authorization')
        /** @type {Map<string, Promise<unknown>>} */
        const loaded = new Map()
        const load = id => {
          const cut = id.indexOf('_')
          const prefix = cut > 0 ? id.slice(0, cut) : id
          const path = RETRIEVE_PATH.get(prefix)
          if (path === undefined) throw new Error(`cannot expand ${id}: Emulate serves no Stripe resource for ${prefix}_ ids`)
          if (!loaded.has(id))
            loaded.set(
              id,
              (async () => {
                const headers = new Headers({ accept: 'application/json' })
                if (authorization !== null) headers.set('authorization', authorization)
                const linked = await req.emulate(`${path}${encodeURIComponent(id)}`, { method: 'GET', headers })
                if (!linked.ok) throw new Error(`cannot expand ${id}: Emulate answered ${linked.status}`)
                return linked.json()
              })(),
            )
          return loaded.get(id)
        }
        for (const path of paths) await expandPath(answer, path.split('.'), load)
        return replaceJson(res, answer, 'inlined-expanded-objects')
      },
    },
    {
      id: 'stripe-checkout-session-shape',
      probe: 'checkout.sessions.create (subscription mode)',
      appliesTo: req => req.url.pathname === '/v1/checkout/sessions' || req.url.pathname.startsWith('/v1/checkout/sessions/'),
      async onResponse(res) {
        const answer = await successJson(res)
        if (!isObject(answer)) return { kind: 'pass' }
        const sessions = answer.object === 'list' && Array.isArray(answer.data) ? answer.data : [answer]
        let filled = false
        for (const session of sessions) {
          if (!isObject(session) || session.object !== 'checkout.session') continue
          for (const [key, value] of Object.entries(checkoutSessionDefaults(session))) {
            if (key in session) continue
            session[key] = value
            filled = true
          }
        }
        return filled ? replaceJson(res, answer, 'filled-checkout-session-fields') : { kind: 'pass' }
      },
    },
  ]
}
