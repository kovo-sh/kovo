// A lab for tests of the Kovo compatibility layer's fake Stripe: the real proxy and the real `services/stripe.mjs`
// fixes in front of a loopback stand-in for Emulate's Stripe (`fake-emulate-stripe.mjs`), a loopback webhook receiver
// that checks every delivery's Stripe signature the way `stripe.webhooks.constructEvent` does, and a stripe-node-like
// client (form-encoded bodies). No Docker, real Emulate, real Stripe or network.
import assert from 'node:assert/strict'
import { createHmac, timingSafeEqual } from 'node:crypto'
import http from 'node:http'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { fakeEmulateStripe } from './fake-emulate-stripe.mjs'

const LAYER_DIR = resolve(
  import.meta.dirname,
  '..',
  '..',
  'packages',
  'cli',
  'assets',
  'emulate-compat',
)
const { createProxy } = await import(pathToFileURL(join(LAYER_DIR, 'proxy.mjs')).href)
export const { emulateSeeds, loadFixes } = await import(
  pathToFileURL(join(LAYER_DIR, 'layer.mjs')).href
)

export const KEY = 'sk_test_billing_seeded'
export const SECRET = 'whsec_billing_lab_secret'
export const DAY = 86_400

/** Verify a delivery as stripe-node's `constructEvent` does (v1 HMAC over `<t>.<body>`, 300 s tolerance). */
function constructEvent(body, header, secret) {
  const parts = Object.fromEntries(header.split(',').map(kv => kv.split('=')))
  const want = createHmac('sha256', secret).update(`${parts.t}.${body}`).digest()
  const got = Buffer.from(parts.v1 ?? '', 'hex')
  if (got.length !== want.length || !timingSafeEqual(got, want))
    throw new Error('No signatures found matching the expected signature for payload')
  if (Math.abs(Date.now() / 1000 - Number(parts.t)) > 300)
    throw new Error('Timestamp outside the tolerance zone')
  return JSON.parse(body)
}

/** Form-encode params the way stripe-node does (`items[0][price]`, `metadata[k]`, `expand[0]`). */
export function form(params, prefix = '', out = new URLSearchParams()) {
  for (const [key, value] of Object.entries(params)) {
    const name = prefix === '' ? key : `${prefix}[${key}]`
    if (value === null) out.append(name, '')
    else if (Array.isArray(value))
      value.forEach((v, i) =>
        typeof v === 'object'
          ? form(v, `${name}[${i}]`, out)
          : out.append(`${name}[${i}]`, String(v)),
      )
    else if (typeof value === 'object') form(value, name, out)
    else out.append(name, String(value))
  }
  return out
}

/**
 * The layer's Stripe proxy in front of the stand-in, a webhook receiver, and a stripe-node-like client.
 * `fronted`: the vendor hosts the layer's HTTPS front serves (transparent mode). `answer`: the status the receiver
 * answers each delivery with (default 200); `attempts` records every delivery, verified or not, as `{ type, id,
 * status }` in arrival order, while `events` keeps only the ones the receiver accepted.
 * @param {import('node:test').TestContext} t
 * @param {{ prices?: object[], customers?: object[], fronted?: string[],
 *   answer?: (event: Record<string, any>) => number }} [opts]
 */
export async function lab(
  t,
  {
    prices = [],
    customers = [
      { email: 'a@example.com', name: 'Customer A' },
      { email: 'b@example.com', name: 'Customer B' },
    ],
    fronted = [],
    answer = () => 200,
  } = {},
) {
  const events = []
  const attempts = []
  const receiver = http.createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    const event = constructEvent(
      Buffer.concat(chunks).toString('utf8'),
      req.headers['stripe-signature'],
      SECRET,
    )
    const status = answer(event)
    attempts.push({ type: event.type, id: event.id, status })
    if (status >= 200 && status < 300) events.push(event)
    res.writeHead(status).end('{}')
  })
  await new Promise(r => receiver.listen(0, '127.0.0.1', r))
  t.after(async () => {
    await new Promise(r => receiver.close(r))
    receiver.closeAllConnections()
  })
  const seed = {
    stripe: {
      port: 4009,
      baseUrl: 'http://emulate:4009',
      strict_scopes: true,
      api_keys: [KEY],
      customers,
      products: [{ name: 'Pro Plan' }, { name: 'Lifetime' }],
      prices: [
        {
          product_name: 'Pro Plan',
          currency: 'usd',
          unit_amount: 2000,
          recurring: { interval: 'month' },
        },
        { product_name: 'Lifetime', currency: 'usd', unit_amount: 9900 },
        ...prices,
      ],
      webhooks: [
        {
          url: `http://127.0.0.1:${receiver.address().port}/stripe`,
          secret_env: 'STRIPE_WEBHOOK_SECRET',
        },
      ],
    },
  }
  const emulate = await fakeEmulateStripe((await emulateSeeds(['stripe'], seed)).get('stripe'))
  t.after(() => emulate.close())
  const logs = []
  const fixes = (
    await loadFixes(['stripe'], seed, {
      env: { STRIPE_WEBHOOK_SECRET: SECRET },
      log: l => logs.push(l),
      fronted,
    })
  ).get('stripe')
  const proxy = createProxy({
    service: 'stripe',
    upstreamPort: emulate.port,
    fixes,
    log: l => logs.push(l),
  })
  await new Promise(r => proxy.listen(0, '127.0.0.1', r))
  const origin = `http://127.0.0.1:${proxy.address().port}`
  t.after(async () => {
    await new Promise(r => proxy.close(r))
    proxy.closeAllConnections()
  })
  /** One API call: `[status, json]`. */
  const api = async (method, path, params = {}, key = KEY) => {
    const query = method === 'GET' || method === 'DELETE' ? form(params).toString() : ''
    const res = await fetch(`${origin}${path}${query ? `?${query}` : ''}`, {
      method,
      headers: {
        ...(key === null ? {} : { authorization: `Bearer ${key}` }),
        ...(query ? {} : { 'content-type': 'application/x-www-form-urlencoded' }),
      },
      body: method === 'GET' || method === 'DELETE' ? undefined : form(params).toString(),
    })
    return [res.status, await res.json()]
  }
  const ok = async (method, path, params) => {
    const [status, body] = await api(method, path, params)
    assert.equal(status, 200, `${method} ${path}: ${JSON.stringify(body)}`)
    return body
  }
  const page = (path, init = {}) => fetch(`${origin}${path}`, { redirect: 'manual', ...init })
  /** Wait until the receiver has every event of `types` (deliveries are asynchronous). */
  const delivered = async (...types) => {
    for (let i = 0; i < 200; i++) {
      if (types.every(type => events.some(e => e.type === type))) return events
      await new Promise(r => setTimeout(r, 10))
    }
    assert.fail(
      `no ${types.filter(type => !events.some(e => e.type === type)).join(', ')} delivered; got ${events.map(e => e.type).join(', ')}`,
    )
  }
  const prices_ = (await ok('GET', '/v1/prices', { limit: 10 })).data
  const monthly = prices_.find(p => p.unit_amount === 2000)
  const once = prices_.find(p => p.unit_amount === 9900)
  const someCustomer = (await ok('GET', '/v1/customers', { limit: 1 })).data[0]
  return {
    origin,
    api,
    ok,
    page,
    events,
    attempts,
    delivered,
    logs,
    emulate,
    monthly,
    once,
    customer: someCustomer,
  }
}
