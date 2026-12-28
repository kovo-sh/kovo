// A loopback stand-in for Emulate 0.15.0's Stripe service, for tests of the Kovo compatibility layer's Stripe fake:
// the routes and answer shapes Emulate has (customers, products, prices, payment intents, charges, checkout sessions
// and the hosted checkout's complete action), kept in memory, form-encoded bodies, `limit` / `starting_after` lists,
// and Emulate's strict key check. It fakes nothing Emulate lacks: everything Billing comes from the layer.
import http from 'node:http'
import { randomBytes } from 'node:crypto'

/**
 * An id as Emulate 0.15.0 mints one (`<prefix>_` + 12 random bytes as base64url, 16 characters), always with a `-` in
 * it, so every test meets the shape the layer has to translate (`cus_m5mErUkv-u4-UqMs`).
 */
const id = prefix => {
  const random = randomBytes(12).toString('base64url')
  return `${prefix}_${random.slice(0, 7)}-${random.slice(8)}`
}
const nowS = () => Math.floor(Date.now() / 1000)

/** Emulate's own form decoding of the fields its routes read (flat keys, `metadata[...]`, `line_items[N][...]`). */
function decode(text) {
  const out = {}
  for (const [key, value] of new URLSearchParams(text)) {
    const parts = key.replaceAll(']', '').split('[')
    let node = out
    for (let i = 0; i < parts.length - 1; i++) {
      const next = parts[i + 1]
      node[parts[i]] ??= /^\d+$/.test(next) ? [] : {}
      node = node[parts[i]]
    }
    const last = parts.at(-1)
    node[last] = ['amount', 'unit_amount', 'quantity'].includes(last) ? Number(value) : value
  }
  return out
}

/**
 * Start the stand-in. `seed` is the `stripe` seed Emulate reads (`api_keys`, `customers`, `products`, `prices`).
 * @param {Record<string, any>} seed
 */
export async function fakeEmulateStripe(seed) {
  const customers = new Map()
  const products = new Map()
  const prices = new Map()
  const intents = new Map()
  const charges = new Map()
  const sessions = new Map()
  const requests = []
  let seq = 0
  const add = (map, obj) => map.set(obj.id, { ...obj, _seq: seq++ })
  const view = obj => {
    const { _seq, ...rest } = obj
    return rest
  }
  for (const c of seed.customers ?? [])
    add(customers, {
      id: c.id ?? id('cus'),
      object: 'customer',
      email: c.email ?? null,
      name: c.name ?? null,
      description: null,
      metadata: {},
      created: nowS(),
      livemode: false,
    })
  for (const p of seed.products ?? []) {
    const product = {
      id: p.id ?? id('prod'),
      object: 'product',
      name: p.name,
      description: null,
      active: true,
      metadata: {},
      created: nowS(),
      livemode: false,
    }
    add(products, product)
    for (const pr of (seed.prices ?? []).filter(x => x.product_name === p.name))
      add(prices, {
        id: pr.id ?? id('price'),
        object: 'price',
        product: product.id,
        currency: pr.currency,
        unit_amount: pr.unit_amount,
        type: 'one_time',
        active: true,
        metadata: {},
        created: nowS(),
        livemode: false,
      })
  }
  const list = (map, url, q, keep = () => true) => {
    let items = [...map.values()].filter(keep).sort((a, b) => b._seq - a._seq)
    const after = q.get('starting_after')
    if (after) items = items.slice(items.findIndex(x => x.id === after) + 1)
    const limit = Number(q.get('limit') ?? 10)
    return {
      object: 'list',
      url,
      has_more: items.length > limit,
      data: items.slice(0, limit).map(view),
    }
  }
  const sessionView = s => ({
    ...view(s),
    url: s.status === 'open' ? `${seed.baseUrl}/checkout/${s.id}` : null,
    line_items: undefined,
  })

  const server = http.createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    const text = Buffer.concat(chunks).toString('utf8')
    const url = new URL(req.url, 'http://x')
    requests.push({
      method: req.method,
      path: url.pathname,
      query: url.search,
      body: text,
      authorization: req.headers.authorization ?? null,
    })
    const send = (status, body) => {
      res.writeHead(status, { 'content-type': 'application/json; charset=UTF-8' })
      res.end(JSON.stringify(body))
    }
    const missing = what =>
      send(404, {
        error: {
          type: 'invalid_request_error',
          message: `No such ${what}`,
          code: 'resource_missing',
        },
      })
    if (url.pathname.startsWith('/v1/')) {
      const key = (req.headers.authorization ?? '').replace(/^Bearer /, '')
      if (!(seed.api_keys ?? []).includes(key))
        return send(401, {
          error: { type: 'invalid_request_error', message: 'Invalid API Key provided' },
        })
    }
    const body = decode(text)
    // `/v1/checkout/sessions` is one resource path with three segments; every other resource has two.
    const base = url.pathname.startsWith('/v1/checkout/') ? 4 : 3
    const parts = url.pathname.split('/')
    if (base === 4) parts.splice(2, 2, 'checkout/sessions')
    const route = `${req.method} ${parts.slice(0, 3).join('/')}${parts.length > 3 ? '/:id' : ''}${parts
      .slice(4)
      .map(p => `/${p}`)
      .join('')}`
    switch (route) {
      case 'POST /v1/customers': {
        const c = {
          id: id('cus'),
          object: 'customer',
          email: body.email ?? null,
          name: body.name ?? null,
          description: null,
          metadata: body.metadata ?? {},
          created: nowS(),
          livemode: false,
        }
        add(customers, c)
        return send(200, c)
      }
      case 'GET /v1/customers':
        return send(
          200,
          list(
            customers,
            '/v1/customers',
            url.searchParams,
            c => !url.searchParams.get('email') || c.email === url.searchParams.get('email'),
          ),
        )
      case 'GET /v1/customers/:id':
        return customers.has(parts[3])
          ? send(200, view(customers.get(parts[3])))
          : missing('customer')
      case 'POST /v1/customers/:id': {
        const c = customers.get(parts[3])
        if (!c) return missing('customer')
        for (const k of ['email', 'name', 'description', 'metadata'])
          if (body[k] !== undefined) c[k] = body[k]
        return send(200, view(c))
      }
      case 'DELETE /v1/customers/:id':
        if (!customers.delete(parts[3])) return missing('customer')
        return send(200, { id: parts[3], object: 'customer', deleted: true })
      case 'POST /v1/products': {
        const p = {
          id: id('prod'),
          object: 'product',
          name: body.name,
          description: body.description ?? null,
          active: true,
          metadata: body.metadata ?? {},
          created: nowS(),
          livemode: false,
        }
        add(products, p)
        return send(200, p)
      }
      case 'GET /v1/products/:id':
        return products.has(parts[3]) ? send(200, view(products.get(parts[3]))) : missing('product')
      case 'POST /v1/prices': {
        if (!body.currency || !body.product)
          return send(400, {
            error: {
              type: 'invalid_request_error',
              message: 'Missing required param: currency and product are required.',
              param: 'currency',
            },
          })
        const p = {
          id: id('price'),
          object: 'price',
          product: body.product,
          currency: body.currency,
          unit_amount: body.unit_amount ?? null,
          type: body.recurring ? 'recurring' : 'one_time',
          active: body.active ?? true,
          metadata: body.metadata ?? {},
          created: nowS(),
          livemode: false,
        }
        add(prices, p)
        return send(200, p)
      }
      case 'GET /v1/prices':
        return send(200, list(prices, '/v1/prices', url.searchParams))
      case 'GET /v1/prices/:id':
        return prices.has(parts[3]) ? send(200, view(prices.get(parts[3]))) : missing('price')
      case 'POST /v1/payment_intents': {
        const pi = {
          id: id('pi'),
          object: 'payment_intent',
          amount: body.amount,
          currency: body.currency,
          status: body.payment_method ? 'requires_confirmation' : 'requires_payment_method',
          customer: body.customer ?? null,
          description: body.description ?? null,
          payment_method: body.payment_method ?? null,
          metadata: {},
          created: nowS(),
          livemode: false,
        }
        add(intents, pi)
        return send(200, pi)
      }
      case 'GET /v1/payment_intents/:id':
        return intents.has(parts[3])
          ? send(200, view(intents.get(parts[3])))
          : missing('payment_intent')
      case 'POST /v1/payment_intents/:id/confirm': {
        const pi = intents.get(parts[3])
        if (!pi) return missing('payment_intent')
        Object.assign(pi, {
          status: 'succeeded',
          payment_method: body.payment_method ?? pi.payment_method,
        })
        add(charges, {
          id: id('ch'),
          object: 'charge',
          amount: pi.amount,
          currency: pi.currency,
          status: 'succeeded',
          customer: pi.customer,
          payment_intent: pi.id,
          created: nowS(),
          livemode: false,
        })
        return send(200, view(pi))
      }
      case 'GET /v1/charges':
        return send(
          200,
          list(
            charges,
            '/v1/charges',
            url.searchParams,
            c => c.payment_intent === url.searchParams.get('payment_intent'),
          ),
        )
      case 'POST /v1/checkout/sessions': {
        const refuse = (message, param) =>
          send(400, { error: { type: 'invalid_request_error', message, param } })
        for (const [i, li] of (body.line_items ?? []).entries()) {
          const at = `line_items[${i}]`
          if (typeof li?.price !== 'string')
            return refuse(`Missing required param: ${at}[price].`, `${at}[price]`)
          if (!prices.has(li.price)) return refuse(`No such price: '${li.price}'`, `${at}[price]`)
          if (!(li.quantity >= 1))
            return refuse(
              `Invalid ${at}[quantity]: must be a positive integer.`,
              `${at}[quantity]`,
            )
        }
        const s = {
          id: id('cs'),
          object: 'checkout.session',
          mode: body.mode,
          status: 'open',
          payment_status: 'unpaid',
          customer: body.customer ?? null,
          success_url: body.success_url ?? null,
          cancel_url: body.cancel_url ?? null,
          metadata: body.metadata ?? {},
          created: nowS(),
          livemode: false,
        }
        add(sessions, s)
        return send(200, sessionView(s))
      }
      case 'GET /v1/checkout/sessions/:id':
        return sessions.has(parts[3])
          ? send(200, sessionView(sessions.get(parts[3])))
          : missing('checkout session')
      default:
        break
    }
    if (req.method === 'POST' && parts[1] === 'checkout' && parts[3] === 'complete') {
      const s = sessions.get(parts[2])
      if (!s || s.status !== 'open') {
        res.writeHead(302, { location: `/checkout/${parts[2]}` })
        return res.end()
      }
      Object.assign(s, { status: 'complete', payment_status: 'paid' })
      res.writeHead(302, { location: s.success_url ?? '/' })
      return res.end()
    }
    return send(404, {
      error: {
        type: 'invalid_request_error',
        message: `Unrecognized request URL (${req.method}: ${url.pathname})`,
      },
    })
  })
  await new Promise(r => server.listen(0, '127.0.0.1', r))
  return {
    port: server.address().port,
    requests,
    close: () =>
      new Promise(r => {
        server.close(r)
        server.closeAllConnections()
      }),
  }
}
