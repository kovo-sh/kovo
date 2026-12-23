/**
 * Kovo compatibility layer translation fixes (`packages/cli/assets/emulate-compat/services/`): each fix that closes a
 * row of docs/emulate-compat.md, driven through the real proxy against a fake upstream HTTP server standing in for
 * Emulate (no real Emulate, Docker or network). Also covers the proxy seams the fixes need: response fixes chain, a
 * rewrite may change the request target (path and query only), and a fix's sub-request reaches only Emulate.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const LAYER_DIR = resolve(import.meta.dirname, '..', 'packages', 'cli', 'assets', 'emulate-compat')
const { createProxy } = await import(pathToFileURL(join(LAYER_DIR, 'proxy.mjs')).href)
const { loadFixes } = await import(pathToFileURL(join(LAYER_DIR, 'layer.mjs')).href)

const SEED = {
  tokens: {
    sk_test_clerk_seeded: { login: 'alice', scopes: [] },
    ghp_seeded000: { login: 'alice', scopes: [] },
  },
  clerk: { port: 4011 },
  github: { port: 4001, strict_scopes: true, apps: [] },
  stripe: { port: 4009, strict_scopes: true, api_keys: ['sk_test_stripe_seeded'] },
}
const CLERK_AUTH = { authorization: 'Bearer sk_test_clerk_seeded' }
const GITHUB_AUTH = { authorization: 'Bearer ghp_seeded000' }
const STRIPE_AUTH = { authorization: 'Bearer sk_test_stripe_seeded' }
/** Emulate's (Hono's) JSON Content-Type. */
const HONO_JSON = 'application/json; charset=UTF-8'

/**
 * A fake Emulate: records every request (with its body); `routes` maps `METHOD path` (path without query) to
 * `[status, body, contentType?]`; anything else is a 404.
 */
async function fakeEmulate(routes) {
  const requests = []
  const server = http.createServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    requests.push({
      method: req.method,
      url: req.url,
      headers: req.headers,
      body: Buffer.concat(chunks).toString('utf8'),
    })
    const route = routes[`${req.method} ${req.url.split('?')[0]}`]
    const [status, body, type = HONO_JSON] = route ?? [404, { error: 'not found' }]
    const text = body === null ? '' : JSON.stringify(body)
    res.writeHead(status, body === null ? {} : { 'content-type': type })
    res.end(text)
  })
  await new Promise(r => server.listen(0, '127.0.0.1', r))
  return { port: server.address().port, requests, close: () => new Promise(r => server.close(r)) }
}

/** Run `fn` against one service's proxy (its real fixes, or `fixes`) in front of a fake Emulate. */
async function withService(service, routes, fn, fixes = null) {
  const upstream = await fakeEmulate(routes)
  const logs = []
  const loaded =
    fixes ??
    (await loadFixes([service], SEED, { env: {}, log: () => {}, fronted: [] })).get(service)
  const server = createProxy({
    service,
    upstreamPort: upstream.port,
    fixes: loaded,
    log: l => logs.push(l),
  })
  await new Promise(r => server.listen(0, '127.0.0.1', r))
  const call = async (path, init = {}) => {
    const res = await fetch(`http://127.0.0.1:${server.address().port}${path}`, init)
    const text = await res.text()
    return {
      status: res.status,
      type: res.headers.get('content-type'),
      text,
      json: text === '' ? null : JSON.parse(text),
    }
  }
  try {
    await fn({ call, upstream, logs })
  } finally {
    await new Promise(r => (server.close(r), server.closeAllConnections()))
    await upstream.close()
  }
}

const fixLines = logs =>
  logs
    .map(line =>
      line
        .match(/fix=(\S+) (\S+)/)
        ?.slice(1)
        .join(' '),
    )
    .filter(Boolean)

test('clerk-json-content-type: Emulate charset JSON reaches @clerk/backend as exactly application/json', () =>
  withService(
    'clerk',
    {
      'GET /v1/users/user_1': [200, { id: 'user_1', object: 'user' }],
      'GET /v1/organizations': [200, { data: [], total_count: 0 }, 'application/json'],
      'DELETE /v1/sessions/s_1': [204, null],
    },
    async ({ call, logs }) => {
      const user = await call('/v1/users/user_1', { headers: CLERK_AUTH })
      assert.equal(user.status, 200)
      assert.equal(user.type, 'application/json')
      assert.deepEqual(user.json, { id: 'user_1', object: 'user' })
      assert.deepEqual(fixLines(logs), ['clerk-json-content-type content-type-application-json'])

      logs.length = 0
      const exact = await call('/v1/organizations', { headers: CLERK_AUTH })
      assert.equal(exact.type, 'application/json')
      assert.equal(
        (await call('/v1/sessions/s_1', { method: 'DELETE', headers: CLERK_AUTH })).status,
        204,
      )
      assert.deepEqual(logs, [], 'an answer already in Clerk form passes without a fix line')
    },
  ))

test('clerk-users-list-array: GET /v1/users answers a bare array, chained after the Content-Type fix', () =>
  withService(
    'clerk',
    {
      'GET /v1/users': [
        200,
        { data: [{ id: 'user_1', object: 'user' }], total_count: 3, has_more: true },
      ],
      'GET /v1/users/count': [200, { object: 'total_count', total_count: 3 }],
      'GET /v1/organizations': [200, { data: [{ id: 'org_1' }], total_count: 1, has_more: false }],
    },
    async ({ call, upstream, logs }) => {
      const users = await call('/v1/users?limit=1&offset=2', { headers: CLERK_AUTH })
      assert.equal(users.status, 200)
      assert.equal(users.type, 'application/json')
      assert.deepEqual(users.json, [{ id: 'user_1', object: 'user' }])
      assert.equal(
        upstream.requests[0].url,
        '/v1/users?limit=1&offset=2',
        'pagination reaches Emulate unchanged',
      )
      assert.deepEqual(fixLines(logs), [
        'clerk-json-content-type content-type-application-json',
        'clerk-users-list-array users-envelope-to-array',
      ])
      assert.deepEqual((await call('/v1/users/count', { headers: CLERK_AUTH })).json, {
        object: 'total_count',
        total_count: 3,
      })
      const orgs = await call('/v1/organizations', { headers: CLERK_AUTH })
      assert.deepEqual(
        orgs.json.data,
        [{ id: 'org_1' }],
        'organization lists keep the paginated envelope Clerk uses',
      )
    },
  ))

test('clerk-users-list-array: a made-up key is still refused by the gate before any list fix runs', () =>
  withService('clerk', { 'GET /v1/users': [200, { data: [] }] }, async ({ call, upstream }) => {
    const res = await call('/v1/users', { headers: { authorization: 'Bearer sk_test_madeup' } })
    assert.equal(res.status, 401)
    assert.equal(upstream.requests.length, 0)
  }))

const REPO = { id: 1, full_name: 'alice/app-a', name: 'app-a', forks_count: 2, stargazers_count: 5 }

test('github-full-repository-counts: get, update and create answers gain network_count and subscribers_count', () =>
  withService(
    'github',
    {
      'GET /repos/alice/app-a': [200, REPO],
      'PATCH /repos/alice/app-a': [200, REPO],
      'POST /user/repos': [201, REPO],
      'POST /orgs/acme/repos': [201, REPO],
      'POST /repos/alice/app-a/forks': [202, REPO],
      'GET /user/repos': [200, [REPO]],
      'GET /repos/alice/app-a/issues': [200, []],
    },
    async ({ call, logs }) => {
      for (const [method, path, status] of [
        ['GET', '/repos/alice/app-a', 200],
        ['PATCH', '/repos/alice/app-a', 200],
        ['POST', '/user/repos', 201],
        ['POST', '/orgs/acme/repos', 201],
        ['POST', '/repos/alice/app-a/forks', 202],
      ]) {
        const res = await call(path, { method, headers: GITHUB_AUTH })
        assert.equal(res.status, status, `${method} ${path}`)
        assert.deepEqual(
          res.json,
          { ...REPO, network_count: 2, subscribers_count: 0 },
          `${method} ${path}`,
        )
      }
      assert.equal(fixLines(logs).length, 5)
      assert.ok(
        fixLines(logs).every(
          l => l === 'github-full-repository-counts filled-network-and-subscribers-count',
        ),
      )

      logs.length = 0
      assert.deepEqual(
        (await call('/user/repos', { headers: GITHUB_AUTH })).json,
        [REPO],
        'minimal-repository lists stay',
      )
      assert.deepEqual((await call('/repos/alice/app-a/issues', { headers: GITHUB_AUTH })).json, [])
      assert.deepEqual(logs, [])
    },
  ))

test('github-full-repository-counts: a repository without forks_count fails closed; errors pass through', async () => {
  await withService(
    'github',
    { 'GET /repos/alice/app-a': [200, { full_name: 'alice/app-a' }] },
    async ({ call, logs }) => {
      const res = await call('/repos/alice/app-a', { headers: GITHUB_AUTH })
      assert.equal(res.status, 502)
      assert.match(
        res.json.message,
        /github-full-repository-counts failed: the repository answer has no forks_count/,
      )
      assert.match(logs[0], /fix=github-full-repository-counts failed GET \/repos\/alice\/app-a/)
    },
  )
  await withService('github', {}, async ({ call, logs }) => {
    const res = await call('/repos/alice/missing', { headers: GITHUB_AUTH })
    assert.equal(res.status, 404)
    assert.deepEqual(logs, [])
  })
})

const PRICE = { id: 'price_1', object: 'price', product: 'prod_1', unit_amount: 2000 }
const PRODUCT = { id: 'prod_1', object: 'product', name: 'Pro Plan' }
const CUSTOMER = { id: 'cus_1', object: 'customer', email: 'a@example.com' }

/** Every field of `expected` is in `actual` with the same value (the layer may add Stripe's other fields). */
const assertSubset = (actual, expected, message) => {
  for (const [key, value] of Object.entries(expected))
    assert.deepEqual(actual?.[key], value, `${message ?? ''} .${key}`)
}

test('stripe-expand: expand[N] on a retrieve is taken from the query and the object inlined from Emulate', () =>
  withService(
    'stripe',
    { 'GET /v1/prices/price_1': [200, PRICE], 'GET /v1/products/prod_1': [200, PRODUCT] },
    async ({ call, upstream, logs }) => {
      const res = await call('/v1/prices/price_1?expand%5B0%5D=product&foo=bar', {
        headers: STRIPE_AUTH,
      })
      assert.equal(res.status, 200)
      assertSubset(res.json, {
        ...PRICE,
        product: PRODUCT,
        recurring: null,
        billing_scheme: 'per_unit',
      })
      assert.deepEqual(
        upstream.requests.map(r => [r.method, r.url, r.headers.authorization]),
        [
          ['GET', '/v1/prices/price_1?foo=bar', 'Bearer sk_test_stripe_seeded'],
          ['GET', '/v1/products/prod_1', 'Bearer sk_test_stripe_seeded'],
        ],
      )
      assert.deepEqual(fixLines(logs), [
        'stripe-expand took-expand-params',
        'stripe-object-shape filled-stripe-fields',
        'stripe-expand inlined-expanded-objects',
      ])
    },
  ))

test('stripe-expand: expand in a form POST body is removed before Emulate and applied to the answer', () =>
  withService(
    'stripe',
    {
      'POST /v1/payment_intents': [
        200,
        {
          id: 'pi_1',
          object: 'payment_intent',
          customer: 'cus_1',
          amount: 500,
          status: 'requires_payment_method',
        },
      ],
      'GET /v1/customers/cus_1': [200, CUSTOMER],
    },
    async ({ call, upstream }) => {
      const res = await call('/v1/payment_intents', {
        method: 'POST',
        headers: { ...STRIPE_AUTH, 'content-type': 'application/x-www-form-urlencoded' },
        body: 'amount=500&currency=usd&customer=cus_1&expand[0]=customer',
      })
      assert.equal(res.status, 200)
      assertSubset(res.json.customer, CUSTOMER)
      assert.equal(upstream.requests[0].body, 'amount=500&currency=usd&customer=cus_1')
      assert.equal(
        upstream.requests[0].headers['content-length'],
        String(upstream.requests[0].body.length),
      )
    },
  ))

test('stripe-expand: data.* expands every list item, nested paths continue inside, each id read once', () =>
  withService(
    'stripe',
    {
      'GET /v1/prices': [
        200,
        {
          object: 'list',
          url: '/v1/prices',
          has_more: false,
          data: [PRICE, { ...PRICE, id: 'price_2' }],
        },
      ],
      'GET /v1/products/prod_1': [200, PRODUCT],
      'GET /v1/payment_intents/pi_1': [
        200,
        { id: 'pi_1', object: 'payment_intent', customer: 'cus_1', status: 'succeeded' },
      ],
      'GET /v1/customers/cus_1': [200, CUSTOMER],
      'GET /v1/charges/ch_1': [
        200,
        { id: 'ch_1', object: 'charge', payment_intent: 'pi_1', customer: null },
      ],
    },
    async ({ call, upstream }) => {
      const list = await call('/v1/prices?limit=2&expand[]=data.product', { headers: STRIPE_AUTH })
      assert.deepEqual(
        list.json.data.map(p => p.product),
        [PRODUCT, PRODUCT],
      )
      assert.equal(upstream.requests.filter(r => r.url === '/v1/products/prod_1').length, 1)

      const charge = await call(
        '/v1/charges/ch_1?expand[]=payment_intent.customer&expand[]=customer',
        {
          headers: STRIPE_AUTH,
        },
      )
      assertSubset(charge.json.payment_intent, { id: 'pi_1', object: 'payment_intent' })
      assertSubset(charge.json.payment_intent.customer, CUSTOMER)
      assert.equal(charge.json.customer, null, 'a null field stays null, as in Stripe')
    },
  ))

test('stripe-expand: an id nobody serves fails closed with 502, never a half-expanded answer', async () => {
  for (const [id, why] of [
    ['in_1', /stripe-expand failed: No such invoice: 'in_1'/],
    [
      'txn_1',
      /stripe-expand failed: cannot expand txn_1: neither Emulate nor the layer serves Stripe txn_ ids/,
    ],
  ])
    await withService(
      'stripe',
      {
        'GET /v1/payment_intents/pi_1': [
          200,
          { id: 'pi_1', object: 'payment_intent', link: id, status: 'succeeded' },
        ],
      },
      async ({ call }) => {
        const res = await call('/v1/payment_intents/pi_1?expand[0]=link', { headers: STRIPE_AUTH })
        assert.equal(res.status, 502)
        assert.match(res.json.message, why)
      },
    )
  await withService('stripe', { 'GET /v1/prices/price_1': [200, PRICE] }, async ({ call }) => {
    const res = await call('/v1/prices/price_1?expand[0]=product', { headers: STRIPE_AUTH })
    assert.equal(res.status, 502)
    assert.match(res.json.message, /cannot expand prod_1: Emulate answered 404/)
  })
  await withService('stripe', {}, async ({ call, upstream, logs }) => {
    const res = await call('/v1/prices/price_9?expand[0]=product', { headers: STRIPE_AUTH })
    assert.equal(res.status, 404, "Emulate's own error answer passes through unexpanded")
    assert.equal(upstream.requests.length, 1)
    assert.deepEqual(fixLines(logs), ['stripe-expand took-expand-params'])
  })
})

test('stripe-object-shape: a customer create reaches Emulate byte for byte; the answer gains Stripe customer fields', () =>
  withService(
    'stripe',
    { 'POST /v1/customers': [200, CUSTOMER] },
    async ({ call, upstream, logs }) => {
      const res = await call('/v1/customers', {
        method: 'POST',
        headers: { ...STRIPE_AUTH, 'content-type': 'application/x-www-form-urlencoded' },
        body: 'email=a%40example.com&metadata[plan]=pro',
      })
      assertSubset(res.json, {
        ...CUSTOMER,
        test_clock: null,
        delinquent: false,
        invoice_settings: {
          custom_fields: null,
          default_payment_method: null,
          footer: null,
          rendering_options: null,
        },
      })
      assert.equal(upstream.requests.length, 1)
      assert.equal(upstream.requests[0].body, 'email=a%40example.com&metadata[plan]=pro')
      assert.deepEqual(fixLines(logs), ['stripe-object-shape filled-stripe-fields'])
    },
  ))

const SESSION = {
  id: 'cs_1',
  object: 'checkout.session',
  mode: 'subscription',
  status: 'open',
  payment_status: 'unpaid',
  customer: 'cus_1',
  created: 1_700_000_000,
  livemode: false,
  url: 'http://emulate:4009/checkout/cs_1',
}
const SESSION_DEFAULTS = {
  automatic_tax: { enabled: false, liability: null, provider: null, status: null },
  custom_fields: [],
  custom_text: {
    after_submit: null,
    shipping_address: null,
    submit: null,
    terms_of_service_acceptance: null,
  },
  expires_at: 1_700_086_400,
  payment_method_types: ['card'],
  shipping_options: [],
}

test('stripe-object-shape: checkout sessions (create, retrieve, list) gain the fields Stripe always returns', () =>
  withService(
    'stripe',
    {
      'POST /v1/checkout/sessions': [200, SESSION],
      'GET /v1/prices/price_1': [200, PRICE],
      'GET /v1/checkout/sessions/cs_1': [
        200,
        { ...SESSION, payment_method_types: ['card', 'link'] },
      ],
      'GET /v1/checkout/sessions': [200, { object: 'list', has_more: false, data: [SESSION] }],
    },
    async ({ call, logs }) => {
      const created = await call('/v1/checkout/sessions', {
        method: 'POST',
        headers: { ...STRIPE_AUTH, 'content-type': 'application/x-www-form-urlencoded' },
        body: 'mode=subscription&line_items[0][price]=price_1&line_items[0][quantity]=2&allow_promotion_codes=true',
      })
      assertSubset(created.json, {
        ...SESSION,
        ...SESSION_DEFAULTS,
        amount_total: 4000,
        allow_promotion_codes: true,
      })
      const read = await call('/v1/checkout/sessions/cs_1', { headers: STRIPE_AUTH })
      assert.deepEqual(
        read.json.payment_method_types,
        ['card', 'link'],
        'a field Emulate sent is never overwritten',
      )
      const list = await call('/v1/checkout/sessions', { headers: STRIPE_AUTH })
      assertSubset(list.json.data[0], { ...SESSION, ...SESSION_DEFAULTS })
      assert.equal(fixLines(logs).filter(l => l.startsWith('stripe-object-shape')).length, 3)
    },
  ))

test('stripe fixes chain: an expanded checkout session also gets its missing fields', () =>
  withService(
    'stripe',
    { 'POST /v1/checkout/sessions': [200, SESSION], 'GET /v1/customers/cus_1': [200, CUSTOMER] },
    async ({ call, logs }) => {
      const res = await call('/v1/checkout/sessions', {
        method: 'POST',
        headers: { ...STRIPE_AUTH, 'content-type': 'application/x-www-form-urlencoded' },
        body: 'mode=subscription&expand[0]=customer',
      })
      const { customer: _id, ...session } = SESSION
      assertSubset(res.json, { ...session, ...SESSION_DEFAULTS })
      assertSubset(res.json.customer, CUSTOMER)
      assert.deepEqual(fixLines(logs), [
        'stripe-expand took-expand-params',
        'stripe-object-shape filled-stripe-fields',
        'stripe-expand inlined-expanded-objects',
      ])
    },
  ))

test('a fix sub-request reaches only Emulate, and a rewrite cannot point the request at another origin', async () => {
  const escaping = target => ({
    id: 'test-escape',
    probe: 'none',
    appliesTo: () => true,
    onResponse: async (_res, req) => {
      await req.emulate(target, { method: 'GET', headers: new Headers(), body: null })
      return { kind: 'pass' }
    },
  })
  for (const target of ['//other.invalid/x', 'http://other.invalid/x', 'v1/x']) {
    await withService(
      'stripe',
      { 'GET /x': [200, {}] },
      async ({ call, upstream }) => {
        const res = await call('/x')
        assert.equal(res.status, 502, target)
        assert.match(res.json.message, /a fix may only request a path on Emulate/)
        assert.equal(upstream.requests.length, 1)
      },
      [escaping(target)],
    )
  }
  const redirecting = {
    id: 'test-redirect',
    probe: 'none',
    appliesTo: () => true,
    onRequest: async req => ({
      kind: 'rewrite',
      url: new URL('http://other.invalid/x'),
      headers: req.headers,
      body: await req.body(),
      note: 'never',
    }),
  }
  await withService(
    'stripe',
    {},
    async ({ call, upstream }) => {
      const res = await call('/x')
      assert.equal(res.status, 502)
      assert.match(res.json.message, /a rewritten target must keep only a path and query/)
      assert.equal(upstream.requests.length, 0)
    },
    [redirecting],
  )
})
