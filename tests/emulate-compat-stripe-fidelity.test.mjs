/**
 * Where the Kovo compatibility layer's fake Stripe must look like real Stripe to an app that inspects it: ids are
 * `<prefix>_` + alphanumerics, webhook events go out in Stripe's order, a failed delivery is retried with
 * `pending_webhooks` showing what is still owed, and a hosted page's `url` opens on the vendor host the lab routes to
 * the layer. Driven through the real proxy and fixes (`helpers/stripe-lab.mjs`); the stand-in for Emulate mints ids
 * the way Emulate 0.15.0 does (with `-`). No Docker, real Emulate, real Stripe or network.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { DAY, lab } from './helpers/stripe-lab.mjs'

const STRIPE_DIR = resolve(import.meta.dirname, '..', 'packages', 'cli', 'assets', 'emulate-compat')
const { createWebhooks } = await import(
  pathToFileURL(join(STRIPE_DIR, 'stripe', 'webhooks.mjs')).href
)
const { vendor } = await import(pathToFileURL(join(STRIPE_DIR, 'services', 'stripe.mjs')).href)

/** Every token in `text` that names an object Emulate mints (`cus_...`, `pi_..._secret_...`). */
const emulateKindTokens = text =>
  [...text.matchAll(/(?<![A-Za-z0-9_-])(?:ch|cs|cus|pi|price|prod)_[A-Za-z0-9_-]+/g)].map(m => m[0])
/** Stripe's shape: the prefix, `_`, alphanumerics (and a client secret's `_secret_<alphanumerics>`). */
const STRIPE_SHAPED = /^[a-z]+_[A-Za-z0-9]+(?:_secret_[A-Za-z0-9]+)?$/

/** The id the lab's seed gives one price: the app knows it by this name, so it goes out unchanged. */
const SEEDED_ID = 'price_pro-monthly-usd1'

/** Assert every Emulate-kind id in `value` (an answer, page, header or event) is Stripe-shaped or the seed's. */
function assertStripeIds(value, what) {
  const text = typeof value === 'string' ? value : JSON.stringify(value)
  const tokens = emulateKindTokens(text)
  for (const token of tokens)
    if (token !== SEEDED_ID) assert.match(token, STRIPE_SHAPED, `${what}: ${token}`)
  return tokens
}

/** Event types in arrival order, from the first event of `from` on. */
const typesFrom = (events, from) => events.slice(events.indexOf(from)).map(e => e.type)

/** Assert `types` holds `expected` in this order (other events may sit between them). */
function assertOrder(types, expected) {
  let at = -1
  for (const type of expected) {
    const next = types.indexOf(type, at + 1)
    assert.ok(
      next > at,
      `${type} after ${expected[expected.indexOf(type) - 1] ?? 'start'} in ${types.join(', ')}`,
    )
    at = next
  }
}

test('stripe fidelity: every id the app sees is <prefix>_ + alphanumerics, and each one round-trips', async t => {
  const { ok, page, monthly, events, delivered } = await lab(t, {
    prices: [{ id: SEEDED_ID, product_name: 'Pro Plan', currency: 'usd', unit_amount: 3000 }],
  })
  const customer = await ok('POST', '/v1/customers', {
    email: 'ids@example.com',
    expand: ['test_clock'],
  })
  assertStripeIds(customer, 'customers.create')
  assert.equal(customer.invoice_prefix.length, 8)
  assert.match(customer.invoice_prefix, /^[A-Z0-9]{8}$/)
  assert.equal((await ok('GET', `/v1/customers/${customer.id}`)).id, customer.id)
  const listed = await ok('GET', '/v1/customers', { limit: 1 })
  const after = await ok('GET', '/v1/customers', { limit: 5, starting_after: listed.data[0].id })
  assertStripeIds([listed, after], 'customers.list')
  assert.ok(!after.data.some(c => c.id === listed.data[0].id), 'starting_after takes the alias')
  const prices = await ok('GET', '/v1/prices', { limit: 10, expand: ['data.product'] })
  assertStripeIds(prices, 'prices.list')
  assert.ok(
    prices.data.some(p => p.id === SEEDED_ID),
    'an id the seed gives is the name the app knows: it never changes',
  )
  const intent = await ok('POST', '/v1/payment_intents', {
    amount: 500,
    currency: 'usd',
    customer: customer.id,
  })
  assertStripeIds(intent, 'paymentIntents.create')
  assert.equal(intent.customer, customer.id)
  assert.match(intent.client_secret, /^pi_[A-Za-z0-9]+_secret_[A-Za-z0-9]+$/)
  const confirmed = await ok('POST', `/v1/payment_intents/${intent.id}/confirm`, {
    payment_method: 'pm_card_visa',
  })
  assert.equal(confirmed.id, intent.id)
  const session = await ok('POST', '/v1/checkout/sessions', {
    mode: 'subscription',
    line_items: [{ price: monthly.id, quantity: 1 }],
    success_url: 'http://app:3000/done?session_id={CHECKOUT_SESSION_ID}',
    customer: customer.id,
  })
  assertStripeIds(session, 'checkout.sessions.create')
  const html = await (await page(new URL(session.url).pathname)).text()
  assertStripeIds(html, 'hosted checkout page')
  const done = await page(`/checkout/${session.id}/complete`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ method: 'card', card: '4242 4242 4242 4242' }),
  })
  assert.equal(done.headers.get('location'), `http://app:3000/done?session_id=${session.id}`)
  const completed = await ok('GET', `/v1/checkout/sessions/${session.id}`, {
    expand: ['customer', 'subscription.latest_invoice'],
  })
  assertStripeIds(completed, 'checkout.sessions.retrieve')
  assert.equal(completed.customer.id, customer.id)
  await delivered('checkout.session.completed', 'payment_intent.succeeded', 'customer.created')
  const tokens = assertStripeIds(events, 'webhook events')
  assert.ok(
    tokens.includes(customer.id) && tokens.includes(session.id),
    'events name the same aliases',
  )
  for (const e of events) assert.match(e.id, /^evt_[A-Za-z0-9]+$/)
})

test('stripe fidelity: a declined renewal sends the invoice events, then customer.subscription.updated (past_due)', async t => {
  const { ok, monthly, events, delivered } = await lab(t)
  const start = 1_700_000_000
  const clock = await ok('POST', '/v1/test_helpers/test_clocks', { frozen_time: start })
  const customer = await ok('POST', '/v1/customers', {
    test_clock: clock.id,
    payment_method: 'pm_card_visa',
    invoice_settings: { default_payment_method: '' },
  })
  const sub = await ok('POST', '/v1/subscriptions', {
    customer: customer.id,
    items: [{ price: monthly.id }],
    trial_period_days: 7,
  })
  await ok('POST', `/v1/test_helpers/test_clocks/${clock.id}/advance`, {
    frozen_time: start + 8 * DAY,
  })
  await delivered('test_helpers.test_clock.ready')
  // The trial's end: the first paid period's invoice is created, finalized and paid, then the subscription turns active.
  const trialEnd = events.find(
    e => e.type === 'invoice.created' && e.data.object.billing_reason === 'subscription_cycle',
  )
  const trialTypes = typesFrom(events, trialEnd)
  assertOrder(trialTypes, [
    'invoice.created',
    'invoice.finalized',
    'invoice.paid',
    'customer.subscription.updated',
  ])
  const toActive = events.find(
    e => e.type === 'customer.subscription.updated' && e.data.object.status === 'active',
  )
  assert.equal(toActive.data.previous_attributes.status, 'trialing')

  const fail = await ok('POST', '/v1/payment_methods/pm_card_chargeCustomerFail/attach', {
    customer: customer.id,
  })
  await ok('POST', `/v1/customers/${customer.id}`, {
    invoice_settings: { default_payment_method: fail.id },
  })
  const active = await ok('GET', `/v1/subscriptions/${sub.id}`)
  const seen = events.length
  await ok('POST', `/v1/test_helpers/test_clocks/${clock.id}/advance`, {
    frozen_time: active.items.data[0].current_period_end + 60,
  })
  for (
    let i = 0;
    i < 200 && !events.slice(seen).some(e => e.type === 'customer.subscription.updated');
    i++
  )
    await new Promise(r => setTimeout(r, 10))
  const renewal = events.slice(seen).filter(e => e.type !== 'test_helpers.test_clock.advancing')
  const types = renewal.map(e => e.type).filter(type => type !== 'test_helpers.test_clock.ready')
  assertOrder(types, [
    'invoice.created',
    'invoice.finalized',
    'invoice.payment_failed',
    'customer.subscription.updated',
  ])
  assert.ok(
    types.indexOf('customer.subscription.updated') > types.lastIndexOf('invoice.payment_failed'),
    `the subscription update comes after every invoice event: ${types.join(', ')}`,
  )
  const pastDue = renewal.find(e => e.type === 'customer.subscription.updated')
  assert.equal(pastDue.data.object.status, 'past_due')
  assert.equal(pastDue.data.previous_attributes.status, 'active')
})

test('stripe fidelity: Checkout creates the subscription incomplete, pays its invoice, activates it, then completes', async t => {
  const { ok, page, monthly, events, delivered } = await lab(t)
  const session = await ok('POST', '/v1/checkout/sessions', {
    mode: 'subscription',
    line_items: [{ price: monthly.id, quantity: 1 }],
    success_url: 'http://app:3000/done',
    customer_email: 'order@example.com',
  })
  const done = await page(`/checkout/${session.id}/complete`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      email: 'order@example.com',
      method: 'card',
      card: '4242 4242 4242 4242',
    }),
  })
  assert.equal(done.status, 303)
  await delivered('checkout.session.completed')
  const types = events.map(e => e.type)
  assertOrder(types, [
    'customer.created',
    'payment_method.attached',
    'customer.subscription.created',
    'invoice.created',
    'invoice.finalized',
    'invoice.paid',
    'invoice.payment_succeeded',
    'customer.subscription.updated',
    'checkout.session.completed',
  ])
  assert.equal(
    events.find(e => e.type === 'customer.subscription.created').data.object.status,
    'incomplete',
  )
  const activated = events.find(e => e.type === 'customer.subscription.updated')
  assert.equal(activated.data.object.status, 'active')
  assert.deepEqual(activated.data.previous_attributes, { status: 'incomplete' })
  const sub = await ok('GET', `/v1/subscriptions/${activated.data.object.id}`)
  assert.equal(sub.status, 'active')
})

test('stripe fidelity: a failed delivery is retried with backoff, and pending_webhooks counts it until it lands', async t => {
  const tries = new Map()
  const { ok, attempts, events, delivered } = await lab(t, {
    answer: event => {
      const n = (tries.get(event.id) ?? 0) + 1
      tries.set(event.id, n)
      return n === 1 ? 500 : 200
    },
  })
  await ok('POST', '/v1/customers', { email: 'retry@example.com' })
  for (let i = 0; i < 100 && !attempts.some(a => a.type === 'customer.created'); i++)
    await new Promise(r => setTimeout(r, 10))
  const first = attempts.find(a => a.type === 'customer.created')
  assert.equal(first.status, 500)
  const owed = await ok('GET', `/v1/events/${first.id}`)
  assert.equal(owed.pending_webhooks, 1, 'the endpoint has not received it yet')
  await delivered('customer.created')
  const landed = events.find(e => e.type === 'customer.created')
  assert.equal(landed.id, first.id, 'the retry is the same event')
  assert.deepEqual(
    attempts.filter(a => a.id === first.id).map(a => a.status),
    [500, 200],
  )
  assert.equal((await ok('GET', `/v1/events/${first.id}`)).pending_webhooks, 0)
})

test('stripe fidelity: an endpoint that never answers times out; retries stop after the schedule, still owed', async t => {
  const hung = []
  const silent = http.createServer(req => {
    hung.push(req)
  })
  await new Promise(r => silent.listen(0, '127.0.0.1', r))
  t.after(async () => {
    silent.closeAllConnections()
    await new Promise(r => silent.close(r))
  })
  const logs = []
  const webhooks = createWebhooks({
    seeded: [
      { url: `http://127.0.0.1:${silent.address().port}/hook`, events: ['*'], secret: 'whsec_x' },
    ],
    now: () => Math.floor(Date.now() / 1000),
    log: line => logs.push(line),
    outward: text => text,
    delivery: { retryDelaysMs: [20, 40], timeoutMs: 100 },
  })
  const event = webhooks.publish(
    'customer.created',
    { id: 'cus_1', object: 'customer' },
    null,
    'cus_1',
  )
  assert.equal(event.pending_webhooks, 1)
  await webhooks.idle()
  assert.equal(hung.length, 3, 'the first attempt and one per scheduled retry')
  assert.deepEqual(
    logs.map(l => l.match(/attempt=(\d)/)?.[1] ?? l.match(/retries=\w+/)?.[0]),
    ['1', '2', '3', 'retries=exhausted'],
  )
  assert.ok(
    logs.slice(0, 3).every(l => l.includes('failed=TimeoutError')),
    logs.join('\n'),
  )
  assert.equal(
    webhooks.event(event.id).pending_webhooks,
    1,
    'still owed: the endpoint never got it',
  )
})

test('stripe fidelity: webhook deliveries of a customer are listed with the answers and sent again, only with the key', async t => {
  const { api, ok, events, delivered } = await lab(t)
  const customer = await ok('POST', '/v1/customers', { email: 'told@example.com' })
  await delivered('customer.created')
  const path = '/kovo/webhook_deliveries'
  const settled = async () => {
    for (;;) {
      const found = await ok('GET', path, { customer: customer.id })
      if (found.data.every(d => d.state !== 'pending')) return found
      await new Promise(r => setTimeout(r, 10))
    }
  }
  const { endpoints, data } = await settled()
  assert.equal(endpoints, 1)
  assert.deepEqual(
    data.map(d => [d.type, d.customer, d.state, d.attempts, d.answer]),
    [
      [
        'customer.created',
        customer.id,
        'delivered',
        1,
        { kind: 'http', status: 200, body: '{}', bodyChars: 2 },
      ],
    ],
  )
  const resend = which => ok('POST', `${path}/resend`, { customer: customer.id, which })
  await resend('failed')
  assert.equal(events.filter(e => e.type === 'customer.created').length, 1, 'nothing had failed')
  await resend('all')
  await settled()
  const [first, second] = events.filter(e => e.type === 'customer.created')
  assert.equal(second.id, first.id)
  assert.equal((await ok('GET', `/v1/events/${first.id}`)).pending_webhooks, 0)
  assert.equal((await api('GET', path, { customer: customer.id }, null))[0], 401)
  assert.equal((await api('POST', `${path}/resend`, { customer: customer.id, which: 'x' }))[0], 400)
})

test('stripe fidelity: hosted Checkout and portal urls open on the vendor hosts the lab routes to the layer', async t => {
  assert.ok(
    vendor.hosts.includes('checkout.stripe.com') && vendor.hosts.includes('billing.stripe.com'),
  )
  const fronted = ['api.stripe.com', 'checkout.stripe.com', 'billing.stripe.com']
  const { ok, page, monthly, customer } = await lab(t, { fronted })
  const session = await ok('POST', '/v1/checkout/sessions', {
    mode: 'subscription',
    line_items: [{ price: monthly.id, quantity: 1 }],
    success_url: 'http://app:3000/done',
  })
  const url = new URL(session.url)
  assert.equal(url.origin, 'https://checkout.stripe.com')
  assert.equal(url.pathname, `/checkout/${session.id}`)
  assert.equal((await ok('GET', `/v1/checkout/sessions/${session.id}`)).url, session.url)
  // The HTTPS front hands a request for checkout.stripe.com to this same proxy, so the path is what the browser asks.
  const opened = await page(url.pathname)
  assert.equal(opened.status, 200)
  assert.match(
    await opened.text(),
    /<form method="post" action="\/checkout\/cs_[A-Za-z0-9]+\/complete">/,
  )
  const portal = await ok('POST', '/v1/billing_portal/sessions', {
    customer: customer.id,
    return_url: 'http://app:3000/account',
  })
  const portalUrl = new URL(portal.url)
  assert.equal(portalUrl.origin, 'https://billing.stripe.com')
  assert.equal((await page(portalUrl.pathname)).status, 200)

  const plain = await lab(t)
  const local = await plain.ok('POST', '/v1/checkout/sessions', {
    mode: 'subscription',
    line_items: [{ price: plain.monthly.id, quantity: 1 }],
    success_url: 'http://app:3000/done',
  })
  assert.equal(
    new URL(local.url).origin,
    'http://emulate:4009',
    'without the HTTPS front: the seed URL',
  )
})
