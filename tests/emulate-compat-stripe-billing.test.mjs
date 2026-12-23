/**
 * The Kovo compatibility layer's fake Stripe Billing (`packages/cli/assets/emulate-compat/stripe/`), driven through the
 * real proxy and the real `services/stripe.mjs` fixes in front of a loopback stand-in for Emulate's Stripe
 * (`helpers/fake-emulate-stripe.mjs`), with a loopback webhook receiver that checks every delivery's Stripe signature
 * the way `stripe.webhooks.constructEvent` does. Requests are form-encoded as stripe-node sends them. No Docker, real
 * Emulate, real Stripe or network.
 */
import assert from 'node:assert/strict'
import { createHmac, timingSafeEqual } from 'node:crypto'
import http from 'node:http'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { fakeEmulateStripe } from './helpers/fake-emulate-stripe.mjs'

const LAYER_DIR = resolve(import.meta.dirname, '..', 'packages', 'cli', 'assets', 'emulate-compat')
const { createProxy } = await import(pathToFileURL(join(LAYER_DIR, 'proxy.mjs')).href)
const { emulateSeeds, loadFixes } = await import(pathToFileURL(join(LAYER_DIR, 'layer.mjs')).href)

const KEY = 'sk_test_billing_seeded'
const SECRET = 'whsec_billing_lab_secret'
const DAY = 86_400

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
function form(params, prefix = '', out = new URLSearchParams()) {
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

/** The layer's Stripe proxy in front of the stand-in, a webhook receiver, and a stripe-node-like client. */
async function lab(
  t,
  {
    prices = [],
    customers = [
      { email: 'a@example.com', name: 'Customer A' },
      { email: 'b@example.com', name: 'Customer B' },
    ],
  } = {},
) {
  const events = []
  const receiver = http.createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    events.push(
      constructEvent(
        Buffer.concat(chunks).toString('utf8'),
        req.headers['stripe-signature'],
        SECRET,
      ),
    )
    res.writeHead(200).end('{}')
  })
  await new Promise(r => receiver.listen(0, '127.0.0.1', r))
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
  const logs = []
  const fixes = (
    await loadFixes(['stripe'], seed, {
      env: { STRIPE_WEBHOOK_SECRET: SECRET },
      log: l => logs.push(l),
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
    await emulate.close()
    await new Promise(r => receiver.close(r))
    receiver.closeAllConnections()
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
  return { api, ok, page, events, delivered, logs, emulate, monthly, once, customer: someCustomer }
}

test('stripe billing: a seeded recurring price keeps its interval, and prices.create recurring keeps it too', async t => {
  const { ok, monthly, once } = await lab(t)
  assert.equal(monthly.type, 'recurring')
  assert.deepEqual(monthly.recurring, {
    interval: 'month',
    interval_count: 1,
    meter: null,
    trial_period_days: null,
    usage_type: 'licensed',
  })
  assert.equal(once.type, 'one_time')
  assert.equal(once.recurring, null)
  const yearly = await ok('POST', '/v1/prices', {
    product: monthly.product,
    currency: 'usd',
    unit_amount: 20000,
    recurring: { interval: 'year' },
  })
  assert.equal(yearly.recurring.interval, 'year')
  assert.equal((await ok('GET', `/v1/prices/${yearly.id}`)).recurring.interval, 'year')
})

test('stripe billing: subscriptions.create charges the default card, emits signed events, lists and expands', async t => {
  const { ok, api, monthly, customer, delivered, events } = await lab(t)
  const pm = await ok('POST', '/v1/payment_methods/pm_card_visa/attach', { customer: customer.id })
  await ok('POST', `/v1/customers/${customer.id}`, {
    invoice_settings: { default_payment_method: pm.id },
  })
  const sub = await ok('POST', '/v1/subscriptions', {
    customer: customer.id,
    items: [{ price: monthly.id }],
    metadata: { plan: 'pro' },
    expand: ['latest_invoice', 'customer'],
  })
  assert.equal(sub.status, 'active')
  assert.equal(sub.object, 'subscription')
  assert.equal(sub.items.data[0].price.id, monthly.id)
  assert.equal(
    sub.items.data[0].current_period_end - sub.items.data[0].current_period_start >= 28 * DAY,
    true,
  )
  assert.equal(sub.latest_invoice.status, 'paid')
  assert.equal(sub.latest_invoice.amount_paid, 2000)
  assert.equal(sub.latest_invoice.parent.subscription_details.subscription, sub.id)
  assert.equal(sub.customer.invoice_settings.default_payment_method, pm.id)
  const listed = await ok('GET', '/v1/subscriptions', {
    customer: customer.id,
    status: 'active',
    price: monthly.id,
    expand: ['data.customer'],
  })
  assert.deepEqual(
    listed.data.map(s => s.id),
    [sub.id],
  )
  assert.equal(listed.data[0].customer.id, customer.id)
  const invoices = await ok('GET', '/v1/invoices', { subscription: sub.id })
  assert.equal(invoices.data.length, 1)
  const payments = await ok('GET', '/v1/invoice_payments', { invoice: invoices.data[0].id })
  assert.equal(payments.data[0].status, 'paid')
  const pi = await ok('GET', `/v1/payment_intents/${payments.data[0].payment.payment_intent}`)
  assert.equal(pi.status, 'succeeded')
  assert.equal(pi.payment_method, pm.id)
  const methods = await ok('GET', '/v1/payment_methods', { customer: customer.id, type: 'card' })
  assert.deepEqual(
    methods.data.map(m => m.card.last4),
    ['4242'],
  )
  await delivered('customer.subscription.created', 'invoice.paid', 'invoice.payment_succeeded')
  const created = events.find(e => e.type === 'customer.subscription.created')
  assert.equal(created.object, 'event')
  assert.equal(created.livemode, false)
  assert.equal(created.pending_webhooks, 1)
  assert.equal(typeof created.created, 'number')
  assert.match(created.id, /^evt_/)
  assert.equal(created.data.object.id, sub.id)
  assert.equal(typeof created.data.object.customer, 'string')
  const [status, refused] = await api('GET', '/v1/subscriptions', {}, null)
  assert.equal(status, 401)
  assert.match(refused.error.message, /did not provide an API key/)
  const [bogus] = await api('GET', '/v1/subscriptions', {}, 'sk_test_madeup0000000000000000')
  assert.equal(bogus, 401)
})

test('stripe billing: updates emit customer.subscription.updated with previous_attributes, cancel emits deleted', async t => {
  const { ok, monthly, customer, delivered, events } = await lab(t)
  await ok('POST', '/v1/payment_methods/pm_card_visa/attach', { customer: customer.id })
  const pm = (await ok('GET', '/v1/payment_methods', { customer: customer.id })).data[0]
  const sub = await ok('POST', '/v1/subscriptions', {
    customer: customer.id,
    items: [{ price: monthly.id }],
    default_payment_method: pm.id,
  })
  const end = sub.items.data[0].current_period_end
  const atEnd = await ok('POST', `/v1/subscriptions/${sub.id}`, {
    cancel_at_period_end: true,
    proration_behavior: 'none',
  })
  assert.equal(atEnd.cancel_at_period_end, true)
  assert.equal(atEnd.cancel_at, end)
  const cleared = await ok('POST', `/v1/subscriptions/${sub.id}`, { cancel_at: null })
  assert.equal(cleared.cancel_at, null)
  assert.equal(cleared.cancel_at_period_end, false)
  const paused = await ok('POST', `/v1/subscriptions/${sub.id}`, {
    pause_collection: { behavior: 'void' },
  })
  assert.deepEqual(paused.pause_collection, { behavior: 'void', resumes_at: null })
  const resumed = await ok('POST', `/v1/subscriptions/${sub.id}`, { pause_collection: '' })
  assert.equal(resumed.pause_collection, null)
  const yearly = await ok('POST', '/v1/prices', {
    product: monthly.product,
    currency: 'usd',
    unit_amount: 5000,
    recurring: { interval: 'month' },
  })
  const swapped = await ok('POST', `/v1/subscriptions/${sub.id}`, {
    items: [{ id: sub.items.data[0].id, price: yearly.id }],
    proration_behavior: 'none',
    metadata: { plan: 'max' },
  })
  assert.equal(swapped.items.data[0].price.id, yearly.id)
  assert.equal(swapped.metadata.plan, 'max')
  const anchored = await ok('POST', `/v1/subscriptions/${sub.id}`, {
    billing_cycle_anchor: 'now',
    proration_behavior: 'none',
  })
  assert.notEqual(anchored.latest_invoice, sub.latest_invoice)
  const retrieved = await ok('GET', `/v1/subscriptions/${sub.id}`, {
    expand: ['default_payment_method', 'latest_invoice'],
  })
  assert.equal(retrieved.default_payment_method.id, pm.id)
  assert.equal(retrieved.latest_invoice.amount_paid, 5000)
  const canceled = await ok('DELETE', `/v1/subscriptions/${sub.id}`)
  assert.equal(canceled.status, 'canceled')
  assert.deepEqual((await ok('GET', '/v1/subscriptions', { customer: customer.id })).data, [])
  assert.equal(
    (await ok('GET', '/v1/subscriptions', { customer: customer.id, status: 'all' })).data.length,
    1,
  )
  await delivered('customer.subscription.updated', 'customer.subscription.deleted')
  const updates = events.filter(e => e.type === 'customer.subscription.updated')
  assert.equal(updates[0].data.previous_attributes.cancel_at_period_end, false)
  assert.ok(updates.some(e => 'pause_collection' in e.data.previous_attributes))
  assert.ok(updates.some(e => 'items' in e.data.previous_attributes))
})

test('stripe billing: test clocks renew, end trials, and a declining card makes the subscription past_due', async t => {
  const { ok, api, monthly, delivered, events } = await lab(t)
  const start = 1_700_000_000
  const clock = await ok('POST', '/v1/test_helpers/test_clocks', {
    frozen_time: start,
    name: 'renewals',
  })
  assert.equal(clock.object, 'test_helpers.test_clock')
  const customer = await ok('POST', '/v1/customers', {
    email: 'clocked@example.com',
    test_clock: clock.id,
    payment_method: 'pm_card_visa',
    invoice_settings: { default_payment_method: '' },
  })
  assert.equal(customer.test_clock, clock.id)
  const pm = customer.invoice_settings.default_payment_method
  assert.match(pm, /^pm_/)
  const sub = await ok('POST', '/v1/subscriptions', {
    customer: customer.id,
    items: [{ price: monthly.id }],
    trial_period_days: 7,
  })
  assert.equal(sub.status, 'trialing')
  assert.equal(sub.trial_end, start + 7 * DAY)
  assert.equal(sub.test_clock, clock.id)
  const advancing = await ok('POST', `/v1/test_helpers/test_clocks/${clock.id}/advance`, {
    frozen_time: start + 8 * DAY,
  })
  assert.equal(advancing.status, 'advancing')
  assert.equal((await ok('GET', `/v1/test_helpers/test_clocks/${clock.id}`)).status, 'ready')
  const active = await ok('GET', `/v1/subscriptions/${sub.id}`)
  assert.equal(active.status, 'active')
  assert.equal(active.items.data[0].current_period_start, start + 7 * DAY)
  const fail = await ok('POST', '/v1/payment_methods/pm_card_chargeCustomerFail/attach', {
    customer: customer.id,
  })
  await ok('POST', `/v1/customers/${customer.id}`, {
    invoice_settings: { default_payment_method: fail.id },
  })
  await ok('POST', `/v1/test_helpers/test_clocks/${clock.id}/advance`, {
    frozen_time: active.items.data[0].current_period_end + 60,
  })
  const pastDue = await ok('GET', `/v1/subscriptions/${sub.id}`, { expand: ['latest_invoice'] })
  assert.equal(pastDue.status, 'past_due')
  assert.equal(pastDue.latest_invoice.status, 'open')
  assert.equal(pastDue.latest_invoice.attempt_count, 1)
  assert.equal(pastDue.latest_invoice.billing_reason, 'subscription_cycle')
  assert.equal((await ok('GET', `/v1/customers/${customer.id}`)).delinquent, true)
  const [declined, why] = await api('POST', `/v1/invoices/${pastDue.latest_invoice.id}/pay`)
  assert.equal(declined, 402)
  assert.equal(why.error.code, 'card_declined')
  const voided = await ok('POST', `/v1/invoices/${pastDue.latest_invoice.id}/void`)
  assert.equal(voided.status, 'void')
  assert.equal((await ok('GET', `/v1/subscriptions/${sub.id}`)).status, 'active')
  await delivered(
    'customer.subscription.trial_will_end',
    'invoice.payment_failed',
    'invoice.voided',
    'test_helpers.test_clock.ready',
  )
  const failed = events.find(e => e.type === 'invoice.payment_failed')
  assert.equal(failed.data.object.parent.subscription_details.subscription, sub.id)
  const toPastDue = events.find(
    e => e.type === 'customer.subscription.updated' && e.data.object.status === 'past_due',
  )
  assert.equal(toPastDue.data.previous_attributes.status, 'active')
})

test('stripe billing: cancel_at and a paused collection play out on the test clock', async t => {
  const { ok, monthly } = await lab(t)
  const start = 1_700_000_000
  const clock = await ok('POST', '/v1/test_helpers/test_clocks', { frozen_time: start })
  const customer = await ok('POST', '/v1/customers', {
    email: 'p@example.com',
    test_clock: clock.id,
    payment_method: 'pm_card_visa',
  })
  const sub = await ok('POST', '/v1/subscriptions', {
    customer: customer.id,
    items: [{ price: monthly.id }],
  })
  await ok('POST', `/v1/subscriptions/${sub.id}`, { pause_collection: { behavior: 'void' } })
  await ok('POST', `/v1/test_helpers/test_clocks/${clock.id}/advance`, {
    frozen_time: sub.items.data[0].current_period_end + 60,
  })
  const invoices = (await ok('GET', '/v1/invoices', { subscription: sub.id })).data
  assert.deepEqual(
    invoices.map(i => i.status),
    ['void', 'paid'],
  )
  await ok('POST', `/v1/subscriptions/${sub.id}`, { cancel_at: start + 40 * DAY })
  await ok('POST', `/v1/test_helpers/test_clocks/${clock.id}/advance`, {
    frozen_time: start + 41 * DAY,
  })
  const ended = await ok('GET', `/v1/subscriptions/${sub.id}`)
  assert.equal(ended.status, 'canceled')
  assert.equal(ended.ended_at, start + 40 * DAY)
})

test('stripe billing: subscription schedules from a subscription, phase update, release', async t => {
  const { ok, monthly, customer, delivered } = await lab(t)
  await ok('POST', '/v1/payment_methods/pm_card_visa/attach', { customer: customer.id })
  const pm = (await ok('GET', `/v1/customers/${customer.id}/payment_methods`)).data[0]
  const sub = await ok('POST', '/v1/subscriptions', {
    customer: customer.id,
    items: [{ price: monthly.id }],
    default_payment_method: pm.id,
  })
  const sched = await ok('POST', '/v1/subscription_schedules', { from_subscription: sub.id })
  assert.equal(sched.status, 'active')
  assert.equal(sched.subscription, sub.id)
  assert.equal(sched.phases.length, 1)
  const cheaper = await ok('POST', '/v1/prices', {
    product: monthly.product,
    currency: 'usd',
    unit_amount: 1000,
    recurring: { interval: 'month' },
  })
  const updated = await ok('POST', `/v1/subscription_schedules/${sched.id}`, {
    phases: [
      {
        items: [{ price: monthly.id, quantity: 1 }],
        start_date: sched.phases[0].start_date,
        end_date: sched.phases[0].end_date,
      },
      { items: [{ price: cheaper.id, quantity: 1 }], iterations: 1 },
    ],
    end_behavior: 'release',
  })
  assert.equal(updated.phases.length, 2)
  assert.equal(updated.phases[1].start_date, sched.phases[0].end_date)
  assert.equal((await ok('GET', `/v1/subscriptions/${sub.id}`)).schedule, sched.id)
  assert.equal((await ok('GET', `/v1/subscription_schedules/${sched.id}`)).id, sched.id)
  const released = await ok('POST', `/v1/subscription_schedules/${sched.id}/release`)
  assert.equal(released.status, 'released')
  assert.equal(released.released_subscription, sub.id)
  assert.equal((await ok('GET', `/v1/subscriptions/${sub.id}`)).schedule, null)
  await delivered('subscription_schedule.created', 'subscription_schedule.released')
})

test('stripe billing: Checkout in subscription mode (trial, promotion codes, metadata) completes through the hosted page', async t => {
  const { ok, page, monthly, delivered, events } = await lab(t)
  const session = await ok('POST', '/v1/checkout/sessions', {
    mode: 'subscription',
    line_items: [{ price: monthly.id, quantity: 1 }],
    success_url: 'http://app:3000/billing/success?session_id={CHECKOUT_SESSION_ID}',
    cancel_url: 'http://app:3000/billing',
    allow_promotion_codes: true,
    customer_email: 'new@example.com',
    client_reference_id: 'user_42',
    metadata: { userId: '42' },
    subscription_data: { trial_period_days: 14, metadata: { userId: '42' } },
  })
  assert.equal(session.allow_promotion_codes, true)
  assert.equal(session.amount_total, 2000)
  assert.equal(new URL(session.url).pathname, `/checkout/${session.id}`)
  const html = await (await page(`/checkout/${session.id}`)).text()
  assert.match(html, /<form method="post" action="\/checkout\/cs_[0-9a-f]+\/complete">/)
  const done = await page(`/checkout/${session.id}/complete`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      email: 'new@example.com',
      method: 'card',
      card: '4242 4242 4242 4242',
    }),
  })
  assert.equal(done.status, 303)
  assert.equal(
    done.headers.get('location'),
    `http://app:3000/billing/success?session_id=${session.id}`,
  )
  const after = await ok('GET', `/v1/checkout/sessions/${session.id}`, {
    expand: ['subscription', 'customer'],
  })
  assert.equal(after.status, 'complete')
  assert.equal(after.payment_status, 'no_payment_required')
  assert.equal(after.subscription.status, 'trialing')
  assert.equal(after.subscription.metadata.userId, '42')
  assert.equal(after.customer.email, 'new@example.com')
  assert.equal(after.client_reference_id, 'user_42')
  await delivered('checkout.session.completed', 'customer.subscription.created', 'customer.created')
  const completed = events.find(e => e.type === 'checkout.session.completed')
  assert.equal(completed.data.object.subscription, after.subscription.id)
  assert.equal(completed.data.object.metadata.userId, '42')
})

test('stripe billing: Checkout payment mode with a bank debit completes unpaid, then async_payment_succeeded', async t => {
  const { ok, page, once, delivered, events } = await lab(t)
  const session = await ok('POST', '/v1/checkout/sessions', {
    mode: 'payment',
    line_items: [{ price: once.id, quantity: 1 }],
    success_url: 'http://app:3000/done',
    metadata: { order: '7' },
  })
  const declined = await page(`/checkout/${session.id}/complete`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      email: 'x@example.com',
      method: 'card',
      card: '4000 0000 0000 0002',
    }),
  })
  assert.equal(declined.status, 402)
  assert.equal((await ok('GET', `/v1/checkout/sessions/${session.id}`)).status, 'open')
  const done = await page(`/checkout/${session.id}/complete`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ email: 'x@example.com', method: 'us_bank_account' }),
  })
  assert.equal(done.status, 303)
  await delivered('checkout.session.completed', 'checkout.session.async_payment_succeeded')
  assert.equal(
    events.find(e => e.type === 'checkout.session.completed').data.object.payment_status,
    'unpaid',
  )
  const settled = events.find(e => e.type === 'checkout.session.async_payment_succeeded').data
    .object
  assert.equal(settled.payment_status, 'paid')
  const pi = await ok('GET', `/v1/payment_intents/${settled.payment_intent}`)
  assert.equal(pi.status, 'succeeded')
  assert.equal(pi.amount, 9900)
})

test('stripe billing: the billing portal cancels at period end and resumes', async t => {
  const { ok, page, monthly, customer } = await lab(t)
  await ok('POST', '/v1/payment_methods/pm_card_visa/attach', { customer: customer.id })
  const pm = (await ok('GET', '/v1/payment_methods', { customer: customer.id })).data[0]
  const sub = await ok('POST', '/v1/subscriptions', {
    customer: customer.id,
    items: [{ price: monthly.id }],
    default_payment_method: pm.id,
  })
  const portal = await ok('POST', '/v1/billing_portal/sessions', {
    customer: customer.id,
    return_url: 'http://app:3000/account',
  })
  assert.equal(portal.object, 'billing_portal.session')
  const path = new URL(portal.url).pathname
  assert.match(await (await page(path)).text(), /Cancel subscription/)
  const post = action =>
    page(`${path}/${action}`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ subscription: sub.id }),
    })
  assert.equal((await post('cancel')).status, 303)
  assert.equal((await ok('GET', `/v1/subscriptions/${sub.id}`)).cancel_at_period_end, true)
  assert.equal((await post('resume')).status, 303)
  assert.equal((await ok('GET', `/v1/subscriptions/${sub.id}`)).cancel_at_period_end, false)
})

test('stripe billing: customers.search, accounts.retrieve, webhookEndpoints.create with its own secret', async t => {
  const { ok, api } = await lab(t)
  const found = await ok('GET', '/v1/customers/search', { query: "email:'a@example.com'" })
  assert.equal(found.object, 'search_result')
  assert.deepEqual(
    found.data.map(c => c.email),
    ['a@example.com'],
  )
  assert.equal(
    (
      await ok('GET', '/v1/customers/search', {
        query: "name~'Customer' AND -email:'b@example.com'",
      })
    ).data.length,
    1,
  )
  const [bad] = await api('GET', '/v1/customers/search', { query: "plan:'x'" })
  assert.equal(bad, 400)
  const account = await ok('GET', '/v1/account')
  assert.equal(account.object, 'account')
  const endpoint = await ok('POST', '/v1/webhook_endpoints', {
    url: 'http://127.0.0.1:9/hooks',
    enabled_events: ['invoice.paid'],
  })
  assert.match(endpoint.secret, /^whsec_/)
  assert.equal(endpoint.status, 'enabled')
  assert.equal((await ok('GET', `/v1/webhook_endpoints/${endpoint.id}`)).secret, undefined)
})

test('stripe billing: the seed Emulate reads has no webhooks and every price an id; a missing secret_env fails start', async () => {
  const seed = {
    stripe: {
      port: 4009,
      api_keys: [KEY],
      prices: [{ product_name: 'P', currency: 'usd', unit_amount: 1 }],
      webhooks: [{ url: 'http://app:3000/hook', secret_env: 'STRIPE_WEBHOOK_SECRET' }],
    },
  }
  const own = (await emulateSeeds(['stripe'], seed)).get('stripe')
  assert.equal('webhooks' in own, false)
  assert.equal(own.prices[0].id, 'price_seed0')
  await assert.rejects(
    loadFixes(['stripe'], seed, { env: {}, log: () => {} }),
    /secret_env names STRIPE_WEBHOOK_SECRET, which is not set/,
  )
})
