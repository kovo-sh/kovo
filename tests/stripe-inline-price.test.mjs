// @linux-only: the last case needs Docker
/**
 * Prices an app writes inline (`price_data`) instead of creating them first, in Kovo's Stripe stand-in: Checkout with
 * one-time and recurring inline prices, through the paid state, the webhook and what the app reads back; the same in
 * subscriptions, schedules and `prices.create`; and what Stripe refuses. The last test runs the same Checkout against the
 * real Emulate with Stripe's own library, under `KOVO_REQUIRE_DOCKER_TESTS=1`.
 *
 * @landing-docker-images node:24-alpine
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { vendor } from '../packages/cli/assets/emulate-compat/services/stripe.mjs'
import { needsDocker, probeImage, runScript } from './helpers/real-emulate.mjs'
import { DAY, lab } from './helpers/stripe-lab.mjs'

const URLS = {
  success_url: 'http://app-a.test/ok?s={CHECKOUT_SESSION_ID}',
  cancel_url: 'http://app-a.test/no',
}
const inline = (unit_amount, currency, name, more = {}) => ({
  currency,
  unit_amount,
  product_data: { name },
  ...more,
})
const checkout = (s, mode, line_items, more = {}) =>
  s.ok('POST', '/v1/checkout/sessions', { mode, line_items, ...URLS, ...more })
const pay = (s, id, form = {}) =>
  s.page(`/checkout/${id}/complete`, {
    method: 'POST',
    body: new URLSearchParams({
      email: 'buyer@example.com',
      method: 'card',
      card: '4242 4242 4242 4242',
      ...form,
    }),
  })
const eventOf = (s, type) => s.events.find(e => e.type === type)?.data.object
const refused = async (s, path, params, message, param) => {
  const before = (await s.ok('GET', '/v1/prices', { limit: 100 })).data.length
  const [status, body] = await s.api('POST', path, params)
  assert.equal(status, 400, JSON.stringify(body))
  assert.equal(body.error.type, 'invalid_request_error')
  assert.match(body.error.message, message)
  assert.equal(body.error.param, param)
  const after = (await s.ok('GET', '/v1/prices', { limit: 100 })).data.length
  assert.equal(after, before, 'a refused call creates no price')
}

test('Checkout with one-time inline prices is paid, and the app reads the lines, the amount and the products back', async t => {
  const s = await lab(t)
  const mug = inline(1999, 'usd', 'Mug', {
    product_data: {
      name: 'Mug',
      description: 'Blue',
      images: ['https://app-a.test/mug.png'],
      metadata: { sku: 'm1' },
    },
  })
  const session = await checkout(
    s,
    'payment',
    [
      { price_data: mug, quantity: 2 },
      { price: s.once.id, quantity: 1 },
    ],
    { expand: ['line_items'], metadata: { order: '7' } },
  )
  assert.equal(session.amount_total, 2 * 1999 + 9900)
  assert.equal(session.currency, 'usd')
  assert.equal(session.line_items.data.length, 2, 'line_items on create, when the app expands it')
  const html = await (await s.page(`/checkout/${session.id}`)).text()
  assert.match(html, /2 × Mug: 39\.98 USD/)
  assert.match(html, /1 × Lifetime: 99\.00 USD/)
  const done = await pay(s, session.id)
  assert.equal(done.headers.get('location'), `http://app-a.test/ok?s=${session.id}`)
  await s.delivered('checkout.session.completed', 'product.created', 'price.created')
  const hook = eventOf(s, 'checkout.session.completed')
  assert.equal(hook.payment_status, 'paid')
  assert.equal(hook.amount_total, 13_898)
  assert.equal(hook.metadata.order, '7')
  assert.ok(!('line_items' in hook), 'Stripe leaves line_items out of the event')

  const lines = await s.ok('GET', `/v1/checkout/sessions/${session.id}/line_items`)
  assert.equal(lines.object, 'list')
  const [first, second] = lines.data
  assert.match(first.id, /^li_/)
  assert.equal(first.object, 'item')
  assert.deepEqual(
    [first.description, first.quantity, first.amount_subtotal, first.amount_total, first.currency],
    ['Mug', 2, 3998, 3998, 'usd'],
  )
  assert.deepEqual([first.amount_tax, first.amount_discount], [0, 0])
  assert.deepEqual(
    [first.price.unit_amount, first.price.type, first.price.recurring],
    [1999, 'one_time', null],
  )
  assert.deepEqual([second.description, second.price.id], ['Lifetime', s.once.id])
  const one = await s.ok('GET', `/v1/checkout/sessions/${session.id}/line_items`, { limit: 1 })
  assert.deepEqual([one.data.length, one.has_more], [1, true])

  const read = await s.ok('GET', `/v1/checkout/sessions/${session.id}`, {
    expand: ['line_items.data.price.product', 'payment_intent'],
  })
  const { product } = read.line_items.data[0].price
  assert.equal(read.line_items.data[0].id, first.id, 'a line keeps its id')
  assert.deepEqual(
    [product.name, product.description, product.images, product.metadata],
    ['Mug', 'Blue', ['https://app-a.test/mug.png'], { sku: 'm1' }],
  )
  assert.equal(read.payment_intent.amount, 13_898)
  assert.equal(read.payment_intent.status, 'succeeded')
  const plain = await s.ok('GET', `/v1/checkout/sessions/${session.id}`)
  assert.ok(!('line_items' in plain), 'only an expanded session carries its lines')
})

test('Checkout with a recurring inline price starts the subscription at that price and interval', async t => {
  const s = await lab(t)
  const session = await checkout(
    s,
    'subscription',
    [
      {
        price_data: inline(900, 'eur', 'Team', {
          recurring: { interval: 'week', interval_count: 2 },
        }),
        quantity: 3,
      },
    ],
    { subscription_data: { metadata: { team: 't1' } } },
  )
  assert.match(
    await (await s.page(`/checkout/${session.id}`)).text(),
    /3 × Team: 27\.00 EUR every 2 week/,
  )
  assert.equal((await pay(s, session.id)).status, 303)
  await s.delivered('checkout.session.completed', 'customer.subscription.created', 'invoice.paid')
  const read = await s.ok('GET', `/v1/checkout/sessions/${session.id}`, {
    expand: ['subscription', 'invoice', 'line_items'],
  })
  const sub = read.subscription
  const [item] = sub.items.data
  assert.equal(sub.status, 'active')
  assert.deepEqual(sub.metadata, { team: 't1' })
  assert.deepEqual([item.quantity, item.price.unit_amount, item.price.currency], [3, 900, 'eur'])
  assert.deepEqual(
    [item.price.recurring.interval, item.price.recurring.interval_count],
    ['week', 2],
  )
  assert.equal(item.current_period_end - item.current_period_start, 14 * DAY)
  assert.deepEqual([read.invoice.amount_paid, read.invoice.currency], [2700, 'eur'])
  assert.equal(read.line_items.data[0].price.id, item.price.id)
})

test('a one-time line in a subscription Checkout is billed once, on the first invoice', async t => {
  const s = await lab(t)
  const session = await checkout(s, 'subscription', [
    { price_data: inline(1000, 'usd', 'Plan', { recurring: { interval: 'month' } }), quantity: 1 },
    { price_data: inline(500, 'usd', 'Setup fee'), quantity: 1 },
  ])
  assert.equal(session.amount_total, 1500)
  assert.equal((await pay(s, session.id)).status, 303)
  const read = await s.ok('GET', `/v1/checkout/sessions/${session.id}`, {
    expand: ['subscription', 'invoice'],
  })
  assert.equal(read.subscription.items.data.length, 1)
  assert.equal(read.subscription.items.data[0].price.unit_amount, 1000)
  assert.equal(read.invoice.amount_paid, 1500)
  assert.deepEqual(
    read.invoice.lines.data.map(l => l.amount),
    [1000, 500],
  )
})

test('a currency without cents and a fraction of a cent give the amounts Stripe charges', async t => {
  const s = await lab(t)
  const yen = await checkout(s, 'payment', [{ price_data: inline(500, 'JPY', 'Pen'), quantity: 3 }])
  assert.deepEqual([yen.amount_total, yen.currency], [1500, 'jpy'])
  assert.match(await (await s.page(`/checkout/${yen.id}`)).text(), /3 × Pen: 1500 JPY/)
  const cents = await checkout(s, 'payment', [
    {
      price_data: { currency: 'usd', unit_amount_decimal: '0.5', product_data: { name: 'Call' } },
      quantity: 300,
    },
  ])
  assert.equal(cents.amount_total, 150)
  const [line] = (await s.ok('GET', `/v1/checkout/sessions/${cents.id}/line_items`)).data
  assert.deepEqual([line.price.unit_amount, line.price.unit_amount_decimal], [null, '0.5'])
})

test('Checkout refuses the inline prices Stripe refuses, and creates nothing', async t => {
  const s = await lab(t)
  const at = 'line_items[0][price_data]'
  const recurring = { recurring: { interval: 'month' } }
  const cases = [
    [
      'payment',
      { currency: 'usd', product_data: { name: 'Mug' } },
      /unit_amount/,
      `${at}[unit_amount]`,
    ],
    [
      'payment',
      inline(1, 'usd', 'Mug', { unit_amount_decimal: '1' }),
      /unit_amount/,
      `${at}[unit_amount]`,
    ],
    ['payment', inline('19.99', 'usd', 'Mug'), /^Invalid integer: 19\.99$/, `${at}[unit_amount]`],
    ['payment', inline(-5, 'usd', 'Mug'), /greater than or equal to 0/, `${at}[unit_amount]`],
    [
      'payment',
      { unit_amount: 5, product_data: { name: 'Mug' } },
      /^Missing required param: .*currency/,
      `${at}[currency]`,
    ],
    ['payment', inline(5, 'dollars', 'Mug'), /^Invalid currency: dollars/, `${at}[currency]`],
    ['payment', { currency: 'usd', unit_amount: 5 }, /product_data/, `${at}[product_data]`],
    [
      'payment',
      { ...inline(5, 'usd', 'Mug'), product: s.once.product },
      /product_data/,
      `${at}[product_data]`,
    ],
    [
      'payment',
      { currency: 'usd', unit_amount: 5, product_data: { description: 'x' } },
      /product_data\]\[name\]/,
      `${at}[product_data][name]`,
    ],
    [
      'payment',
      { currency: 'usd', unit_amount: 5, product: 'prod_none' },
      /No such product: 'prod_none'/,
      `${at}[product]`,
    ],
    [
      'subscription',
      inline(5, 'usd', 'Plan', { recurring: { interval: 'decade' } }),
      /interval/,
      `${at}[recurring][interval]`,
    ],
    ['subscription', inline(5, 'usd', 'Plan'), /at least one recurring price/, 'line_items'],
    ['payment', inline(5, 'usd', 'Plan', recurring), /recurring price/, 'line_items'],
  ]
  for (const [mode, price_data, message, param] of cases)
    await refused(
      s,
      '/v1/checkout/sessions',
      { mode, line_items: [{ price_data, quantity: 1 }], ...URLS },
      message,
      param,
    )
  const both = { price: s.once.id, price_data: inline(5, 'usd', 'Mug'), quantity: 1 }
  await refused(
    s,
    '/v1/checkout/sessions',
    { mode: 'payment', line_items: [both] },
    /price_data/,
    'line_items[0]',
  )
  const mixed = [
    { price_data: inline(5, 'usd', 'Mug'), quantity: 1 },
    { price_data: inline(5, 'eur', 'Pen'), quantity: 1 },
  ]
  await refused(
    s,
    '/v1/checkout/sessions',
    { mode: 'payment', line_items: mixed },
    /currency/,
    'line_items',
  )
  const [status] = await s.api(
    'POST',
    '/v1/checkout/sessions',
    { mode: 'payment', line_items: [{ price_data: inline(5, 'usd', 'Mug'), quantity: 1 }] },
    'sk_test_forged',
  )
  assert.equal(status, 401)
})

test('subscriptions, their first-invoice items and schedules take inline prices too', async t => {
  const s = await lab(t)
  const { product } = s.monthly
  const data = (unit_amount, more = {}) => ({
    currency: 'usd',
    product,
    unit_amount,
    recurring: { interval: 'month' },
    ...more,
  })
  await s.ok('POST', '/v1/payment_methods/pm_card_visa/attach', { customer: s.customer.id })
  const [pm] = (await s.ok('GET', '/v1/payment_methods', { customer: s.customer.id })).data
  const base = { customer: s.customer.id, default_payment_method: pm.id }
  const sub = await s.ok('POST', '/v1/subscriptions', {
    ...base,
    items: [{ price_data: data(700), quantity: 2 }],
    add_invoice_items: [
      { price_data: { currency: 'usd', product, unit_amount: 100 }, quantity: 3 },
    ],
    expand: ['latest_invoice'],
  })
  assert.deepEqual(
    [sub.items.data[0].price.unit_amount, sub.items.data[0].price.product],
    [700, product],
  )
  assert.equal(sub.latest_invoice.amount_paid, 1700)
  const swapped = await s.ok('POST', `/v1/subscriptions/${sub.id}`, {
    items: [{ id: sub.items.data[0].id, price_data: data(800) }, { price_data: data(50) }],
  })
  assert.deepEqual(
    swapped.items.data.map(i => i.price.unit_amount),
    [800, 50],
  )
  const schedule = await s.ok('POST', '/v1/subscription_schedules', {
    customer: s.customer.id,
    phases: [{ items: [{ price_data: data(900) }], iterations: 1 }],
  })
  const started = await s.ok('GET', `/v1/subscriptions/${schedule.subscription}`)
  assert.equal(started.items.data[0].price.unit_amount, 900)
  const { recurring: _none, ...once } = data(700)
  await refused(
    s,
    '/v1/subscriptions',
    { ...base, items: [{ price_data: once }] },
    /recurring/,
    'items[0][price_data][recurring]',
  )
  await refused(
    s,
    '/v1/subscriptions',
    {
      ...base,
      items: [{ price_data: { ...data(700), product: null, product_data: { name: 'X' } } }],
    },
    /unknown parameter.*product_data/,
    'items[0][price_data][product_data]',
  )
})

test('prices.create makes the product from product_data and keeps a decimal amount', async t => {
  const s = await lab(t)
  const price = await s.ok('POST', '/v1/prices', {
    currency: 'usd',
    unit_amount: 1500,
    recurring: { interval: 'month' },
    product_data: { name: 'Pro', metadata: { tier: 'pro' } },
    expand: ['product'],
  })
  assert.deepEqual([price.product.name, price.product.metadata.tier], ['Pro', 'pro'])
  assert.equal(price.recurring.interval, 'month')
  await s.delivered('product.created', 'price.created')
  const tiny = await s.ok('POST', '/v1/prices', {
    currency: 'usd',
    unit_amount_decimal: '0.05',
    product: price.product.id,
  })
  assert.deepEqual([tiny.unit_amount, tiny.unit_amount_decimal], [null, '0.05'])
})

test('every other call that takes a price is listed as lacking, and answers that it is not there', async t => {
  const s = await lab(t)
  const lacking = new Map(vendor.features.filter(f => f.fake === 'lacks').map(f => [f.id, f.gap]))
  for (const [id, path] of [
    ['payment_links', '/v1/payment_links'],
    ['invoice_items', '/v1/invoiceitems'],
    ['subscription_items', '/v1/subscription_items'],
    ['quotes', '/v1/quotes'],
  ]) {
    assert.ok(lacking.get(id), `${id} is listed as lacking`)
    const [status, body] = await s.api('POST', path, { currency: 'usd' })
    assert.equal(status, 404, path)
    assert.match(body.error.message, /Unrecognized request URL/)
  }
  assert.ok(vendor.features.some(f => f.id === 'inline_prices' && f.fake === 'works'))
})

test(
  "the real Emulate and Stripe's own library: inline prices paid, delivered, read back and refused",
  needsDocker,
  async () => {
    const seen = await runScript(await probeImage(), 'inline-prices.mjs')
    const { once, yen, yearly } = seen
    assert.equal(once.landed, 'http://app-a.test/ok')
    assert.deepEqual(
      [once.hook.payment_status, once.hook.amount_total, once.hook.currency],
      ['paid', 3998, 'usd'],
    )
    const [mug] = once.read.line_items.data
    assert.deepEqual([mug.description, mug.quantity, mug.amount_total], ['Mug', 2, 3998])
    assert.deepEqual([mug.price.product.name, mug.price.product.metadata.sku], ['Mug', 'mug-1'])
    assert.equal(once.read.payment_intent.status, 'succeeded')
    assert.deepEqual(
      once.lines.data.map(l => l.id),
      [mug.id],
    )
    assert.deepEqual([yen.hook.amount_total, yen.hook.currency], [1500, 'jpy'])
    assert.match(yen.page, /1500 JPY/)
    assert.deepEqual([yearly.hook.payment_status, yearly.hook.amount_total], ['paid', 3600])
    const [item] = yearly.read.subscription.items.data
    assert.deepEqual([yearly.read.subscription.status, item.quantity], ['active', 4])
    assert.deepEqual([item.price.recurring.interval, item.price.currency], ['year', 'eur'])
    assert.deepEqual(
      [seen.noAmount.kind, seen.noAmount.type, seen.noAmount.status, seen.noAmount.param],
      ['refused', 'StripeInvalidRequestError', 400, 'line_items[0][price_data][unit_amount]'],
    )
    assert.deepEqual([seen.forged.type, seen.forged.status], ['StripeAuthenticationError', 401])
    for (const type of [
      'product.created',
      'price.created',
      'payment_intent.succeeded',
      'invoice.paid',
    ])
      assert.ok(
        seen.signedEvents.includes(type),
        `${type} arrived with a signature Stripe's library accepts`,
      )
  },
)
