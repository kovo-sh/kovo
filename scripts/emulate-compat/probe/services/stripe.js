// Stripe, driven by the official `stripe` Node library pointed at Emulate.
import Stripe from 'stripe'
import {
  bogus,
  differs,
  emulateUrl,
  expectOk,
  expectRefused,
  missing,
  probe,
  shapeResult,
  works,
} from '../lib.js'

export const service = 'stripe'

/** @param {{ seed: any, waitForDelivery: (path: string) => Promise<any> }} ctx */
export async function run({ seed, waitForDelivery }) {
  const base = new URL(emulateUrl(seed.port))
  const client = key =>
    new Stripe(key, {
      httpClient: Stripe.createFetchHttpClient(),
      host: base.hostname,
      port: Number(base.port),
      protocol: 'http',
      maxNetworkRetries: 0,
    })
  const stripe = client(seed.api_keys[0])
  const p = (call, fn) => probe(service, call, fn)
  const out = []

  out.push(
    await p('auth: made-up secret key refused', () =>
      expectRefused('customers.list', () => client(bogus('sk_test_')).customers.list()),
    ),
  )
  out.push(
    await p('auth: publishable key refused for secret routes', () =>
      expectRefused('customers.list with pk_test_', () =>
        client(bogus('pk_test_')).customers.list(),
      ),
    ),
  )

  let customer
  out.push(
    await p('customers.create', () =>
      expectOk(
        'POST /v1/customers',
        () => stripe.customers.create({ email: 'new@example.com', name: 'New' }),
        c => {
          customer = c
          return shapeResult('stripe', 'customer', c, 'customers.create')
        },
      ),
    ),
  )
  out.push(
    await p('customers.retrieve', () =>
      expectOk(
        'GET /v1/customers/:id',
        () => stripe.customers.retrieve(customer.id),
        c => shapeResult('stripe', 'customer', c, 'customers.retrieve'),
      ),
    ),
  )
  out.push(
    await p('customers.update', () =>
      expectOk(
        'POST /v1/customers/:id',
        () => stripe.customers.update(customer.id, { name: 'Renamed' }),
        c =>
          c.name === 'Renamed'
            ? works()
            : differs(`update returned name=${JSON.stringify(c.name)}`, 'no'),
      ),
    ),
  )
  out.push(
    await p('customers.list pagination (limit + starting_after)', () =>
      expectOk(
        'GET /v1/customers?limit=2',
        () => stripe.customers.list({ limit: 2 }),
        async page1 => {
          if (page1.data.length !== 2 || page1.has_more !== true)
            return differs(
              `limit=2 returned ${page1.data.length} items, has_more=${page1.has_more}`,
              'yes',
            )
          const page2 = await stripe.customers.list({ limit: 2, starting_after: page1.data[1].id })
          const overlap = page2.data.some(c => page1.data.some(d => d.id === c.id))
          if (overlap || page2.data.length === 0)
            return differs('starting_after did not advance the cursor', 'yes')
          return shapeResult('stripe', 'customer', page2.data[0], 'customers.list')
        },
      ),
    ),
  )
  out.push(
    await p('customers.search', () =>
      expectOk(
        'GET /v1/customers/search',
        () => stripe.customers.search({ query: "email:'a@example.com'" }),
        r =>
          r.data?.length === 1
            ? works()
            : differs(`search returned ${r.data?.length} results`, 'yes'),
      ),
    ),
  )
  out.push(
    await p('customers.del', () =>
      expectOk(
        'DELETE /v1/customers/:id',
        () => stripe.customers.del(customer.id),
        r => (r.deleted === true ? works() : differs('delete did not return deleted: true', 'yes')),
      ),
    ),
  )

  const someCustomer = (await stripe.customers.list({ limit: 1 })).data[0].id
  const prices = await stripe.prices.list({ limit: 10 })
  const seeded = prices.data.find(pr => pr.unit_amount === 2000)
  out.push(
    await p('seeded recurring price keeps recurring', async () =>
      seeded?.type === 'recurring' && seeded?.recurring?.interval === 'month'
        ? works()
        : differs(
            `seed asked for recurring.interval=month, got type=${seeded?.type} recurring=${JSON.stringify(seeded?.recurring)}`,
            'no',
          ),
    ),
  )
  out.push(
    await p('prices.create recurring', () =>
      expectOk(
        'POST /v1/prices',
        () =>
          stripe.prices.create({
            product: seeded.product,
            currency: 'usd',
            unit_amount: 900,
            recurring: { interval: 'month' },
          }),
        price =>
          price.type === 'recurring' && price.recurring?.interval === 'month'
            ? shapeResult('stripe', 'price', price, 'prices.create')
            : differs(
                `created price type=${price.type} recurring=${JSON.stringify(price.recurring)}`,
                'no',
              ),
      ),
    ),
  )
  out.push(
    await p('expand[] on retrieve (prices.retrieve expand product)', () =>
      expectOk(
        'GET /v1/prices/:id?expand[0]=product',
        () => stripe.prices.retrieve(seeded.id, { expand: ['product'] }),
        price =>
          typeof price.product === 'object' && price.product !== null
            ? works()
            : differs(
                `expand: ['product'] ignored: product is ${JSON.stringify(price.product)} (the SDK sends expand[0]=product)`,
                'yes',
              ),
      ),
    ),
  )
  out.push(
    await p('expand[] on create (POST body expand)', () =>
      expectOk(
        'POST /v1/payment_intents (body expand[0]=customer)',
        () =>
          stripe.paymentIntents.create({
            amount: 500,
            currency: 'usd',
            customer: someCustomer,
            expand: ['customer'],
          }),
        pi =>
          typeof pi.customer === 'object' && pi.customer !== null
            ? works()
            : differs(
                `expand in the POST body ignored: customer is ${JSON.stringify(pi.customer)}`,
                'yes',
              ),
      ),
    ),
  )
  out.push(
    await p('expand data.* on list', () =>
      expectOk(
        'GET /v1/prices?expand[0]=data.product',
        () => stripe.prices.list({ limit: 1, expand: ['data.product'] }),
        list =>
          typeof list.data[0]?.product === 'object'
            ? works()
            : differs(
                `expand: ['data.product'] ignored on list: product is ${JSON.stringify(list.data[0]?.product)}`,
                'yes',
              ),
      ),
    ),
  )
  out.push(
    await p('paymentIntents.create + confirm', () =>
      expectOk(
        'POST /v1/payment_intents/:id/confirm',
        async () => {
          const pi = await stripe.paymentIntents.create({
            amount: 1000,
            currency: 'usd',
            payment_method_types: ['card'],
          })
          return stripe.paymentIntents.confirm(pi.id, { payment_method: 'pm_card_visa' })
        },
        pi =>
          pi.status === 'succeeded'
            ? shapeResult('stripe', 'payment_intent', pi, 'paymentIntents.confirm')
            : differs(`confirm left status=${pi.status}`, 'unknown'),
      ),
    ),
  )
  out.push(
    await p('checkout.sessions.create (subscription mode)', () =>
      expectOk(
        'POST /v1/checkout/sessions',
        () =>
          stripe.checkout.sessions.create({
            mode: 'subscription',
            line_items: [{ price: seeded.id, quantity: 1 }],
            success_url: 'http://probe:8080/success',
            cancel_url: 'http://probe:8080/cancel',
          }),
        s =>
          s.mode === 'subscription'
            ? shapeResult('stripe', 'checkout.session', s, 'checkout.sessions.create')
            : differs(`session mode=${s.mode}`, 'no'),
      ),
    ),
  )
  out.push(
    await p('subscriptions.create', () =>
      expectOk(
        'POST /v1/subscriptions',
        () =>
          stripe.subscriptions.create({ customer: someCustomer, items: [{ price: seeded.id }] }),
        s => shapeResult('stripe', 'subscription', s, 'subscriptions.create'),
      ),
    ),
  )
  out.push(
    await p('subscriptions.list', () =>
      expectOk(
        'GET /v1/subscriptions',
        () => stripe.subscriptions.list({ limit: 1 }),
        () => works(),
      ),
    ),
  )
  out.push(
    await p('billingPortal.sessions.create', () =>
      expectOk(
        'POST /v1/billing_portal/sessions',
        () =>
          stripe.billingPortal.sessions.create({
            customer: someCustomer,
            return_url: 'http://probe:8080/account',
          }),
        s => (typeof s.url === 'string' ? works() : differs('portal session has no url', 'no')),
      ),
    ),
  )
  out.push(
    await p('invoices.list', () =>
      expectOk(
        'GET /v1/invoices',
        () => stripe.invoices.list({ limit: 1 }),
        () => works(),
      ),
    ),
  )
  out.push(
    await p('webhookEndpoints.create', () =>
      expectOk(
        'POST /v1/webhook_endpoints',
        () =>
          stripe.webhookEndpoints.create({
            url: 'http://probe:8080/stripe2',
            enabled_events: ['customer.created'],
          }),
        () => works(),
      ),
    ),
  )
  out.push(
    await p('webhook delivery verifies with stripe.webhooks.constructEvent', async () => {
      await stripe.customers.create({ email: 'hook@example.com' })
      const hit = await waitForDelivery('/stripe')
      if (!hit) return missing('customer.created webhook delivery to the seeded endpoint', 'no')
      try {
        const event = stripe.webhooks.constructEvent(
          hit.body,
          hit.headers['stripe-signature'],
          seed.webhooks[0].secret,
        )
        return event.type === 'customer.created'
          ? shapeResult('stripe', 'event', event, 'webhook event')
          : differs(`event type ${event.type}`, 'yes')
      } catch (err) {
        return differs(`constructEvent rejected the delivery: ${err.message}`, 'yes')
      }
    }),
  )
  out.push(
    await p('test helpers (test clocks drive subscription webhooks)', () =>
      expectOk(
        'POST /v1/test_helpers/test_clocks',
        () => stripe.testHelpers.testClocks.create({ frozen_time: 1_700_000_000 }),
        () => works(),
      ),
    ),
  )
  return out
}
