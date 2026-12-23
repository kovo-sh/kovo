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

/** @param {{ seed: any, waitForDelivery: (path: string) => Promise<any>, deliveries: any[] }} ctx */
export async function run({ seed, waitForDelivery, deliveries }) {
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
  // Stripe Billing, as a subscription app drives it: every call and webhook event below is one row.
  const billingSecret = seed.webhooks.find(w => w.url.endsWith('/stripe-billing')).secret
  /** The first verified event on the billing endpoint matching `type` and `match`, or null after a few seconds. */
  const eventOf = async (type, match = () => true, timeoutMs = 4_000) => {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      for (const d of deliveries.filter(d => d.path === '/stripe-billing')) {
        let event
        try {
          event = stripe.webhooks.constructEvent(
            d.body,
            d.headers['stripe-signature'],
            billingSecret,
          )
        } catch {
          continue
        }
        if (event.type === type && match(event)) return event
      }
      await new Promise(r => setTimeout(r, 100))
    }
    return null
  }
  /** A row for one webhook event: delivered, verified by constructEvent, and in Stripe's event shape. */
  const eventRow = (type, match, check = () => works()) =>
    p(`webhook ${type}`, async () => {
      const event = await eventOf(type, match)
      if (event === null)
        return missing(`${type} delivered and verified by stripe.webhooks.constructEvent`, 'no')
      const shape = shapeResult('stripe', 'event', event, `${type} event`)
      return shape.kind === 'works' ? check(event) : shape
    })
  /** Every verified event on the billing endpoint, in arrival order. */
  const billingEvents = () =>
    deliveries
      .filter(d => d.path === '/stripe-billing')
      .flatMap(d => {
        try {
          return [
            stripe.webhooks.constructEvent(d.body, d.headers['stripe-signature'], billingSecret),
          ]
        } catch {
          return []
        }
      })
  /**
   * A row checking Stripe's event order: from the first event `from` picks, each type of `order` arrives after the one
   * before it (other events may sit between).
   */
  const orderRow = (call, from, order) =>
    p(call, async () => {
      const deadline = Date.now() + 4_000
      let types = []
      while (Date.now() < deadline) {
        const events = billingEvents()
        const first = events.findIndex(from)
        types = first < 0 ? [] : events.slice(first).map(e => e.type)
        let at = -1
        const seen = order.every(type => (at = types.indexOf(type, at + 1)) >= 0)
        if (seen) return works()
        await new Promise(r => setTimeout(r, 100))
      }
      if (types.length === 0) return missing(`the events of ${call} on the webhook endpoint`, 'no')
      return differs(`arrived ${types.filter(t => order.includes(t)).join(' → ')}`, 'yes')
    })
  /** Run `fn` only when every value it needs exists; else a row saying which earlier step failed. */
  const after = (needs, fn) => async () =>
    needs.every(v => v !== undefined && v !== null)
      ? fn()
      : differs('an earlier step this call needs failed', 'unknown')

  let session
  out.push(
    await p('checkout.sessions.create (subscription mode)', () =>
      expectOk(
        'POST /v1/checkout/sessions',
        () =>
          stripe.checkout.sessions.create({
            mode: 'subscription',
            line_items: [{ price: seeded.id, quantity: 1 }],
            success_url: 'http://probe:8080/success?session_id={CHECKOUT_SESSION_ID}',
            cancel_url: 'http://probe:8080/cancel',
            allow_promotion_codes: true,
            customer_email: 'checkout@example.com',
            metadata: { userId: 'u1' },
            subscription_data: { trial_period_days: 14, metadata: { userId: 'u1' } },
          }),
        s => {
          session = s
          if (s.mode !== 'subscription') return differs(`session mode=${s.mode}`, 'no')
          if (s.allow_promotion_codes !== true)
            return differs(`allow_promotion_codes=${s.allow_promotion_codes}`, 'no')
          return shapeResult('stripe', 'checkout.session', s, 'checkout.sessions.create')
        },
      ),
    ),
  )
  out.push(
    await p(
      'checkout hosted page completes with a test card',
      after([session?.url], async () => {
        const page = await fetch(session.url)
        if (!page.ok) return differs(`the session url answered ${page.status}`, 'no')
        const done = await fetch(new URL(`/checkout/${session.id}/complete`, session.url), {
          method: 'POST',
          redirect: 'manual',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            email: 'checkout@example.com',
            method: 'card',
            card: '4242424242424242',
          }),
        })
        const location = done.headers.get('location') ?? ''
        return location.includes(session.id)
          ? works()
          : differs(`completing answered ${done.status} location=${location}`, 'no')
      }),
    ),
  )
  let checkoutSub
  out.push(
    await p(
      'checkout.sessions.retrieve (completed, expand subscription)',
      after([session], () =>
        expectOk(
          'GET /v1/checkout/sessions/:id',
          () => stripe.checkout.sessions.retrieve(session.id, { expand: ['subscription'] }),
          s => {
            checkoutSub = s.subscription
            if (s.status !== 'complete') return differs(`status=${s.status}`, 'no')
            if (typeof s.subscription !== 'object' || s.subscription?.status !== 'trialing')
              return differs(`subscription=${JSON.stringify(s.subscription)?.slice(0, 80)}`, 'no')
            return s.subscription.metadata?.userId === 'u1'
              ? works()
              : differs('subscription_data.metadata lost', 'no')
          },
        ),
      ),
    ),
  )
  out.push(
    await eventRow(
      'checkout.session.completed',
      e => e.data.object.id === session?.id,
      e =>
        typeof e.data.object.subscription === 'string'
          ? works()
          : differs('the completed session names no subscription', 'no'),
    ),
  )

  out.push(
    await orderRow(
      'webhook order: Checkout completion (subscription, invoice events, then checkout.session.completed)',
      e => e.type === 'customer.subscription.created' && e.data.object.id === checkoutSub?.id,
      [
        'customer.subscription.created',
        'invoice.created',
        'invoice.finalized',
        'invoice.paid',
        'checkout.session.completed',
      ],
    ),
  )
  let paySession
  out.push(
    await p('checkout.sessions.create (payment mode)', () =>
      expectOk(
        'POST /v1/checkout/sessions',
        () =>
          stripe.checkout.sessions.create({
            mode: 'payment',
            line_items: [{ price: seeded.id, quantity: 2 }],
            success_url: 'http://probe:8080/paid',
          }),
        s => {
          paySession = s
          return s.mode === 'payment' && s.amount_total === 4000
            ? works()
            : differs(`mode=${s.mode} amount_total=${s.amount_total}`, 'no')
        },
      ),
    ),
  )
  out.push(
    await p(
      'checkout hosted page: bank debit settles after completion',
      after([paySession?.url], async () => {
        const done = await fetch(new URL(`/checkout/${paySession.id}/complete`, paySession.url), {
          method: 'POST',
          redirect: 'manual',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ email: 'pay@example.com', method: 'us_bank_account' }),
        })
        if (done.status !== 303 && done.status !== 302)
          return differs(`completing answered ${done.status}`, 'no')
        const settled = await stripe.checkout.sessions.retrieve(paySession.id, {
          expand: ['payment_intent'],
        })
        const intent = settled.payment_intent
        return settled.status === 'complete' &&
          settled.payment_status === 'paid' &&
          intent?.status === 'succeeded'
          ? works()
          : differs(
              `session status=${settled.status} payment_status=${settled.payment_status} intent=${intent?.status}`,
              'yes',
            )
      }),
    ),
  )
  out.push(
    await eventRow(
      'checkout.session.async_payment_succeeded',
      e => e.data.object.id === paySession?.id,
      e =>
        e.data.object.payment_status === 'paid'
          ? works()
          : differs(`payment_status=${e.data.object.payment_status}`, 'no'),
    ),
  )

  // A customer with a card on file, and a subscription charged to it.
  let payer
  let card
  out.push(
    await p('paymentMethods.attach (pm_card_visa) + customers.update default', async () => {
      payer = await stripe.customers.create({ email: 'payer@example.com', name: 'Payer' })
      return expectOk(
        'POST /v1/payment_methods/:id/attach',
        async () => {
          card = await stripe.paymentMethods.attach('pm_card_visa', { customer: payer.id })
          return stripe.customers.update(payer.id, {
            invoice_settings: { default_payment_method: card.id },
          })
        },
        c =>
          c.invoice_settings?.default_payment_method === card.id
            ? shapeResult('stripe', 'payment_method', card, 'paymentMethods.attach')
            : differs(`invoice_settings=${JSON.stringify(c.invoice_settings)}`, 'no'),
      )
    }),
  )
  let sub
  out.push(
    await p('subscriptions.create', () =>
      expectOk(
        'POST /v1/subscriptions',
        () =>
          stripe.subscriptions.create({
            customer: payer?.id ?? someCustomer,
            items: [{ price: seeded.id }],
            metadata: { plan: 'pro' },
          }),
        s => {
          sub = s
          if (s.status !== 'active') return differs(`status=${s.status}`, 'no')
          return shapeResult('stripe', 'subscription', s, 'subscriptions.create')
        },
      ),
    ),
  )
  out.push(
    await p(
      'subscriptions.retrieve (expand latest_invoice, customer, default_payment_method)',
      after([sub], () =>
        expectOk(
          'GET /v1/subscriptions/:id',
          () =>
            stripe.subscriptions.retrieve(sub.id, {
              expand: ['latest_invoice', 'customer', 'default_payment_method'],
            }),
          s =>
            s.latest_invoice?.status === 'paid' &&
            s.customer?.id === payer.id &&
            s.items.data[0].current_period_end > s.items.data[0].current_period_start
              ? works()
              : differs(
                  `latest_invoice=${s.latest_invoice?.status} customer=${typeof s.customer}`,
                  'no',
                ),
        ),
      ),
    ),
  )
  out.push(
    await p(
      'subscriptions.list (customer, status, price, limit, starting_after, expand data.customer)',
      after([sub], () =>
        expectOk(
          'GET /v1/subscriptions',
          async () => {
            await stripe.subscriptions.create({ customer: payer.id, items: [{ price: seeded.id }] })
            const page1 = await stripe.subscriptions.list({
              customer: payer.id,
              status: 'active',
              price: seeded.id,
              limit: 1,
              expand: ['data.customer'],
            })
            const page2 = await stripe.subscriptions.list({
              customer: payer.id,
              limit: 1,
              starting_after: page1.data[0].id,
            })
            return { page1, page2 }
          },
          ({ page1, page2 }) =>
            page1.has_more &&
            page1.data[0].customer?.id === payer.id &&
            page2.data.length === 1 &&
            page2.data[0].id !== page1.data[0].id
              ? works()
              : differs(
                  `page1=${page1.data.length} has_more=${page1.has_more} page2=${page2.data.length}`,
                  'no',
                ),
        ),
      ),
    ),
  )
  const update = (call, params, check) =>
    p(
      call,
      after([sub], () =>
        expectOk(
          'POST /v1/subscriptions/:id',
          () => stripe.subscriptions.update(sub.id, params),
          check,
        ),
      ),
    )
  out.push(
    await update(
      'subscriptions.update cancel_at_period_end',
      { cancel_at_period_end: true, proration_behavior: 'none' },
      s =>
        s.cancel_at_period_end === true && s.cancel_at === s.items.data[0].current_period_end
          ? works()
          : differs(`cancel_at=${s.cancel_at}`, 'no'),
    ),
  )
  out.push(
    await eventRow(
      'customer.subscription.updated',
      e =>
        e.data.object.id === sub?.id &&
        'cancel_at_period_end' in (e.data.previous_attributes ?? {}),
    ),
  )
  out.push(
    await p(
      'subscriptions.update cancel_at (set, then null)',
      after([sub], async () => {
        const at = sub.items.data[0].current_period_end + 86_400
        const set = await stripe.subscriptions.update(sub.id, { cancel_at: at })
        const cleared = await stripe.subscriptions.update(sub.id, {
          cancel_at: null,
          cancel_at_period_end: false,
        })
        return set.cancel_at === at && cleared.cancel_at === null
          ? works()
          : differs(`set=${set.cancel_at} cleared=${cleared.cancel_at}`, 'no')
      }),
    ),
  )
  out.push(
    await p(
      'subscriptions.update pause_collection (void, then cleared)',
      after([sub], async () => {
        const paused = await stripe.subscriptions.update(sub.id, {
          pause_collection: { behavior: 'void' },
        })
        const resumed = await stripe.subscriptions.update(sub.id, { pause_collection: '' })
        return paused.pause_collection?.behavior === 'void' && resumed.pause_collection === null
          ? works()
          : differs(
              `paused=${JSON.stringify(paused.pause_collection)} resumed=${JSON.stringify(resumed.pause_collection)}`,
              'no',
            )
      }),
    ),
  )
  let premium
  out.push(
    await p(
      'subscriptions.update items price change (proration_behavior none) + metadata',
      after([sub], async () => {
        premium = await stripe.prices.create({
          product: seeded.product,
          currency: 'usd',
          unit_amount: 5000,
          recurring: { interval: 'month' },
        })
        const s = await stripe.subscriptions.update(sub.id, {
          items: [{ id: sub.items.data[0].id, price: premium.id }],
          proration_behavior: 'none',
          metadata: { plan: 'premium' },
        })
        return s.items.data[0].price.id === premium.id && s.metadata.plan === 'premium'
          ? works()
          : differs('price or metadata unchanged', 'no')
      }),
    ),
  )
  out.push(
    await update(
      'subscriptions.update billing_cycle_anchor now',
      { billing_cycle_anchor: 'now', proration_behavior: 'none' },
      s =>
        s.latest_invoice !== sub?.latest_invoice
          ? works()
          : differs('no new invoice for the new cycle', 'no'),
    ),
  )
  out.push(
    await eventRow(
      'invoice.paid',
      e => e.data.object.parent?.subscription_details?.subscription === sub?.id,
      e => shapeResult('stripe', 'invoice', e.data.object, 'invoice.paid object'),
    ),
  )

  let invoice
  out.push(
    await p(
      'invoices.list (subscription, status, limit)',
      after([sub], () =>
        expectOk(
          'GET /v1/invoices',
          () => stripe.invoices.list({ subscription: sub.id, status: 'paid', limit: 10 }),
          list => {
            invoice = list.data[0]
            return list.data.length >= 2
              ? shapeResult('stripe', 'invoice', invoice, 'invoices.list')
              : differs(`${list.data.length} invoices`, 'no')
          },
        ),
      ),
    ),
  )
  out.push(
    await p(
      'invoices.retrieve',
      after([invoice], () =>
        expectOk(
          'GET /v1/invoices/:id',
          () => stripe.invoices.retrieve(invoice.id),
          i => (i.id === invoice.id ? works() : differs('other invoice', 'no')),
        ),
      ),
    ),
  )
  let payment
  out.push(
    await p(
      'invoicePayments.list (invoice)',
      after([invoice], () =>
        expectOk(
          'GET /v1/invoice_payments',
          () => stripe.invoicePayments.list({ invoice: invoice.id }),
          list => {
            payment = list.data[0]
            return payment?.status === 'paid'
              ? shapeResult('stripe', 'invoice_payment', payment, 'invoicePayments.list')
              : differs(`payments=${list.data.length}`, 'no')
          },
        ),
      ),
    ),
  )
  out.push(
    await p(
      'paymentIntents.retrieve (an invoice payment)',
      after([payment], () =>
        expectOk(
          'GET /v1/payment_intents/:id',
          () => stripe.paymentIntents.retrieve(payment.payment.payment_intent),
          pi =>
            pi.status === 'succeeded' && pi.payment_method === card.id
              ? works()
              : differs(`status=${pi.status} pm=${pi.payment_method}`, 'no'),
        ),
      ),
    ),
  )
  out.push(
    await p(
      'paymentMethods.list (customer, type card)',
      after([payer], () =>
        expectOk(
          'GET /v1/payment_methods',
          () => stripe.paymentMethods.list({ customer: payer.id, type: 'card' }),
          list =>
            list.data.length === 1 && list.data[0].card?.last4 === '4242'
              ? works()
              : differs(`${list.data.length} payment methods`, 'no'),
        ),
      ),
    ),
  )

  let schedule
  out.push(
    await p(
      'subscriptionSchedules.create (from_subscription)',
      after([sub], () =>
        expectOk(
          'POST /v1/subscription_schedules',
          () => stripe.subscriptionSchedules.create({ from_subscription: sub.id }),
          s => {
            schedule = s
            return s.subscription === sub.id
              ? shapeResult('stripe', 'subscription_schedule', s, 'subscriptionSchedules.create')
              : differs(`subscription=${s.subscription}`, 'no')
          },
        ),
      ),
    ),
  )
  out.push(
    await p(
      'subscriptionSchedules.update (phases)',
      after([schedule], () =>
        expectOk(
          'POST /v1/subscription_schedules/:id',
          () =>
            stripe.subscriptionSchedules.update(schedule.id, {
              phases: [
                {
                  items: [{ price: premium.id, quantity: 1 }],
                  start_date: schedule.phases[0].start_date,
                  end_date: schedule.phases[0].end_date,
                },
                { items: [{ price: seeded.id, quantity: 1 }], iterations: 1 },
              ],
              end_behavior: 'release',
            }),
          s =>
            s.phases.length === 2 && s.phases[1].start_date === schedule.phases[0].end_date
              ? works()
              : differs(`${s.phases.length} phases`, 'no'),
        ),
      ),
    ),
  )
  out.push(
    await p(
      'subscriptionSchedules.retrieve',
      after([schedule], () =>
        expectOk(
          'GET /v1/subscription_schedules/:id',
          () => stripe.subscriptionSchedules.retrieve(schedule.id),
          s =>
            s.id === schedule.id && s.status === 'active'
              ? works()
              : differs(`status=${s.status}`, 'no'),
        ),
      ),
    ),
  )
  out.push(
    await p(
      'subscriptionSchedules.release',
      after([schedule], () =>
        expectOk(
          'POST /v1/subscription_schedules/:id/release',
          () => stripe.subscriptionSchedules.release(schedule.id),
          s =>
            s.status === 'released' && s.released_subscription === sub.id
              ? works()
              : differs(`status=${s.status}`, 'no'),
        ),
      ),
    ),
  )

  // An invoice sent for payment, then voided.
  out.push(
    await p(
      'invoices.voidInvoice',
      after([payer], async () => {
        const billed = await stripe.subscriptions.create({
          customer: payer.id,
          items: [{ price: seeded.id }],
          collection_method: 'send_invoice',
          days_until_due: 30,
        })
        return expectOk(
          'POST /v1/invoices/:id/void',
          () => stripe.invoices.voidInvoice(billed.latest_invoice),
          i => (i.status === 'void' ? works() : differs(`status=${i.status}`, 'no')),
        )
      }),
    ),
  )
  out.push(await eventRow('invoice.voided'))

  let portalUrl
  out.push(
    await p('billingPortal.sessions.create', () =>
      expectOk(
        'POST /v1/billing_portal/sessions',
        () =>
          stripe.billingPortal.sessions.create({
            customer: payer?.id ?? someCustomer,
            return_url: 'http://probe:8080/account',
          }),
        s => {
          portalUrl = s.url
          return typeof s.url === 'string'
            ? shapeResult('stripe', 'billing_portal.session', s, 'billingPortal.sessions.create')
            : differs('portal session has no url', 'no')
        },
      ),
    ),
  )
  out.push(
    await p(
      'hosted Checkout and portal urls open on the vendor hosts (checkout.stripe.com, billing.stripe.com)',
      after([portalUrl], async () => {
        const open = await stripe.checkout.sessions.create({
          mode: 'subscription',
          line_items: [{ price: seeded.id, quantity: 1 }],
          success_url: 'http://probe:8080/success',
        })
        for (const [url, host] of [
          [open.url, 'checkout.stripe.com'],
          [portalUrl, 'billing.stripe.com'],
        ]) {
          if (new URL(url).hostname !== host) return differs(`a hosted page url is ${url}`, 'yes')
          const page = await fetch(url)
          if (!page.ok) return differs(`${url} answered ${page.status}`, 'no')
        }
        return works()
      }),
    ),
  )
  out.push(
    await p('accounts.retrieve', () =>
      expectOk(
        'GET /v1/account',
        () => stripe.accounts.retrieve(),
        a => shapeResult('stripe', 'account', a, 'accounts.retrieve'),
      ),
    ),
  )
  out.push(
    await p(
      'subscriptions.cancel',
      after([sub], () =>
        expectOk(
          'DELETE /v1/subscriptions/:id',
          () => stripe.subscriptions.cancel(sub.id),
          s => (s.status === 'canceled' ? works() : differs(`status=${s.status}`, 'no')),
        ),
      ),
    ),
  )
  out.push(await eventRow('customer.subscription.deleted', e => e.data.object.id === sub?.id))
  out.push(
    await p('auth: made-up secret key refused on Billing routes', () =>
      expectRefused('subscriptions.list', () => client(bogus('sk_test_')).subscriptions.list()),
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
        e =>
          String(e.secret).startsWith('whsec_')
            ? shapeResult('stripe', 'webhook_endpoint', e, 'webhookEndpoints.create')
            : differs('no signing secret', 'no'),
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
    await p(
      'webhook retry: a failed delivery is retried (pending_webhooks counts it until it lands)',
      async () => {
        const path = '/stripe-retry/fail-once'
        const endpoint = await stripe.webhookEndpoints
          .create({ url: `http://probe:8080${path}`, enabled_events: ['customer.created'] })
          .catch(() => null)
        if (endpoint === null) return missing('POST /v1/webhook_endpoints', 'no')
        await stripe.customers.create({ email: 'retry@example.com' })
        const deadline = Date.now() + 8_000
        let hits = []
        while (Date.now() < deadline && hits.length < 2) {
          hits = deliveries.filter(d => d.path === path)
          await new Promise(r => setTimeout(r, 100))
        }
        if (hits.length < 2)
          return differs(`${hits.length} delivery attempt(s) after a 500; Stripe retries`, 'yes')
        const [first, retry] = hits.map(d =>
          stripe.webhooks.constructEvent(d.body, d.headers['stripe-signature'], endpoint.secret),
        )
        if (retry.id !== first.id) return differs('the retry is a different event', 'no')
        if (first.pending_webhooks < 1)
          return differs(
            `pending_webhooks=${first.pending_webhooks} while a delivery is owed`,
            'no',
          )
        for (let i = 0; i < 20; i++) {
          if ((await stripe.events.retrieve(first.id)).pending_webhooks === 0) return works()
          await new Promise(r => setTimeout(r, 100))
        }
        return differs('pending_webhooks never reached 0 after the retry landed', 'no')
      },
    ),
  )

  // Time: a test clock drives a trial's end, renewals and a declined renewal.
  const start = Math.floor(Date.now() / 1000)
  let clock
  out.push(
    await p('test helpers (test clocks drive subscription webhooks)', () =>
      expectOk(
        'POST /v1/test_helpers/test_clocks',
        () => stripe.testHelpers.testClocks.create({ frozen_time: start, name: 'probe' }),
        c => {
          clock = c
          return shapeResult('stripe', 'test_helpers.test_clock', c, 'testClocks.create')
        },
      ),
    ),
  )
  let clocked
  let trialSub
  const advance = async to => {
    await stripe.testHelpers.testClocks.advance(clock.id, { frozen_time: to })
    for (let i = 0; i < 50; i++) {
      if ((await stripe.testHelpers.testClocks.retrieve(clock.id)).status === 'ready') return
      await new Promise(r => setTimeout(r, 100))
    }
  }
  out.push(
    await p(
      'test clock: a trial ends and the first period is charged',
      after([clock], async () => {
        clocked = await stripe.customers.create({
          email: 'clock@example.com',
          test_clock: clock.id,
          payment_method: 'pm_card_visa',
          invoice_settings: { default_payment_method: 'pm_card_visa' },
        })
        trialSub = await stripe.subscriptions.create({
          customer: clocked.id,
          items: [{ price: seeded.id }],
          trial_period_days: 7,
        })
        if (trialSub.status !== 'trialing') return differs(`status=${trialSub.status}`, 'no')
        await advance(start + 8 * 86_400)
        const s = await stripe.subscriptions.retrieve(trialSub.id, { expand: ['latest_invoice'] })
        return s.status === 'active' &&
          s.latest_invoice.status === 'paid' &&
          s.latest_invoice.amount_paid === 2000
          ? works()
          : differs(`status=${s.status} invoice=${s.latest_invoice?.status}`, 'no')
      }),
    ),
  )
  /** The first `type` event about a subscription-cycle invoice of the clocked subscription (`invoice` id if given). */
  const cycleInvoice = (type, invoice) => e =>
    e.type === type &&
    e.data.object.billing_reason === 'subscription_cycle' &&
    e.data.object.parent?.subscription_details?.subscription === trialSub?.id &&
    (invoice === undefined || e.data.object.id === invoice)
  out.push(
    await orderRow(
      'webhook order: a trial ends (invoice.created, invoice.finalized, invoice.paid, then customer.subscription.updated)',
      cycleInvoice('invoice.created'),
      ['invoice.created', 'invoice.finalized', 'invoice.paid', 'customer.subscription.updated'],
    ),
  )
  let declined
  out.push(
    await p(
      'test clock: a declined renewal makes the subscription past_due',
      after([trialSub], async () => {
        const failing = await stripe.paymentMethods.attach('pm_card_chargeCustomerFail', {
          customer: clocked.id,
        })
        await stripe.customers.update(clocked.id, {
          invoice_settings: { default_payment_method: failing.id },
        })
        const s0 = await stripe.subscriptions.retrieve(trialSub.id)
        await advance(s0.items.data[0].current_period_end + 3600)
        const s = await stripe.subscriptions.retrieve(trialSub.id, { expand: ['latest_invoice'] })
        declined = s.latest_invoice?.id
        return s.status === 'past_due' && s.latest_invoice.status === 'open'
          ? works()
          : differs(`status=${s.status} invoice=${s.latest_invoice?.status}`, 'no')
      }),
    ),
  )
  out.push(await eventRow('invoice.payment_failed', e => e.data.object.customer === clocked?.id))
  out.push(
    await orderRow(
      'webhook order: a declined renewal (invoice.created, invoice.finalized, invoice.payment_failed, then customer.subscription.updated)',
      e => declined !== undefined && cycleInvoice('invoice.created', declined)(e),
      [
        'invoice.created',
        'invoice.finalized',
        'invoice.payment_failed',
        'customer.subscription.updated',
      ],
    ),
  )
  out.push(
    await p(
      'ids: <prefix>_ + alphanumerics (customers, products, prices, checkout sessions)',
      async () => {
        const ids = [
          ...(await stripe.customers.list({ limit: 100 })).data.map(o => o.id),
          ...(await stripe.products.list({ limit: 100 })).data.map(o => o.id),
          ...(await stripe.prices.list({ limit: 100 })).data.map(o => o.id),
          ...[session?.id, paySession?.id].filter(id => typeof id === 'string'),
        ]
        const odd = ids.filter(id => !/^[a-z]+_[A-Za-z0-9]+$/.test(id))
        return odd.length === 0
          ? works()
          : differs(
              `${odd.length} of ${ids.length} ids are not <prefix>_ + alphanumerics: ${odd[0]}`,
              'yes',
            )
      },
    ),
  )
  return out
}
