// Checkout with inline prices, paid as a browser pays it, seen through Stripe's own library.
import {
  ORIGIN,
  finish,
  receiver,
  refusal,
  startLab,
  stripeClient,
  stripeSeed,
} from './lab-in-container.mjs'

const hooks = await receiver()
const lab = await startLab({ stripe: stripeSeed() })
const stripe = stripeClient()
const urls = { success_url: 'http://app-a.test/ok', cancel_url: 'http://app-a.test/no' }

/** Create, pay on the hosted page, and read back what an app reads. */
async function buy(mode, line_items) {
  const session = await stripe.checkout.sessions.create({ mode, line_items, ...urls })
  const page = await (await fetch(`${ORIGIN}/checkout/${session.id}`)).text()
  const paid = await fetch(`${ORIGIN}/checkout/${session.id}/complete`, {
    method: 'POST',
    body: new URLSearchParams({
      email: 'buyer@example.com',
      method: 'card',
      card: '4242424242424242',
    }),
    redirect: 'manual',
  })
  const event = await hooks.got('checkout.session.completed', s => s.id === session.id)
  const read = await stripe.checkout.sessions.retrieve(session.id, {
    expand: ['line_items.data.price.product', 'payment_intent', 'subscription'],
  })
  const lines = await stripe.checkout.sessions.listLineItems(session.id)
  return {
    session,
    page,
    landed: paid.headers.get('location'),
    hook: event.data.object,
    read,
    lines,
  }
}

const mug = {
  price_data: {
    currency: 'usd',
    unit_amount: 1999,
    product_data: { name: 'Mug', description: 'Blue', metadata: { sku: 'mug-1' } },
  },
  quantity: 2,
}
const yen = {
  price_data: { currency: 'jpy', unit_amount: 500, product_data: { name: 'Pen' } },
  quantity: 3,
}
const plan = {
  price_data: {
    currency: 'eur',
    unit_amount: 900,
    recurring: { interval: 'year' },
    product_data: { name: 'Team plan' },
  },
  quantity: 4,
}
const noAmount = { price_data: { currency: 'usd', product_data: { name: 'Mug' } }, quantity: 1 }
finish({
  once: await buy('payment', [mug]),
  yen: await buy('payment', [yen]),
  yearly: await buy('subscription', [plan]),
  noAmount: await refusal(
    stripe.checkout.sessions.create({ mode: 'payment', line_items: [noAmount], ...urls }),
  ),
  forged: await refusal(
    stripeClient('sk_test_forged').checkout.sessions.create({
      mode: 'payment',
      line_items: [mug],
      ...urls,
    }),
  ),
  signedEvents: hooks.events.map(e => e.type),
})
await lab.stop()
