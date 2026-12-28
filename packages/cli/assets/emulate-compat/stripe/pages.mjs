// The fake hosted pages a Stripe session's `url` opens: Checkout (`/checkout/:id`, the URL Emulate's sessions carry)
// and the billing portal (`/p/session/:id`). Plain HTML forms a person or a browser-driving agent can complete. Paying
// in Checkout with a Stripe test card (4242 4242 4242 4242 succeeds; 4000 0000 0000 0341 attaches but every charge
// fails; 4000 0000 0000 0002 is declined) creates the customer (unless the session named one), the payment method,
// the subscription and its first invoice (or the payment), marks the session complete in Emulate, emits the events,
// and redirects to `success_url`. "US bank account" completes with `payment_status: 'unpaid'` and then settles,
// emitting `checkout.session.async_payment_succeeded`. The portal lists the customer's subscriptions and can cancel
// one at period end or resume it, then links back to `return_url`.
import { StripeError, mergeMetadata } from './params.mjs'
import {
  TEST_CARDS,
  TEST_CARD_NUMBERS,
  bankPaymentMethod,
  cardPaymentMethod,
  lineAmount,
} from './shapes.mjs'

/** @typedef {import('./ledger.mjs').StripeObject} StripeObject @typedef {import('./ledger.mjs').EmulatePort} EmulatePort */

/** @param {unknown} value */
const esc = value =>
  String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')

/** How many decimals Stripe reads in an amount of these currencies; every other one has 2 (docs.stripe.com/currencies). */
const DECIMALS = new Map([
  ...['BIF', 'CLP', 'DJF', 'GNF', 'JPY', 'KMF', 'KRW', 'MGA', 'PYG', 'RWF', 'VND', 'VUV', 'XAF', 'XOF', 'XPF'].map(
    code => /** @type {const} */ ([code, 0]),
  ),
  ...['BHD', 'JOD', 'KWD', 'OMR', 'TND'].map(code => /** @type {const} */ ([code, 3])),
])
const money = (amount, currency) => {
  const code = String(currency ?? '').toUpperCase()
  const decimals = DECIMALS.get(code) ?? 2
  return `${(amount / 10 ** decimals).toFixed(decimals)} ${code}`
}

/** @param {number} status @param {string} title @param {string} body */
function page(status, title, body) {
  const html =
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${esc(title)}</title></head>` +
    `<body><main><h1>${esc(title)}</h1>${body}<p><small>Kovo lab: a fake Stripe page, no real payment.</small></p></main></body></html>`
  return new Response(html, { status, headers: { 'content-type': 'text/html; charset=utf-8' } })
}

/** @param {string} location */
const redirect = location => new Response(null, { status: 303, headers: { location } })

/**
 * @param {{ ledger: import('./ledger.mjs').Ledger, subs: import('./subscriptions.mjs').Subscriptions,
 *   portals: Map<string, StripeObject>, now: () => number }} deps
 */
export function billingPages({ ledger, subs, portals, now }) {
  /** @param {EmulatePort} io @param {string} id */
  async function checkoutPage(io, id) {
    const session = await io.session(id)
    if (session === null)
      return page(404, 'Checkout session not found', '<p>This checkout session does not exist.</p>')
    if (session.status !== 'open')
      return page(
        200,
        'Checkout session closed',
        `<p>This checkout session is ${esc(session.status)}.</p>`,
      )
    const extra = ledger.sessions.get(id)
    const rows = []
    for (const li of extra?.line_items ?? []) {
      const price = await io.price(li.price)
      const every = price?.recurring
        ? ` every ${price.recurring.interval_count > 1 ? `${price.recurring.interval_count} ` : ''}${price.recurring.interval}`
        : ''
      const product = price === null ? null : await io.product(price.product)
      const name = price?.nickname ?? product?.name ?? li.price
      const amount = money(price === null ? 0 : lineAmount(price, li.quantity), price?.currency)
      rows.push(`<li>${esc(li.quantity)} × ${esc(name)}: ${esc(amount)}${esc(every)}</li>`)
    }
    const trial = extra?.subscription_data?.trial_period_days
    const email =
      session.customer === null
        ? `<p><label>Email <input name="email" type="email" value="${esc(session.customer_email)}"></label></p>`
        : ''
    const cancel =
      session.cancel_url === null ? '' : ` <a href="${esc(session.cancel_url)}">Cancel</a>`
    return page(
      200,
      session.mode === 'subscription' ? 'Subscribe' : 'Pay',
      `<ul>${rows.join('')}</ul>` +
        (trial === undefined ? '' : `<p>Free trial: ${esc(trial)} days.</p>`) +
        `<p>Total: ${esc(money(session.amount_total ?? 0, session.currency))}</p>` +
        `<form method="post" action="/checkout/${esc(id)}/complete">${email}` +
        '<fieldset><legend>Payment method</legend>' +
        '<p><label><input type="radio" name="method" value="card" checked> Card</label> ' +
        '<label>Card number <input name="card" value="4242 4242 4242 4242" autocomplete="off"></label></p>' +
        '<p><label><input type="radio" name="method" value="us_bank_account"> US bank account (settles after checkout)</label></p>' +
        `</fieldset><p><button type="submit">${session.mode === 'subscription' ? 'Subscribe' : 'Pay'}</button>${cancel}</p></form>`,
    )
  }

  const declined = (id, why) =>
    page(
      402,
      'Payment failed',
      `<p>${esc(why)}</p><p><a href="/checkout/${esc(id)}">Try another card</a></p>`,
    )

  /**
   * Complete a Checkout Session as the hosted page does.
   * @param {EmulatePort} io @param {string} id @param {URLSearchParams} form
   */
  async function completeCheckout(io, id, form) {
    const session = await io.session(id)
    if (session === null)
      return page(404, 'Checkout session not found', '<p>This checkout session does not exist.</p>')
    if (session.status !== 'open')
      return page(
        409,
        'Checkout session closed',
        `<p>This checkout session is ${esc(session.status)}.</p>`,
      )
    const extra = ledger.sessions.get(id)
    if (extra === undefined)
      throw new Error(`the layer did not see checkout session ${id} being created`)
    const email = form.get('email')?.trim() || extra.customer_email || null
    const bank = form.get('method') === 'us_bank_account'
    const at0 = now()
    let pm
    if (bank) pm = ledger.addMethod(bankPaymentMethod(at0, email), 'succeeds')
    else {
      const token = TEST_CARD_NUMBERS.get((form.get('card') ?? '').replaceAll(' ', ''))
      const card = token === undefined ? undefined : TEST_CARDS.get(token)
      if (card === undefined)
        return declined(
          id,
          'Your card number is incorrect. Use a Stripe test card such as 4242 4242 4242 4242.',
        )
      if (card.outcome === 'declined') return declined(id, 'Your card was declined.')
      if (card.outcome === 'charge_fails' && extra.mode === 'payment')
        return declined(id, 'Your card was declined.')
      pm = ledger.addMethod(cardPaymentMethod(card, at0, email), card.outcome)
    }
    let customer = session.customer === null ? null : await io.customer(session.customer)
    if (customer === null) {
      customer = await io.createCustomer(email === null ? {} : { email })
      ledger.emit('customer.created', customer)
    }
    const at = ledger.timeOf(customer.id)
    ledger.attach(pm.id, customer.id, at)
    let paid = !bank
    if (extra.mode === 'subscription') {
      const sd = extra.subscription_data
      const items = []
      const once = []
      for (const li of extra.line_items) {
        const price = await io.price(li.price)
        const into = price.recurring === null ? once : items
        into.push({ price, quantity: li.quantity, metadata: {} })
      }
      const days = Number(sd.trial_period_days ?? 0)
      const trialEnd =
        sd.trial_end !== undefined ? Number(sd.trial_end) : days > 0 ? at + days * 86_400 : null
      try {
        const sub = await subs.createFrom(io, {
          customer: customer.id,
          items,
          once,
          trialEnd,
          paymentMethod: pm.id,
          collection: 'charge_automatically',
          daysUntilDue: null,
          behavior: 'error_if_incomplete',
          metadata: mergeMetadata({}, sd.metadata),
          description: typeof sd.description === 'string' ? sd.description : null,
          at,
          created: 'incomplete_until_paid',
        })
        extra.subscription = sub.id
        extra.invoice = sub.latest_invoice
        if (ledger.invoices.get(sub.latest_invoice)?.amount_due === 0) paid = true
      } catch (error) {
        if (error instanceof StripeError && error.status === 402) return declined(id, error.message)
        throw error
      }
    } else if (extra.mode === 'payment' && (extra.amount_total ?? 0) > 0) {
      const created = await io.createPaymentIntent({
        amount: String(extra.amount_total),
        currency: extra.currency ?? 'usd',
        customer: customer.id,
        payment_method: pm.id,
      })
      extra.payment_intent = created.id
      ledger.intents.set(created.id, {
        payment_method: pm.id,
        last_payment_error: null,
        status: bank ? 'processing' : null,
      })
      if (!bank)
        ledger.emit('payment_intent.succeeded', await io.confirmPaymentIntent(created.id, pm.id))
    } else paid = true
    const free =
      extra.mode === 'setup' ||
      (extra.amount_total ?? 0) === 0 ||
      ledger.invoices.get(extra.invoice ?? '')?.amount_due === 0
    Object.assign(extra, {
      customer: customer.id,
      status: 'complete',
      payment_status: free ? 'no_payment_required' : paid ? 'paid' : 'unpaid',
      customer_details: {
        address: null,
        email,
        name: customer.name ?? null,
        phone: null,
        tax_exempt: 'none',
        tax_ids: [],
      },
    })
    await io.completeSession(id)
    ledger.emit('checkout.session.completed', await io.session(id))
    if (bank && !free) {
      if (extra.payment_intent !== null) {
        ledger.intents.set(extra.payment_intent, {
          payment_method: pm.id,
          last_payment_error: null,
          status: null,
        })
        ledger.emit(
          'payment_intent.succeeded',
          await io.confirmPaymentIntent(extra.payment_intent, pm.id),
        )
      }
      extra.payment_status = 'paid'
      ledger.emit('checkout.session.async_payment_succeeded', await io.session(id))
    }
    if (session.success_url === null)
      return page(200, 'Payment complete', '<p>Your payment was successful.</p>')
    return redirect(session.success_url.replaceAll('{CHECKOUT_SESSION_ID}', id))
  }

  /** @param {string} id */
  function portalPage(id) {
    const portal = portals.get(id)
    if (portal === undefined)
      return page(
        404,
        'Billing portal session not found',
        '<p>This portal session does not exist.</p>',
      )
    const rows = [...ledger.subscriptions.values()]
      .filter(
        s =>
          s.customer === portal.customer &&
          s.status !== 'canceled' &&
          s.status !== 'incomplete_expired',
      )
      .map(s => {
        const item = s.items.data[0]
        const ends =
          s.cancel_at === null
            ? ''
            : ` (cancels ${new Date(s.cancel_at * 1000).toISOString().slice(0, 10)})`
        const action = s.cancel_at_period_end || s.cancel_at !== null ? 'resume' : 'cancel'
        return (
          `<li>${esc(item.price.nickname ?? item.price.product)}: ${esc(s.status)}${esc(ends)} ` +
          `<form method="post" action="/p/session/${esc(id)}/${action}"><input type="hidden" name="subscription" value="${esc(s.id)}">` +
          `<button type="submit">${action === 'cancel' ? 'Cancel subscription' : 'Renew subscription'}</button></form></li>`
        )
      })
    const back =
      portal.return_url === null ? '' : `<p><a href="${esc(portal.return_url)}">Return</a></p>`
    return page(
      200,
      'Manage your subscription',
      `<ul>${rows.join('') || '<li>No active subscriptions.</li>'}</ul>${back}`,
    )
  }

  /**
   * A portal action: cancel at period end, or resume (undo the cancellation).
   * @param {EmulatePort} io @param {string} id @param {string} action @param {URLSearchParams} form
   */
  async function portalAction(io, id, action, form) {
    const portal = portals.get(id)
    if (portal === undefined)
      return page(
        404,
        'Billing portal session not found',
        '<p>This portal session does not exist.</p>',
      )
    const sub = ledger.subscriptions.get(form.get('subscription') ?? '')
    if (sub === undefined || sub.customer !== portal.customer)
      return page(404, 'Subscription not found', '<p>No such subscription for this customer.</p>')
    await subs.update(
      io,
      sub.id,
      action === 'cancel' ? { cancel_at_period_end: 'true' } : { cancel_at: '' },
    )
    return redirect(`/p/session/${id}`)
  }

  return { checkoutPage, completeCheckout, portalPage, portalAction }
}
