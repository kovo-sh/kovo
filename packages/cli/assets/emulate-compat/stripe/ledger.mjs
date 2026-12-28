// The fake Stripe Billing state the layer keeps beside Emulate. Emulate keeps customers, products, prices, payment
// intents and checkout sessions; the ledger adds what Emulate drops from them (a price's `recurring`, a customer's
// `test_clock` and default payment method, a session's subscription and amounts) and owns every Billing object
// Emulate lacks: payment methods, invoices, invoice payments and test clocks (subscriptions and schedules are in
// `subscriptions.mjs`, on top of this ledger). Every change queues its Stripe event (`emit`); the route that made the
// change publishes the queue (`flush`) once it is done, so each event carries the object as it was at that step.
import { StripeError, newId, replaceEntries } from './params.mjs'
import {
  DAY_S,
  TEST_CARDS,
  cardPaymentMethod,
  fillMissing,
  invoice as invoiceShape,
  invoiceLine,
  invoicePayment,
  oneTimeLine,
  testClock,
} from './shapes.mjs'

/**
 * @typedef {Record<string, any>} StripeObject
 * @typedef {{
 *   customer: (id: string) => Promise<StripeObject | null>,
 *   customers: () => Promise<StripeObject[]>,
 *   price: (id: string) => Promise<StripeObject | null>,
 *   product: (id: string) => Promise<StripeObject | null>,
 *   createProduct: (fields: Record<string, string>) => Promise<StripeObject>,
 *   createPrice: (fields: Record<string, string>) => Promise<StripeObject>,
 *   createCustomer: (fields: Record<string, string>) => Promise<StripeObject>,
 *   createPaymentIntent: (fields: Record<string, string>) => Promise<StripeObject>,
 *   confirmPaymentIntent: (id: string, paymentMethod: string) => Promise<StripeObject>,
 *   paymentIntent: (id: string) => Promise<StripeObject | null>,
 *   session: (id: string) => Promise<StripeObject | null>,
 *   completeSession: (id: string) => Promise<void>,
 * }} EmulatePort Emulate's own Stripe objects, read and written on loopback, every one returned with the ledger's
 *   fields filled in
 * @typedef {{ type: string, object: StripeObject, previous: Record<string, unknown> | null, customer: string | null }}
 *   PendingEvent `customer`: whom the event is about, also when its object does not say (`customerOf`)
 * @typedef {{ test_clock: string | null, default_payment_method: string | null }} CustomerExtra
 * @typedef {{ recurring: { interval: string, interval_count: number } | null, lookup_key: string | null,
 *   nickname: string | null, unit_amount_decimal: string | null, tax_behavior: string, active: boolean }} PriceExtra
 *   `unit_amount_decimal`: only when it is no whole number; `active`: false for an inline price
 * @typedef {{ images: string[], tax_code: string | null, unit_label: string | null, default_price: string | null }}
 *   ProductExtra
 * @typedef {{ id: string, price: string, quantity: number, metadata: Record<string, string> }} SessionLine
 * @typedef {{ payment_method: string | null, last_payment_error: StripeObject | null, status: string | null }} IntentExtra
 * @typedef {{ mode: string, line_items: SessionLine[], subscription_data: Record<string, any>,
 *   allow_promotion_codes: boolean | null, client_reference_id: string | null, customer_email: string | null,
 *   currency: string | null, amount_subtotal: number | null, amount_total: number | null,
 *   customer: string | null, subscription: string | null, invoice: string | null, payment_intent: string | null,
 *   payment_status: string | null, status: string | null, customer_details: StripeObject | null }} SessionExtra
 */

/** What the ledger knows of a price it was told nothing about. @type {PriceExtra} */
const PLAIN_PRICE = {
  recurring: null,
  lookup_key: null,
  nickname: null,
  unit_amount_decimal: null,
  tax_behavior: 'unspecified',
  active: true,
}

/** Stripe's answer to a declined card. */
const DECLINED = 'Your card was declined.'
/** @param {string | null} paymentMethod */
const declineError = paymentMethod => ({
  code: 'card_declined',
  decline_code: 'generic_decline',
  doc_url: 'https://stripe.com/docs/error-codes/card-declined',
  message: DECLINED,
  payment_method: paymentMethod === null ? null : { id: paymentMethod, object: 'payment_method' },
  type: 'card_error',
})
export const cardDeclined = () =>
  new StripeError(402, DECLINED, {
    type: 'card_error',
    code: 'card_declined',
    decline_code: 'generic_decline',
  })

/** `previous_attributes`: the top-level fields of `before` that differ in `after`. @param {any} before @param {any} after */
export function changedFields(before, after) {
  /** @type {Record<string, unknown>} */
  const out = {}
  for (const key of Object.keys(after))
    if (JSON.stringify(before[key]) !== JSON.stringify(after[key])) out[key] = before[key] ?? null
  return out
}

/** @param {string} what @param {string} id @param {string} [param] */
export const noSuch = (what, id, param = 'id') =>
  new StripeError(404, `No such ${what}: '${id}'`, { code: 'resource_missing', param })

/**
 * @param {{ now: () => number, checkoutTtl: number, checkoutOrigin: string | null }} opts `now`: real unix seconds;
 *   `checkoutOrigin`: where a browser opens the hosted Checkout page (`https://checkout.stripe.com` when the lab routes
 *   that host to the layer; null keeps the seed URL Emulate writes)
 */
export function createLedger({ now, checkoutTtl, checkoutOrigin }) {
  /** @type {Map<string, CustomerExtra>} */
  const customers = new Map()
  /** @type {Map<string, PriceExtra>} */
  const prices = new Map()
  /** @type {Map<string, ProductExtra>} */
  const products = new Map()
  /** @type {Map<string, IntentExtra>} */
  const intents = new Map()
  /** @type {Map<string, SessionExtra>} */
  const sessions = new Map()
  /** @type {Map<string, StripeObject>} */
  const methods = new Map()
  /** @type {Map<string, import('./shapes.mjs').CardOutcome>} */
  const outcomes = new Map()
  /** @type {Map<string, StripeObject>} */
  const clocks = new Map()
  /** @type {Map<string, StripeObject>} */
  const invoices = new Map()
  /** @type {Map<string, StripeObject>} */
  const payments = new Map()
  /** @type {Map<string, StripeObject>} the subscriptions (`subscriptions.mjs` writes them) */
  const subscriptions = new Map()
  /** @type {PendingEvent[]} */
  const pending = []
  let invoiceNumber = 0

  const customerExtra = id =>
    customers.get(id) ?? { test_clock: null, default_payment_method: null }
  const setCustomer = (id, patch) => customers.set(id, { ...customerExtra(id), ...patch })

  /** @param {string} id @param {Partial<PriceExtra>} patch */
  const setPrice = (id, patch) => prices.set(id, { ...PLAIN_PRICE, ...prices.get(id), ...patch })

  /** The customer an object belongs to: an invoice payment names only its invoice. @param {StripeObject} object */
  const customerOf = object => {
    if (object.object === 'customer') return object.id
    if (object.object === 'invoice_payment') return invoices.get(object.invoice)?.customer ?? null
    return typeof object.customer === 'string' ? object.customer : null
  }

  /** Queue an event with a snapshot of `object` as it is now. */
  const emit = (type, object, previous = null, customer = customerOf(object)) => {
    pending.push({ type, object: structuredClone(object), previous, customer })
  }

  /** The time of a customer's objects: its test clock's frozen time, else the real time. @param {string} customer */
  function timeOf(customer) {
    const clock = customerExtra(customer).test_clock
    return clock === null ? now() : clocks.get(clock).frozen_time
  }

  /** Fill Emulate's own objects in place (any depth) with the fields the ledger keeps for them. @param {unknown} node */
  function decorate(node) {
    if (Array.isArray(node)) return node.reduce((any, child) => decorate(child) || any, false)
    if (node === null || typeof node !== 'object') return false
    const obj = /** @type {StripeObject} */ (node)
    let changed = false
    for (const value of Object.values(obj))
      if (typeof value === 'object' && value !== null) changed = decorate(value) || changed
    switch (obj.object) {
      case 'customer':
        return decorateCustomer(obj) || changed
      case 'price':
        return decoratePrice(obj) || changed
      case 'product':
        return decorateProduct(obj) || changed
      case 'payment_intent':
        return decorateIntent(obj) || changed
      case 'checkout.session':
        return decorateSession(obj) || changed
      default:
        return changed
    }
  }

  function decorateCustomer(c) {
    if (c.deleted === true) return false
    const extra = customerExtra(c.id)
    const delinquent = [...subscriptions.values()].some(
      s => s.customer === c.id && (s.status === 'past_due' || s.status === 'unpaid'),
    )
    fillMissing(c, {
      address: null,
      balance: 0,
      currency: null,
      default_source: null,
      discount: null,
      // Stripe's prefix is 8 upper-case alphanumerics; Emulate's ids may carry `-` and `_`.
      invoice_prefix: [...c.id.slice(c.id.indexOf('_') + 1)]
        .filter(ch => /[A-Za-z0-9]/.test(ch))
        .slice(-8)
        .join('')
        .toUpperCase(),
      next_invoice_sequence: 1,
      phone: null,
      preferred_locales: [],
      shipping: null,
      tax_exempt: 'none',
    })
    c.delinquent = delinquent
    c.invoice_settings = {
      custom_fields: null,
      default_payment_method: extra.default_payment_method,
      footer: null,
      rendering_options: null,
    }
    c.test_clock = extra.test_clock
    return true
  }

  function decorateProduct(p) {
    const extra = products.get(p.id)
    if (extra === undefined) return false
    return fillMissing(p, {
      default_price: extra.default_price,
      images: extra.images,
      marketing_features: [],
      package_dimensions: null,
      shippable: null,
      statement_descriptor: null,
      tax_code: extra.tax_code,
      type: 'service',
      unit_label: extra.unit_label,
      updated: p.created,
      url: null,
    })
  }

  function decoratePrice(p) {
    const extra = prices.get(p.id) ?? PLAIN_PRICE
    fillMissing(p, {
      billing_scheme: 'per_unit',
      lookup_key: extra.lookup_key,
      nickname: extra.nickname,
      tax_behavior: extra.tax_behavior,
      tiers_mode: null,
      transform_quantity: null,
      unit_amount_decimal:
        extra.unit_amount_decimal ??
        (p.unit_amount === null || p.unit_amount === undefined ? null : String(p.unit_amount)),
    })
    if (!extra.active) p.active = false
    if (extra.recurring === null) {
      if (!('recurring' in p)) p.recurring = null
      return true
    }
    p.type = 'recurring'
    p.recurring = {
      ...extra.recurring,
      meter: null,
      trial_period_days: null,
      usage_type: 'licensed',
    }
    return true
  }

  function decorateIntent(pi) {
    const extra = intents.get(pi.id)
    fillMissing(pi, {
      amount_capturable: 0,
      amount_received: pi.status === 'succeeded' ? pi.amount : 0,
      automatic_payment_methods: null,
      canceled_at: null,
      cancellation_reason: null,
      capture_method: 'automatic',
      client_secret: `${pi.id}_secret_kovolab`,
      confirmation_method: 'automatic',
      last_payment_error: null,
      latest_charge: null,
      payment_method_types: ['card'],
      receipt_email: null,
      setup_future_usage: null,
    })
    if (extra === undefined) return true
    pi.payment_method = extra.payment_method
    pi.last_payment_error = extra.last_payment_error
    if (extra.status !== null) pi.status = extra.status
    return true
  }

  function decorateSession(s) {
    if (typeof s.created !== 'number') throw new Error('the checkout session has no created time')
    const extra = sessions.get(s.id)
    fillMissing(s, {
      allow_promotion_codes: null,
      amount_subtotal: null,
      amount_total: null,
      automatic_tax: { enabled: false, liability: null, provider: null, status: null },
      client_reference_id: null,
      currency: null,
      custom_fields: [],
      custom_text: {
        after_submit: null,
        shipping_address: null,
        submit: null,
        terms_of_service_acceptance: null,
      },
      customer_details: null,
      customer_email: null,
      expires_at: s.created + checkoutTtl,
      invoice: null,
      payment_intent: null,
      payment_method_types: ['card'],
      shipping_options: [],
      subscription: null,
    })
    if (checkoutOrigin !== null && s.status === 'open') s.url = `${checkoutOrigin}/checkout/${s.id}`
    if (extra === undefined) return true
    for (const key of [
      'allow_promotion_codes',
      'amount_subtotal',
      'amount_total',
      'client_reference_id',
      'currency',
      'customer_email',
    ])
      s[key] = extra[key]
    for (const key of [
      'customer',
      'customer_details',
      'subscription',
      'invoice',
      'payment_intent',
      'payment_status',
      'status',
    ])
      if (extra[key] !== null) s[key] = extra[key]
    if (s.status !== 'open') s.url = null
    return true
  }

  /** A payment method by id, or a new one from a Stripe test token (`pm_card_visa`). @param {string} ref @param {number} at */
  function paymentMethod(ref, at, param = 'payment_method') {
    const known = methods.get(ref)
    if (known !== undefined) return known
    const card = TEST_CARDS.get(ref)
    if (card === undefined) throw noSuch('PaymentMethod', ref, param)
    return addMethod(cardPaymentMethod(card, at, null), card.outcome)
  }

  /** @param {StripeObject} pm @param {import('./shapes.mjs').CardOutcome} outcome */
  function addMethod(pm, outcome) {
    methods.set(pm.id, pm)
    outcomes.set(pm.id, outcome)
    return pm
  }

  /** Attach a payment method (or a test token) to a customer, as `POST /v1/payment_methods/:id/attach` does. */
  function attach(ref, customer, at, param = 'payment_method') {
    const pm = paymentMethod(ref, at, param)
    if (outcomes.get(pm.id) === 'declined') throw cardDeclined()
    if (pm.customer !== null && pm.customer !== customer)
      throw new StripeError(
        400,
        'This PaymentMethod was previously attached to another customer.',
        { param },
      )
    if (pm.customer === null) {
      pm.customer = customer
      emit('payment_method.attached', pm)
    }
    return pm
  }

  /** @param {string} id */
  function detach(id) {
    const pm = methods.get(id)
    if (pm === undefined) throw noSuch('PaymentMethod', id)
    if (pm.customer === null)
      throw new StripeError(400, 'The payment method you provided is not attached to a customer.')
    const { customer } = pm
    if (customerExtra(customer).default_payment_method === id)
      setCustomer(customer, { default_payment_method: null })
    pm.customer = null
    emit('payment_method.detached', pm, null, customer)
    return pm
  }

  /** The payment method an invoice of `sub` is charged with: the subscription's, else the customer's default. */
  function chargeMethod(sub) {
    const id = sub.default_payment_method ?? customerExtra(sub.customer).default_payment_method
    return id === null ? null : (methods.get(id) ?? null)
  }

  /**
   * A draft invoice for `sub` over one period, set as its latest invoice.
   * @param {EmulatePort} io @param {StripeObject} sub @param {string} reason @param {{ start: number, end: number }} period
   * @param {boolean} trial @param {number} at
   * @param {{ price: StripeObject, quantity: number }[]} once one-time prices billed on this invoice only
   */
  async function draft(io, sub, reason, period, trial, at, once = []) {
    const customer = (await io.customer(sub.customer)) ?? { id: sub.customer }
    const id = newId('in')
    const lines = sub.items.data.map(item =>
      invoiceLine(id, sub, item, period.start, period.end, trial),
    )
    for (const item of once) lines.push(oneTimeLine(id, sub, item.price, item.quantity, at))
    const dueDate =
      sub.collection_method === 'send_invoice' ? at + (sub.days_until_due ?? 30) * DAY_S : null
    const cycle = reason === 'subscription_cycle'
    const inv = invoiceShape({
      id,
      sub,
      customer,
      reason,
      lines,
      periodStart: cycle ? period.start : at,
      periodEnd: cycle ? period.start : at,
      at,
      dueDate,
    })
    invoices.set(id, inv)
    sub.latest_invoice = id
    emit('invoice.created', inv)
    return inv
  }

  /** @param {StripeObject} inv @param {number} at */
  function finalize(inv, at) {
    if (inv.status !== 'draft')
      throw new StripeError(
        400,
        `This invoice is already ${inv.status}; only a draft invoice can be finalized.`,
      )
    invoiceNumber += 1
    inv.status = 'open'
    inv.number = `KOVOLAB-${String(invoiceNumber).padStart(4, '0')}`
    inv.status_transitions.finalized_at = at
    inv.effective_at = at
    emit('invoice.finalized', inv)
  }

  /** @param {StripeObject} inv @param {number} at */
  function markPaid(inv, at) {
    inv.status = 'paid'
    inv.amount_paid += inv.amount_remaining
    inv.amount_remaining = 0
    inv.attempted = true
    inv.next_payment_attempt = null
    inv.status_transitions.paid_at = at
    emit('invoice.paid', inv)
    emit('invoice.payment_succeeded', inv)
  }

  /**
   * Try to collect an open invoice with a payment method (none: the attempt fails). A charge is a payment intent in
   * Emulate, paired with an `invoice_payment`. Returns whether the invoice is paid.
   * @param {EmulatePort} io @param {StripeObject} inv @param {StripeObject | null} pm @param {number} at
   */
  async function collect(io, inv, pm, at) {
    if (inv.amount_remaining === 0) {
      markPaid(inv, at)
      return true
    }
    if (inv.collection_method === 'send_invoice') return false
    inv.attempted = true
    inv.attempt_count += 1
    if (pm === null) {
      emit('invoice.payment_failed', inv)
      return false
    }
    const succeeds = outcomes.get(pm.id) === 'succeeds'
    const created = await io.createPaymentIntent({
      amount: String(inv.amount_remaining),
      currency: inv.currency,
      customer: inv.customer,
      description: `Payment for Invoice ${inv.number}`,
      ...(succeeds ? { payment_method: pm.id } : {}),
    })
    intents.set(created.id, {
      payment_method: pm.id,
      last_payment_error: succeeds ? null : declineError(pm.id),
      status: null,
    })
    for (const old of payments.values())
      if (old.invoice === inv.id && old.status === 'open')
        Object.assign(old, { status: 'canceled', is_default: false })
    const payment = invoicePayment(inv, created.id, at)
    payments.set(payment.id, payment)
    if (!succeeds) {
      emit('payment_intent.payment_failed', (await io.paymentIntent(created.id)) ?? created)
      emit('invoice.payment_failed', inv)
      return false
    }
    const confirmed = await io.confirmPaymentIntent(created.id, pm.id)
    Object.assign(payment, { status: 'paid', amount_paid: inv.amount_remaining })
    payment.status_transitions.paid_at = at
    emit('payment_intent.succeeded', confirmed)
    emit('invoice_payment.paid', payment)
    markPaid(inv, at)
    return true
  }

  /** @param {string} id */
  function invoiceById(id) {
    const inv = invoices.get(id)
    if (inv === undefined) throw noSuch('invoice', id)
    return inv
  }

  /** `POST /v1/invoices/:id/void`. @param {string} id @param {number} at */
  function voidInvoice(id, at) {
    const inv = invoiceById(id)
    if (inv.status !== 'open' && inv.status !== 'uncollectible')
      throw new StripeError(
        400,
        `You can only void an open or uncollectible invoice; this invoice is ${inv.status}.`,
        { code: 'invoice_not_editable' },
      )
    inv.status = 'void'
    inv.status_transitions.voided_at = at
    for (const p of payments.values())
      if (p.invoice === id && p.status === 'open') p.status = 'canceled'
    emit('invoice.voided', inv)
    return inv
  }

  /** `POST /v1/invoices/:id/mark_uncollectible`. @param {string} id @param {number} at */
  function markUncollectible(id, at) {
    const inv = invoiceById(id)
    if (inv.status !== 'open')
      throw new StripeError(
        400,
        `You can only mark an open invoice uncollectible; this invoice is ${inv.status}.`,
      )
    inv.status = 'uncollectible'
    inv.status_transitions.marked_uncollectible_at = at
    emit('invoice.marked_uncollectible', inv)
    return inv
  }

  /** `POST /v1/test_helpers/test_clocks`. @param {number} frozen @param {string | null} name */
  function createClock(frozen, name) {
    const clock = testClock(frozen, name, now())
    clocks.set(clock.id, clock)
    emit('test_helpers.test_clock.created', clock)
    return clock
  }

  /** @param {string} id */
  function clockById(id, param = 'id') {
    const clock = clocks.get(id)
    if (clock === undefined) throw noSuch('test_helpers.test_clock', id, param)
    return clock
  }

  const maps = {
    customers, prices, products, intents, sessions, methods, outcomes, clocks, invoices, payments, subscriptions,
  }

  return {
    /** Everything the ledger holds, for a restart of the lab. */
    save: () => ({ maps, invoiceNumber }),
    /** @param {ReturnType<Ledger['save']>} saved */
    load(saved) {
      for (const [name, map] of Object.entries(maps)) replaceEntries(map, saved.maps[name])
      invoiceNumber = saved.invoiceNumber
      // An advance the stop cut short: the clock stands where it last arrived.
      for (const clock of clocks.values()) clock.status = 'ready'
    },
    customers: { extra: customerExtra, set: setCustomer },
    prices,
    setPrice,
    products,
    intents,
    sessions,
    methods,
    outcomes,
    clocks,
    invoices,
    payments,
    subscriptions,
    emit,
    /** Publish every queued event, in order. @param {(e: PendingEvent) => void} publish */
    flush(publish) {
      for (const event of pending.splice(0)) publish(event)
    },
    /** Where the queue stands, so a later step can put an event before the ones queued since. */
    mark: () => pending.length,
    /** Queue an event at `mark` (before every event queued since). */
    emitAt(mark, type, object, previous = null) {
      pending.splice(mark, 0, { type, object: structuredClone(object), previous, customer: customerOf(object) })
    },
    timeOf,
    decorate,
    paymentMethod,
    addMethod,
    attach,
    detach,
    chargeMethod,
    draft,
    finalize,
    markPaid,
    collect,
    invoiceById,
    voidInvoice,
    markUncollectible,
    createClock,
    clockById,
  }
}

/** @typedef {ReturnType<typeof createLedger>} Ledger */
