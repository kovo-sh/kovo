// Stripe object shapes the fake Billing layer builds, field for field as Stripe's OpenAPI spec (`components.schemas`)
// lists them for API version 2025-08-27.basil and later: subscription periods live on the items, an invoice names its
// subscription under `parent.subscription_details`, and its payments are `invoice_payment` objects. Also the calendar
// math of recurring intervals, and the test cards Stripe documents for test mode.
import { newId } from './params.mjs'

/** The API version the fake answers as (`event.api_version`, `webhook_endpoint.api_version` when none is asked). */
export const API_VERSION = '2025-08-27.basil'
export const DAY_S = 24 * 60 * 60
/** Stripe sends `customer.subscription.trial_will_end` three days before a trial ends. */
export const TRIAL_WILL_END_S = 3 * DAY_S
/** Stripe expires an `incomplete` subscription whose first invoice is not paid within 23 hours. */
export const INCOMPLETE_EXPIRES_S = 23 * 60 * 60
/** The fake account `accounts.retrieve` answers with. */
/** Subscription statuses after which nothing more happens. */
export const ENDED = new Set(['canceled', 'incomplete_expired'])
export const ACCOUNT_ID = 'acct_kovolab0000000001'
const ACCOUNT_NAME = 'Kovo Lab'

/**
 * @typedef {{ interval: 'day' | 'week' | 'month' | 'year', interval_count: number }} Interval
 * @typedef {'succeeds' | 'charge_fails' | 'declined'} CardOutcome `charge_fails`: the card attaches but every charge
 *   is declined (Stripe's `pm_card_chargeCustomerFail`); `declined`: the card itself is declined
 * @typedef {{ brand: string, last4: string, outcome: CardOutcome }} TestCard
 */

/** Stripe's documented test payment method tokens. @type {ReadonlyMap<string, TestCard>} */
export const TEST_CARDS = new Map([
  ['pm_card_visa', { brand: 'visa', last4: '4242', outcome: 'succeeds' }],
  ['pm_card_mastercard', { brand: 'mastercard', last4: '4444', outcome: 'succeeds' }],
  ['pm_card_amex', { brand: 'amex', last4: '8431', outcome: 'succeeds' }],
  ['pm_card_chargeCustomerFail', { brand: 'visa', last4: '0341', outcome: 'charge_fails' }],
  ['pm_card_chargeDeclined', { brand: 'visa', last4: '0002', outcome: 'declined' }],
  ['pm_card_visa_chargeDeclined', { brand: 'visa', last4: '0002', outcome: 'declined' }],
])
/** Stripe's documented test card numbers, as the fake Checkout page takes them. @type {ReadonlyMap<string, string>} */
export const TEST_CARD_NUMBERS = new Map([
  ['4242424242424242', 'pm_card_visa'],
  ['5555555555554444', 'pm_card_mastercard'],
  ['378282246310005', 'pm_card_amex'],
  ['4000000000000341', 'pm_card_chargeCustomerFail'],
  ['4000000000000002', 'pm_card_chargeDeclined'],
])

const days = { day: 1, week: 7 }

/**
 * `at` moved forward by `count` intervals. Months and years keep the day of month of `anchor` (clamped to the
 * month's length, as Stripe does for an anchor on the 31st).
 * @param {number} at @param {Interval} every @param {number} anchor @param {number} [count]
 */
export function addInterval(at, every, anchor, count = 1) {
  const n = every.interval_count * count
  if (every.interval === 'day' || every.interval === 'week')
    return at + n * days[every.interval] * DAY_S
  const from = new Date(at * 1000)
  const day = new Date(anchor * 1000).getUTCDate()
  const months = every.interval === 'year' ? 12 * n : n
  const month = from.getUTCMonth() + months
  const last = new Date(Date.UTC(from.getUTCFullYear(), month + 1, 0)).getUTCDate()
  const to = Date.UTC(
    from.getUTCFullYear(),
    month,
    Math.min(day, last),
    from.getUTCHours(),
    from.getUTCMinutes(),
    from.getUTCSeconds(),
  )
  return Math.floor(to / 1000)
}

/** The parts of a card payment method, for a test card. @param {TestCard} card @param {number} at */
function cardDetails(card, at) {
  return {
    brand: card.brand,
    checks: { address_line1_check: null, address_postal_code_check: null, cvc_check: 'pass' },
    country: 'US',
    display_brand: card.brand,
    exp_month: 12,
    exp_year: new Date(at * 1000).getUTCFullYear() + 3,
    fingerprint: `kovo${card.brand}${card.last4}`,
    funding: 'credit',
    generated_from: null,
    last4: card.last4,
    networks: { available: [card.brand], preferred: null },
    regulated_status: 'unregulated',
    three_d_secure_usage: { supported: true },
    wallet: null,
  }
}

const billingDetails = email => ({
  address: { city: null, country: null, line1: null, line2: null, postal_code: null, state: null },
  email,
  name: null,
  phone: null,
  tax_id: null,
})

/**
 * A card payment method from a test card.
 * @param {TestCard} card @param {number} at @param {string | null} email
 */
export function cardPaymentMethod(card, at, email) {
  return {
    id: newId('pm'),
    object: 'payment_method',
    allow_redisplay: 'unspecified',
    billing_details: billingDetails(email),
    card: cardDetails(card, at),
    created: at,
    customer: null,
    livemode: false,
    metadata: {},
    type: 'card',
  }
}

/** A US bank account payment method (an ACH debit, which settles after Checkout completes). @param {number} at */
export function bankPaymentMethod(at, email) {
  return {
    id: newId('pm'),
    object: 'payment_method',
    allow_redisplay: 'unspecified',
    billing_details: billingDetails(email),
    created: at,
    customer: null,
    livemode: false,
    metadata: {},
    type: 'us_bank_account',
    us_bank_account: {
      account_holder_type: 'individual',
      account_type: 'checking',
      bank_name: 'STRIPE TEST BANK',
      financial_connections_account: null,
      fingerprint: 'kovobank6789',
      last4: '6789',
      networks: { preferred: 'ach', supported: ['ach'] },
      routing_number: '110000000',
      status_details: null,
    },
  }
}

/** @param {number} frozen @param {string | null} name @param {number} at */
export function testClock(frozen, name, at) {
  return {
    id: newId('clock'),
    object: 'test_helpers.test_clock',
    created: at,
    deletes_after: at + 30 * DAY_S,
    frozen_time: frozen,
    livemode: false,
    name,
    status: 'ready',
    status_details: {},
  }
}

/** @param {number} at */
export function account(at) {
  return {
    id: ACCOUNT_ID,
    object: 'account',
    business_profile: {
      mcc: null,
      name: ACCOUNT_NAME,
      support_email: null,
      support_phone: null,
      support_url: null,
      url: null,
    },
    business_type: null,
    capabilities: { card_payments: 'active', transfers: 'active' },
    charges_enabled: true,
    country: 'US',
    created: at,
    default_currency: 'usd',
    details_submitted: true,
    email: null,
    metadata: {},
    payouts_enabled: true,
    settings: {
      branding: { icon: null, logo: null, primary_color: null, secondary_color: null },
      card_payments: {
        decline_on: { avs_failure: false, cvc_failure: false },
        statement_descriptor_prefix: null,
      },
      dashboard: { display_name: ACCOUNT_NAME, timezone: 'Etc/UTC' },
      payments: { statement_descriptor: ACCOUNT_NAME.toUpperCase() },
    },
    type: 'standard',
  }
}

/**
 * What `quantity` of a price costs, in the currency's smallest unit. A price in fractions of that unit is rounded once,
 * for the whole line.
 * @param {any} price @param {number} quantity
 */
export const lineAmount = (price, quantity) =>
  Math.round(Number(price.unit_amount_decimal ?? price.unit_amount ?? 0) * quantity)
/** @param {any} price */
const unitDecimal = price =>
  price.unit_amount_decimal ?? (price.unit_amount === null ? null : String(price.unit_amount))

/** The legacy `plan` view of a recurring price, which subscription items still carry. @param {any} price */
export function planOf(price) {
  return {
    id: price.id,
    object: 'plan',
    active: price.active,
    amount: price.unit_amount,
    amount_decimal: unitDecimal(price),
    billing_scheme: 'per_unit',
    created: price.created,
    currency: price.currency,
    interval: price.recurring.interval,
    interval_count: price.recurring.interval_count,
    livemode: false,
    metadata: price.metadata,
    meter: null,
    nickname: price.nickname ?? null,
    product: price.product,
    tiers_mode: null,
    transform_usage: null,
    trial_period_days: null,
    usage_type: 'licensed',
  }
}

/**
 * @param {string} subscription @param {any} price @param {number} quantity @param {Record<string, string>} metadata
 * @param {number} start @param {number} end @param {number} at
 */
export function subscriptionItem(subscription, price, quantity, metadata, start, end, at) {
  return {
    id: newId('si'),
    object: 'subscription_item',
    billing_thresholds: null,
    created: at,
    current_period_end: end,
    current_period_start: start,
    discounts: [],
    metadata,
    plan: planOf(price),
    price,
    quantity,
    subscription,
    tax_rates: [],
  }
}

/**
 * A subscription without items (the caller adds them).
 * @param {{ id: string, customer: string, currency: string, at: number, anchor: number, collection: string,
 *   daysUntilDue: number | null, metadata: Record<string, string>, description: string | null,
 *   paymentMethod: string | null, trialStart: number | null, trialEnd: number | null, clock: string | null }} p
 */
export function subscription(p) {
  return {
    id: p.id,
    object: 'subscription',
    application: null,
    application_fee_percent: null,
    automatic_tax: { disabled_reason: null, enabled: false, liability: null },
    billing_cycle_anchor: p.anchor,
    billing_cycle_anchor_config: null,
    billing_mode: { flexible: null, type: 'classic' },
    billing_schedules: [],
    billing_thresholds: null,
    cancel_at: null,
    cancel_at_period_end: false,
    canceled_at: null,
    cancellation_details: { comment: null, feedback: null, reason: null },
    collection_method: p.collection,
    created: p.at,
    currency: p.currency,
    customer: p.customer,
    customer_account: null,
    days_until_due: p.daysUntilDue,
    default_payment_method: p.paymentMethod,
    default_source: null,
    default_tax_rates: [],
    description: p.description,
    discounts: [],
    ended_at: null,
    invoice_settings: { account_tax_ids: null, issuer: { type: 'self' } },
    items: {
      object: 'list',
      data: [],
      has_more: false,
      total_count: 0,
      url: `/v1/subscription_items?subscription=${p.id}`,
    },
    latest_invoice: null,
    livemode: false,
    metadata: p.metadata,
    next_pending_invoice_item_invoice: null,
    on_behalf_of: null,
    pause_collection: null,
    payment_settings: {
      payment_method_options: null,
      payment_method_types: null,
      save_default_payment_method: 'off',
    },
    pending_invoice_item_interval: null,
    pending_setup_intent: null,
    pending_update: null,
    schedule: null,
    start_date: p.at,
    status: 'incomplete',
    test_clock: p.clock,
    transfer_data: null,
    trial_end: p.trialEnd,
    trial_settings: { end_behavior: { missing_payment_method: 'create_invoice' } },
    trial_start: p.trialStart,
  }
}

/**
 * One invoice line for a subscription item over a period.
 * @param {string} invoice @param {any} sub @param {any} item @param {number} start @param {number} end
 * @param {boolean} trial a trial line costs nothing
 */
export function invoiceLine(invoice, sub, item, start, end, trial) {
  const amount = trial ? 0 : lineAmount(item.price, item.quantity)
  const name = item.price.nickname ?? item.price.product
  return {
    id: newId('il'),
    object: 'line_item',
    amount,
    currency: sub.currency,
    description: trial ? `Trial period for ${name}` : `${item.quantity} × ${name}`,
    discount_amounts: [],
    discountable: true,
    discounts: [],
    invoice,
    livemode: false,
    metadata: sub.metadata,
    parent: {
      invoice_item_details: null,
      subscription_item_details: {
        invoice_item: null,
        proration: false,
        proration_details: { credited_items: null },
        subscription: sub.id,
        subscription_item: item.id,
      },
      type: 'subscription_item_details',
    },
    period: { end, start },
    pretax_credit_amounts: [],
    pricing: {
      price_details: { price: item.price.id, product: item.price.product },
      type: 'price_details',
      unit_amount_decimal: trial ? '0' : unitDecimal(item.price),
    },
    quantity: item.quantity,
    subtotal: amount,
    taxes: [],
  }
}

/**
 * The invoice line of a one-time price billed with a subscription's first invoice.
 * @param {string} invoice @param {any} sub @param {any} price @param {number} quantity @param {number} at
 */
export function oneTimeLine(invoice, sub, price, quantity, at) {
  const amount = lineAmount(price, quantity)
  return {
    id: newId('il'),
    object: 'line_item',
    amount,
    currency: sub.currency,
    description: price.nickname ?? price.product,
    discount_amounts: [],
    discountable: true,
    discounts: [],
    invoice,
    livemode: false,
    metadata: {},
    parent: {
      invoice_item_details: {
        invoice_item: newId('ii'),
        proration: false,
        proration_details: { credited_items: null },
        subscription: sub.id,
      },
      subscription_item_details: null,
      type: 'invoice_item_details',
    },
    period: { end: at, start: at },
    pretax_credit_amounts: [],
    pricing: {
      price_details: { price: price.id, product: price.product },
      type: 'price_details',
      unit_amount_decimal: unitDecimal(price),
    },
    quantity,
    subtotal: amount,
    taxes: [],
  }
}

/**
 * A draft subscription invoice.
 * @param {{ id: string, sub: any, customer: any, reason: string, lines: any[], periodStart: number, periodEnd: number,
 *   at: number, dueDate: number | null }} p
 */
export function invoice(p) {
  const total = p.lines.reduce((sum, line) => sum + line.amount, 0)
  return {
    id: p.id,
    object: 'invoice',
    account_country: 'US',
    account_name: ACCOUNT_NAME,
    account_tax_ids: null,
    amount_due: total,
    amount_overpaid: 0,
    amount_paid: 0,
    amount_paid_off_stripe: 0,
    amount_remaining: total,
    amount_shipping: 0,
    application: null,
    attempt_count: 0,
    attempted: false,
    auto_advance: true,
    automatic_tax: {
      disabled_reason: null,
      enabled: false,
      liability: null,
      provider: null,
      status: null,
    },
    automatically_finalizes_at: null,
    billing_reason: p.reason,
    collection_method: p.sub.collection_method,
    created: p.at,
    currency: p.sub.currency,
    custom_fields: null,
    customer: p.customer.id,
    customer_account: null,
    customer_address: null,
    customer_email: p.customer.email ?? null,
    customer_name: p.customer.name ?? null,
    customer_phone: null,
    customer_shipping: null,
    customer_tax_exempt: 'none',
    customer_tax_ids: [],
    default_payment_method: null,
    default_source: null,
    default_tax_rates: [],
    description: null,
    discounts: [],
    due_date: p.dueDate,
    effective_at: null,
    ending_balance: null,
    footer: null,
    from_invoice: null,
    hosted_invoice_url: null,
    invoice_pdf: null,
    issuer: { type: 'self' },
    last_finalization_error: null,
    latest_revision: null,
    lines: {
      object: 'list',
      data: p.lines,
      has_more: false,
      total_count: p.lines.length,
      url: `/v1/invoices/${p.id}/lines`,
    },
    livemode: false,
    metadata: {},
    next_payment_attempt: null,
    number: null,
    on_behalf_of: null,
    parent: {
      quote_details: null,
      subscription_details: { metadata: p.sub.metadata, subscription: p.sub.id },
      type: 'subscription_details',
    },
    payment_settings: {
      default_mandate: null,
      payment_method_options: null,
      payment_method_types: null,
    },
    period_end: p.periodEnd,
    period_start: p.periodStart,
    post_payment_credit_notes_amount: 0,
    pre_payment_credit_notes_amount: 0,
    receipt_number: null,
    rendering: null,
    shipping_cost: null,
    shipping_details: null,
    starting_balance: 0,
    statement_descriptor: null,
    status: 'draft',
    status_transitions: {
      finalized_at: null,
      marked_uncollectible_at: null,
      paid_at: null,
      voided_at: null,
    },
    subtotal: total,
    subtotal_excluding_tax: total,
    test_clock: p.sub.test_clock,
    total,
    total_discount_amounts: [],
    total_excluding_tax: total,
    total_pretax_credit_amounts: [],
    total_taxes: [],
    webhooks_delivered_at: null,
  }
}

/** @param {any} inv @param {string} paymentIntent @param {number} at */
export function invoicePayment(inv, paymentIntent, at) {
  return {
    id: newId('inpay'),
    object: 'invoice_payment',
    amount_paid: null,
    amount_requested: inv.amount_remaining,
    created: at,
    currency: inv.currency,
    invoice: inv.id,
    is_default: true,
    livemode: false,
    payment: { payment_intent: paymentIntent, type: 'payment_intent' },
    status: 'open',
    status_transitions: { canceled_at: null, paid_at: null },
  }
}

/**
 * One subscription schedule phase.
 * @param {{ items: { price: string, quantity: number, metadata: Record<string, string> }[], start: number, end: number,
 *   currency: string, trialEnd: number | null, metadata: Record<string, string>, proration: string }} p
 */
export function schedulePhase(p) {
  return {
    add_invoice_items: [],
    application_fee_percent: null,
    automatic_tax: { disabled_reason: null, enabled: false, liability: null },
    billing_cycle_anchor: null,
    billing_thresholds: null,
    collection_method: null,
    currency: p.currency,
    default_payment_method: null,
    default_tax_rates: [],
    description: null,
    discounts: [],
    end_date: p.end,
    invoice_settings: null,
    items: p.items.map(i => ({
      billing_thresholds: null,
      discounts: [],
      metadata: i.metadata,
      plan: i.price,
      price: i.price,
      quantity: i.quantity,
      tax_rates: [],
    })),
    metadata: p.metadata,
    on_behalf_of: null,
    proration_behavior: p.proration,
    start_date: p.start,
    transfer_data: null,
    trial_end: p.trialEnd,
  }
}

/** @param {string} customer @param {string | null} clock @param {string} endBehavior @param {number} at */
export function schedule(customer, clock, endBehavior, metadata, at) {
  return {
    id: newId('sub_sched'),
    object: 'subscription_schedule',
    application: null,
    billing_mode: { flexible: null, type: 'classic' },
    canceled_at: null,
    completed_at: null,
    created: at,
    current_phase: null,
    customer,
    customer_account: null,
    default_settings: {
      application_fee_percent: null,
      automatic_tax: { disabled_reason: null, enabled: false, liability: null },
      billing_cycle_anchor: 'automatic',
      billing_thresholds: null,
      collection_method: 'charge_automatically',
      default_payment_method: null,
      description: null,
      invoice_settings: { account_tax_ids: null, days_until_due: null, issuer: { type: 'self' } },
      on_behalf_of: null,
      transfer_data: null,
    },
    end_behavior: endBehavior,
    livemode: false,
    metadata,
    pause_schedules: [],
    phases: [],
    released_at: null,
    released_subscription: null,
    status: 'not_started',
    subscription: null,
    test_clock: clock,
  }
}

/**
 * Fill the fields Emulate's own objects lack (it keeps only a few) with what Stripe returns when nothing set them.
 * Fields Emulate does return are left as they are.
 * @param {Record<string, any>} obj @param {Record<string, unknown>} defaults
 * @returns {boolean} whether a field was added
 */
export function fillMissing(obj, defaults) {
  let filled = false
  for (const [key, value] of Object.entries(defaults)) {
    if (key in obj) continue
    obj[key] = value
    filled = true
  }
  return filled
}
