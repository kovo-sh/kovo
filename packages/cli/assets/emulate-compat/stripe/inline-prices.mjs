// Prices an app writes inline: `price_data` where a call takes a `price` (Checkout line items, subscription items, the
// phases of a schedule, `add_invoice_items`), and `product_data` / `default_price_data` where it creates one. Emulate only
// knows prices that exist, so the layer checks the inline price as Stripe does, makes the product and the price in
// Emulate, and goes on with the new price's id. Every inline price of a call is checked before the first one is made.
import { StripeError, int, isParams, mergeMetadata, newId, oneOf, str } from './params.mjs'
import { noSuch } from './ledger.mjs'
import { lineAmount } from './shapes.mjs'

/**
 * @typedef {import('./ledger.mjs').StripeObject} StripeObject
 * @typedef {import('./ledger.mjs').EmulatePort} EmulatePort
 * @typedef {import('./params.mjs').Params} Params
 * @typedef {import('./params.mjs').ParamValue} ParamValue
 * @typedef {{ fields: Record<string, string>, extra: import('./ledger.mjs').ProductExtra }} ProductDraft
 * @typedef {{ kind: 'existing', id: string } | { kind: 'new', draft: ProductDraft }} ProductChoice
 * @typedef {{ product: ProductChoice, currency: string, unitAmount: number | null, unitAmountDecimal: string | null,
 *   recurring: { interval: string, interval_count: number } | null, taxBehavior: string }} PriceDraft an inline price
 *   that passed Stripe's checks and is not made yet
 * @typedef {{ kind: 'none' } | { kind: 'price', price: StripeObject } | { kind: 'inline', draft: PriceDraft }} PriceChoice
 * @typedef {'allowed' | 'required' | 'refused'} Rule
 * @typedef {{ recurring: Rule, productData: 'allowed' | 'refused' }} PriceRules what the call's `price_data` may hold
 * @typedef {{ id: string, price: StripeObject, quantity: number, metadata: Record<string, string> }} CheckoutLine
 * @typedef {{ kind: 'emulate_answers' } | { kind: 'lines', lines: CheckoutLine[], inline: boolean }} CheckoutLines
 *   `emulate_answers`: Emulate refuses the request before it looks at a line
 */

const INTERVALS = /** @type {const} */ (['day', 'month', 'week', 'year'])
const TAX_BEHAVIORS = /** @type {const} */ (['exclusive', 'inclusive', 'unspecified'])
const PRICE_DATA_KEYS = ['currency', 'product', 'tax_behavior', 'unit_amount', 'unit_amount_decimal']
const DECIMAL = /^\d+(\.\d{1,12})?$/

/** A parameter's full name: `line_items[0][price_data]` and `currency`; at the top level only `currency`. */
const named = (at, key) => (at === '' ? key : `${at}[${key}]`)
const invalid = (message, param, code) =>
  new StripeError(400, message, code === undefined ? { param } : { code, param })
const missing = param => invalid(`Missing required param: ${param}.`, param, 'parameter_missing')

/** @param {ParamValue} raw @param {string} at @returns {Params} */
function object(raw, at) {
  if (!isParams(raw)) throw invalid(`Invalid object: ${at}`, at)
  return raw
}

/** The one amount of a per-unit price: whole minor units, or a decimal with up to 12 places. @param {Params} data */
function amountOf(data, at) {
  const param = named(at, 'unit_amount')
  const whole = int(data.unit_amount, param)
  const decimal = str(data.unit_amount_decimal, named(at, 'unit_amount_decimal')) || null
  if (whole !== null && decimal !== null)
    throw invalid('You may only specify one of these parameters: unit_amount, unit_amount_decimal.', param)
  if (whole !== null) {
    if (whole < 0) throw invalid('This value must be greater than or equal to 0.', param)
    return { unitAmount: whole, unitAmountDecimal: null }
  }
  if (decimal === null) return null
  if (!DECIMAL.test(decimal))
    throw invalid(`Invalid decimal: ${decimal}`, named(at, 'unit_amount_decimal'))
  const value = Number(decimal)
  return Number.isInteger(value)
    ? { unitAmount: value, unitAmountDecimal: null }
    : { unitAmount: null, unitAmountDecimal: decimal }
}

/** @param {ParamValue | undefined} raw @param {string} at */
function recurringOf(raw, at) {
  if (raw === undefined) return null
  const data = object(raw, at)
  if (data.interval === undefined) throw missing(named(at, 'interval'))
  return {
    interval: oneOf(data.interval, INTERVALS, 'month', named(at, 'interval')),
    interval_count: int(data.interval_count, named(at, 'interval_count')) ?? 1,
  }
}

/** What the ledger keeps of a product, because Emulate drops it. @param {Params} data @param {string} at */
export function productExtra(data, at) {
  const images = data.images
  if (images !== undefined && images !== '' && !Array.isArray(images))
    throw invalid(`Invalid array: ${named(at, 'images')}`, named(at, 'images'))
  return {
    images: Array.isArray(images) ? images.map((v, i) => str(v, `${named(at, 'images')}[${i}]`) ?? '') : [],
    tax_code: str(data.tax_code, named(at, 'tax_code')),
    unit_label: str(data.unit_label, named(at, 'unit_label')),
    default_price: null,
  }
}

/** The product a price names: `product` or `product_data`, exactly one. @param {Params} data @returns {ProductChoice} */
function productOf(data, at) {
  const id = str(data.product, named(at, 'product')) || null
  const param = named(at, 'product_data')
  if (id !== null && data.product_data !== undefined)
    throw invalid('You may only specify one of these parameters: product, product_data.', param)
  if (id !== null) return { kind: 'existing', id }
  if (data.product_data === undefined)
    throw invalid('You must specify either `product` or `product_data` when creating a price.', param, 'parameter_missing')
  const raw = object(data.product_data, param)
  const name = str(raw.name, named(param, 'name'))
  if (name === null || name === '') throw missing(named(param, 'name'))
  const description = str(raw.description, named(param, 'description'))
  const metadata = Object.entries(mergeMetadata({}, raw.metadata))
  return {
    kind: 'new',
    draft: {
      fields: {
        name,
        ...(description ? { description } : {}),
        ...Object.fromEntries(metadata.map(([key, value]) => [`metadata[${key}]`, value])),
      },
      extra: productExtra(raw, param),
    },
  }
}

/**
 * Check a `price_data` the way Stripe does.
 * @param {ParamValue} raw @param {string} at its parameter name @param {PriceRules} rules @returns {PriceDraft}
 */
function priceDraft(raw, at, rules) {
  const data = object(raw, at)
  const known = [
    ...PRICE_DATA_KEYS,
    ...(rules.productData === 'allowed' ? ['product_data'] : []),
    ...(rules.recurring === 'refused' ? [] : ['recurring']),
  ]
  const unknown = Object.keys(data).find(key => !known.includes(key))
  if (unknown !== undefined)
    throw invalid(`Received unknown parameter: ${named(at, unknown)}`, named(at, unknown), 'parameter_unknown')
  const currency = str(data.currency, named(at, 'currency')) || null
  if (currency === null) throw missing(named(at, 'currency'))
  if (!/^[A-Za-z]{3}$/.test(currency))
    throw invalid(`Invalid currency: ${currency}`, named(at, 'currency'))
  if (rules.productData === 'refused' && !data.product) throw missing(named(at, 'product'))
  const product = productOf(data, at)
  const recurring = recurringOf(data.recurring, named(at, 'recurring'))
  if (rules.recurring === 'required' && recurring === null) throw missing(named(at, 'recurring'))
  const amount = amountOf(data, at)
  if (amount === null)
    throw invalid(
      'You must specify either `unit_amount` or `unit_amount_decimal` when creating a price.',
      named(at, 'unit_amount'),
      'parameter_missing',
    )
  return {
    product,
    currency: currency.toLowerCase(),
    ...amount,
    recurring,
    taxBehavior: oneOf(data.tax_behavior, TAX_BEHAVIORS, 'unspecified', named(at, 'tax_behavior')),
  }
}

/** Every item of a Checkout Session is paid at once: one currency, and prices that fit its mode. */
function checkMode(mode, prices) {
  if (prices.length === 0) return
  if (prices.some(p => p.currency !== prices[0].currency))
    throw invalid('All line items of a Checkout Session must use the same currency.', 'line_items')
  const recurring = prices.some(p => p.recurring !== null && p.recurring !== undefined)
  if (mode === 'subscription' && !recurring)
    throw invalid(
      'You must provide at least one recurring price in `subscription` mode when using prices.',
      'line_items',
    )
  if (mode === 'payment' && recurring)
    throw invalid(
      'You specified `payment` mode but passed a recurring price. Either switch to `subscription` mode or use only one-time prices.',
      'line_items',
    )
}

/** @param {import('./ledger.mjs').Ledger} ledger */
export function createInlinePrices(ledger) {
  /** @param {EmulatePort} io @param {ProductDraft} draft */
  async function makeProduct(io, { fields, extra }) {
    const made = await io.createProduct(fields)
    ledger.products.set(made.id, extra)
    ledger.emit('product.created', (await io.product(made.id)) ?? made)
    return made.id
  }

  /**
   * Make a checked price, and its product when it is new. An inline price is not `active`: no later call may use it.
   * @param {EmulatePort} io @param {PriceDraft} draft @param {boolean} active
   */
  async function make(io, draft, active) {
    const { product, currency, unitAmount, unitAmountDecimal, recurring, taxBehavior } = draft
    const id = product.kind === 'existing' ? product.id : await makeProduct(io, product.draft)
    const made = await io.createPrice({
      product: id,
      currency,
      ...(unitAmount === null ? {} : { unit_amount: String(unitAmount) }),
      ...(recurring === null ? {} : { 'recurring[interval]': recurring.interval }),
      ...(active ? {} : { active: 'false' }),
    })
    ledger.setPrice(made.id, {
      recurring,
      unit_amount_decimal: unitAmountDecimal,
      tax_behavior: taxBehavior,
      active,
    })
    // Read back, now that the ledger knows what Emulate dropped.
    const price = (await io.price(made.id)) ?? made
    ledger.emit('price.created', price)
    return price
  }

  /** @param {EmulatePort} io @param {ParamValue} raw @param {string} at @param {PriceRules} rules */
  async function check(io, raw, at, rules) {
    const draft = priceDraft(raw, at, rules)
    if (draft.product.kind === 'existing' && (await io.product(draft.product.id)) === null)
      throw invalid(`No such product: '${draft.product.id}'`, named(at, 'product'), 'resource_missing')
    return draft
  }

  /**
   * The price each entry of a list names, by id (`price`, or the older `plan`) or inline. Nothing is made yet.
   * @param {EmulatePort} io @param {ParamValue[]} raw @param {string} param the list's name @param {PriceRules} rules
   * @returns {Promise<PriceChoice[]>}
   */
  async function choices(io, raw, param, rules) {
    const out = []
    for (const [i, entry] of raw.entries()) {
      const at = `${param}[${i}]`
      if (!isParams(entry)) throw invalid(`Invalid ${at}`, at)
      const id = (str(entry.price, `${at}[price]`) ?? str(entry.plan, `${at}[plan]`)) || null
      if (id !== null && entry.price_data !== undefined)
        throw invalid('You may only specify one of these parameters: price, price_data.', at)
      if (entry.price_data !== undefined) {
        out.push({ kind: 'inline', draft: await check(io, entry.price_data, `${at}[price_data]`, rules) })
        continue
      }
      if (id === null) {
        out.push({ kind: 'none' })
        continue
      }
      const price = await io.price(id)
      if (price === null) throw noSuch('price', id, `${at}[price]`)
      const type = price.recurring === null ? 'one_time' : 'recurring'
      const wanted = { allowed: type, required: 'recurring', refused: 'one_time' }[rules.recurring]
      if (type !== wanted)
        throw invalid(
          `The price specified is set to \`type=${type}\` but this field only accepts prices with \`type=${wanted}\`.`,
          `${at}[price]`,
        )
      out.push({ kind: 'price', price })
    }
    return /** @type {PriceChoice[]} */ (out)
  }

  /** The chosen price, made now when it is inline. @param {EmulatePort} io @param {Exclude<PriceChoice, { kind: 'none' }>} c */
  const settle = (io, c) => (c.kind === 'price' ? c.price : make(io, c.draft, false))

  /**
   * The prices of a list, in order; null for an entry that names none (only when `optional`).
   * @param {EmulatePort} io @param {ParamValue[]} raw @param {string} param @param {PriceRules} rules @param {boolean} optional
   */
  async function prices(io, raw, param, rules, optional) {
    const chosen = await choices(io, raw, param, rules)
    const none = chosen.findIndex(c => c.kind === 'none')
    if (none >= 0 && !optional) throw missing(`${param}[${none}][price]`)
    /** @type {(StripeObject | null)[]} */
    const out = []
    for (const c of chosen) out.push(c.kind === 'none' ? null : await settle(io, c))
    return out
  }

  /**
   * The line items of a new Checkout Session, every inline price made.
   * @param {EmulatePort} io @param {Params} p @returns {Promise<CheckoutLines>}
   */
  async function checkoutLines(io, p) {
    const raw = p.line_items === undefined || p.line_items === '' ? [] : p.line_items
    const customer = str(p.customer, 'customer')
    if (!p.mode || !Array.isArray(raw)) return { kind: 'emulate_answers' }
    if (customer !== null && (await io.customer(customer)) === null) return { kind: 'emulate_answers' }
    const inline = raw.some(li => isParams(li) && li.price_data !== undefined)
    // Emulate itself refuses a list of plain prices that names none or an unknown one.
    if (!inline)
      for (const li of raw)
        if (!isParams(li) || typeof li.price !== 'string' || (await io.price(li.price)) === null)
          return { kind: 'emulate_answers' }
    const chosen = await choices(io, raw, 'line_items', { recurring: 'allowed', productData: 'allowed' })
    const quantities = raw.map((li, i) => {
      const param = `line_items[${i}][quantity]`
      const quantity = int(/** @type {Params} */ (li).quantity, param)
      if (quantity === null || quantity < 1) throw invalid(`Invalid ${param}: must be a positive integer.`, param)
      return quantity
    })
    const none = chosen.findIndex(c => c.kind === 'none')
    if (none >= 0) throw missing(`line_items[${none}][price]`)
    // A session of plain prices goes to Emulate as it always did.
    if (inline) checkMode(p.mode, chosen.map(c => (c.kind === 'price' ? c.price : /** @type {any} */ (c).draft)))
    const lines = []
    for (const [i, c] of chosen.entries()) {
      if (c.kind === 'none') continue
      const { metadata } = /** @type {Params} */ (raw[i])
      lines.push({
        id: newId('li'),
        price: await settle(io, c),
        quantity: quantities[i],
        metadata: mergeMetadata({}, metadata),
      })
    }
    return { kind: 'lines', lines, inline }
  }

  /**
   * A new price's own form, with the product its `product_data` describes made and named.
   * @param {EmulatePort} io @param {Params} p @param {URLSearchParams} form @returns {Promise<URLSearchParams>}
   */
  async function priceForm(io, p, form) {
    const amount = amountOf(p, '')
    const out = new URLSearchParams([...form].filter(([key]) => !key.startsWith('product_data')))
    if (amount !== null && amount.unitAmount !== null) out.set('unit_amount', String(amount.unitAmount))
    if (p.product_data === undefined) return out
    const product = productOf(p, '')
    if (!p.currency) throw missing('currency')
    if (product.kind === 'new') out.set('product', await makeProduct(io, product.draft))
    return out
  }

  return { make, prices, checkoutLines, priceForm, draft: priceDraft }
}

/** @typedef {ReturnType<typeof createInlinePrices>} InlinePrices */

/**
 * A new Checkout Session's form as Emulate reads it: each line by the id of its price.
 * @param {URLSearchParams} form @param {CheckoutLine[]} lines
 */
export function checkoutForm(form, lines) {
  const out = new URLSearchParams([...form].filter(([key]) => key.split('[')[0] !== 'line_items'))
  for (const [i, line] of lines.entries()) {
    out.set(`line_items[${i}][price]`, line.price.id)
    out.set(`line_items[${i}][quantity]`, String(line.quantity))
  }
  return out
}

/**
 * The line items of a Checkout Session as Stripe answers them.
 * @param {import('./ledger.mjs').Ledger} ledger @param {EmulatePort} io @param {string} session
 * @returns {Promise<StripeObject[]>}
 */
export async function sessionLines(ledger, io, session) {
  const out = []
  for (const line of ledger.sessions.get(session)?.line_items ?? []) {
    const price = await io.price(line.price)
    if (price === null) throw new Error(`Emulate has no price ${line.price} of checkout session ${session}`)
    const amount = lineAmount(price, line.quantity)
    out.push({
      id: line.id,
      object: 'item',
      adjustable_quantity: null,
      amount_discount: 0,
      amount_subtotal: amount,
      amount_tax: 0,
      amount_total: amount,
      currency: price.currency,
      description: (await io.product(price.product))?.name ?? null,
      metadata: line.metadata,
      price,
      quantity: line.quantity,
    })
  }
  return out
}
