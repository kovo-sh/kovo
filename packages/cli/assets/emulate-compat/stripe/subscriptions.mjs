// Fake Stripe subscriptions on top of the ledger (`ledger.mjs`): create, update (cancel at
// period end, `cancel_at`, `pause_collection`, `billing_cycle_anchor: 'now'`, item and price changes, trial end,
// default payment method, metadata), cancel, resume, and the passage of time. Time moves when a test clock advances
// (`advance(io, clockId, to)`) or, for objects on no clock, with the real clock (`advance(io, null, now)` before every
// request). Each step happens at its own instant, earliest first: a cancellation at `cancel_at`, a schedule phase
// change, the end of `pause_collection`, `trial_will_end` three days before a trial ends, the trial end, and each
// period's renewal invoice (charged with the default payment method; a declined charge makes the subscription
// `past_due` and emits `invoice.payment_failed`). Events go out in Stripe's order: a renewal or a trial's end sends the
// invoice's events (`invoice.created`, `invoice.finalized`, then `invoice.paid` or `invoice.payment_failed`) before the
// `customer.subscription.updated` the new period and status make, and Checkout creates the subscription `incomplete`
// and makes it `active` once its first invoice is paid.
import {
  StripeError,
  bool,
  int,
  isParams,
  list,
  mergeMetadata,
  newId,
  oneOf,
  replaceEntries,
  str,
} from './params.mjs'
import { cardDeclined, changedFields, noSuch } from './ledger.mjs'
import { createInlinePrices } from './inline-prices.mjs'
import { createSchedules } from './schedules.mjs'
import {
  ENDED,
  INCOMPLETE_EXPIRES_S,
  TRIAL_WILL_END_S,
  addInterval,
  planOf,
  subscription,
  subscriptionItem,
} from './shapes.mjs'

/**
 * @typedef {import('./ledger.mjs').StripeObject} StripeObject
 * @typedef {import('./ledger.mjs').EmulatePort} EmulatePort
 * @typedef {import('./params.mjs').Params} Params
 * @typedef {{ price: StripeObject, quantity: number, metadata: Record<string, string> }} ItemInput
 * @typedef {'cancel' | 'phase' | 'resume_collection' | 'expire' | 'trial_will_end' | 'trial_end' | 'renew' | 'start'} StepKind
 * @typedef {{ at: number, kind: StepKind, target: StripeObject }} Step
 */

/** Steps at the same instant run in this order. @type {readonly StepKind[]} */
const STEP_ORDER = [
  'start',
  'cancel',
  'phase',
  'resume_collection',
  'expire',
  'trial_will_end',
  'trial_end',
  'renew',
]
const PAYMENT_BEHAVIORS = /** @type {const} */ ([
  'allow_incomplete',
  'default_incomplete',
  'error_if_incomplete',
  'pending_if_incomplete',
])
/** Items of a subscription bill every period; `price_data` names an existing product there. */
const ITEM_RULES = /** @type {const} */ ({ recurring: 'required', productData: 'refused' })
/** `add_invoice_items` bill once, on the first invoice. */
const ONCE_RULES = /** @type {const} */ ({ recurring: 'refused', productData: 'refused' })
const COLLECTION = /** @type {const} */ (['charge_automatically', 'send_invoice'])

/** @param {import('./ledger.mjs').Ledger} ledger */
export function createSubscriptions(ledger) {
  const subs = ledger.subscriptions
  const inline = createInlinePrices(ledger)
  /** @type {Set<string>} subscriptions whose `trial_will_end` went out for their current trial end */
  const warned = new Set()

  /** @param {string} id */
  function byId(id) {
    const sub = subs.get(id)
    if (sub === undefined) throw noSuch('subscription', id)
    return sub
  }

  /** @param {EmulatePort} io @param {string | null} id @param {string} param */
  async function requireCustomer(io, id, param) {
    if (id === null || id === '')
      throw new StripeError(400, `Missing required param: ${param}.`, { param })
    const customer = await io.customer(id)
    if (customer === null) throw noSuch('customer', id, param)
    return customer
  }

  /** @param {EmulatePort} io @param {string} id @param {string} param */
  async function recurringPrice(io, id, param) {
    const price = await io.price(id)
    if (price === null) throw noSuch('price', id, param)
    if (price.recurring === null)
      throw new StripeError(
        400,
        'The price specified is set to `type=one_time` but this field only accepts prices with `type=recurring`.',
        { param },
      )
    return price
  }

  /** @param {EmulatePort} io @param {import('./params.mjs').ParamValue[]} raw @param {string} param @returns {Promise<ItemInput[]>} */
  async function itemsFrom(io, raw, param, rules = ITEM_RULES) {
    const prices = await inline.prices(io, raw, param, rules, false)
    return prices.map((price, i) => {
      const entry = /** @type {Params} */ (raw[i])
      return {
        price: /** @type {StripeObject} */ (price),
        quantity: int(entry.quantity, `${param}[${i}][quantity]`) ?? 1,
        metadata: mergeMetadata({}, entry.metadata),
      }
    })
  }

  /** Stripe bills every item of a subscription together: one currency, one interval. @param {StripeObject[]} prices */
  function sameBilling(prices) {
    const [first] = prices
    const key = p => `${p.currency}/${p.recurring.interval}/${p.recurring.interval_count}`
    if (prices.some(p => key(p) !== key(first)))
      throw new StripeError(
        400,
        'Currency and interval fields must match across all plans on this subscription.',
        { param: 'items' },
      )
    return { currency: first.currency, every: first.recurring }
  }

  const periodStart = sub => sub.items.data[0].current_period_start
  const periodEnd = sub => sub.items.data[0].current_period_end
  const every = sub => sub.items.data[0].price.recurring
  /** @param {StripeObject} sub @param {number} start @param {number} end */
  function setPeriod(sub, start, end) {
    for (const item of sub.items.data)
      Object.assign(item, { current_period_start: start, current_period_end: end })
  }
  /** @param {StripeObject} sub @param {StripeObject[]} items */
  function setItems(sub, items) {
    sub.items.data = items
    sub.items.total_count = items.length
  }

  /** A payment method param: an attached id, or a test token attached on the spot. */
  function methodParam(ref, customer, at, param) {
    const pm = ledger.paymentMethod(ref, at, param)
    if (pm.customer === null) return ledger.attach(pm.id, customer, at, param)
    if (pm.customer !== customer)
      throw new StripeError(
        400,
        `The customer does not have a payment method with the ID ${ref}.`,
        { param },
      )
    return pm
  }

  /**
   * Create a subscription (also from Checkout and from a schedule).
   * @param {EmulatePort} io
   * @param {{ customer: string, items: ItemInput[], once: ItemInput[], trialEnd: number | null, paymentMethod: string | null,
   *   collection: string, daysUntilDue: number | null, behavior: string, metadata: Record<string, string>,
   *   description: string | null, at: number, created: 'settled' | 'incomplete_until_paid' }} p
   *   `once`: one-time prices billed with the first invoice, also when a trial starts; `created`: what
   *   `customer.subscription.created` shows: the status once the first invoice is settled (the API, a schedule), or
   *   `incomplete` followed by `customer.subscription.updated` once the first invoice is paid (Checkout)
   */
  async function createFrom(io, p) {
    if (p.items.length === 0)
      throw new StripeError(400, 'Missing required param: items.', { param: 'items' })
    const { currency, every: interval } = sameBilling(p.items.map(i => i.price))
    if (p.once.some(i => i.price.currency !== currency))
      throw new StripeError(400, `Every price of this subscription must be in ${currency}.`, {
        param: 'add_invoice_items',
      })
    const charge =
      (p.trialEnd === null || p.once.length > 0) && p.collection === 'charge_automatically'
    if (charge && p.behavior === 'error_if_incomplete') {
      const pm = ledger.chargeMethod({
        default_payment_method: p.paymentMethod,
        customer: p.customer,
      })
      if (pm === null)
        throw new StripeError(
          400,
          'This customer has no attached payment source or default payment method.',
          { code: 'resource_missing' },
        )
      if (ledger.outcomes.get(pm.id) !== 'succeeds') throw cardDeclined()
    }
    const id = newId('sub')
    const end = p.trialEnd ?? addInterval(p.at, interval, p.at)
    const sub = subscription({
      id,
      customer: p.customer,
      currency,
      at: p.at,
      anchor: end === p.trialEnd ? p.trialEnd : p.at,
      collection: p.collection,
      daysUntilDue: p.collection === 'send_invoice' ? (p.daysUntilDue ?? 30) : null,
      metadata: p.metadata,
      description: p.description,
      paymentMethod: p.paymentMethod,
      trialStart: p.trialEnd === null ? null : p.at,
      trialEnd: p.trialEnd,
      clock: ledger.customers.extra(p.customer).test_clock,
    })
    setItems(
      sub,
      p.items.map(i => subscriptionItem(id, i.price, i.quantity, i.metadata, p.at, end, p.at)),
    )
    subs.set(id, sub)
    const mark = ledger.mark()
    const inv = await ledger.draft(
      io,
      sub,
      'subscription_create',
      { start: p.at, end },
      p.trialEnd !== null,
      p.at,
      p.once,
    )
    ledger.finalize(inv, p.at)
    if (p.trialEnd !== null) {
      await ledger.collect(io, inv, ledger.chargeMethod(sub), p.at)
      sub.status = 'trialing'
    } else if (p.collection === 'send_invoice') sub.status = 'active'
    else if (p.behavior === 'default_incomplete') sub.status = 'incomplete'
    else
      sub.status = (await ledger.collect(io, inv, ledger.chargeMethod(sub), p.at))
        ? 'active'
        : 'incomplete'
    const settled = sub.status
    if (p.created === 'incomplete_until_paid' && settled === 'active' && p.trialEnd === null) {
      sub.status = 'incomplete'
      ledger.emitAt(mark, 'customer.subscription.created', sub)
      const before = structuredClone(sub)
      sub.status = settled
      ledger.emit('customer.subscription.updated', sub, changedFields(before, sub))
      return sub
    }
    ledger.emitAt(mark, 'customer.subscription.created', sub)
    return sub
  }

  /** `POST /v1/subscriptions`. @param {EmulatePort} io @param {Params} p */
  async function create(io, p) {
    const customer = await requireCustomer(io, str(p.customer, 'customer'), 'customer')
    const at = ledger.timeOf(customer.id)
    const items = await itemsFrom(io, list(p.items, 'items'), 'items')
    const added = list(p.add_invoice_items, 'add_invoice_items')
    const once = await itemsFrom(io, added, 'add_invoice_items', ONCE_RULES)
    const ref = str(p.default_payment_method, 'default_payment_method')
    const pm =
      ref === null || ref === ''
        ? null
        : methodParam(ref, customer.id, at, 'default_payment_method')
    const sub = await createFrom(io, {
      customer: customer.id,
      items,
      once,
      trialEnd: trialEndParam(p, at),
      paymentMethod: pm?.id ?? null,
      collection: oneOf(
        p.collection_method,
        COLLECTION,
        'charge_automatically',
        'collection_method',
      ),
      daysUntilDue: int(p.days_until_due, 'days_until_due'),
      behavior: oneOf(
        p.payment_behavior,
        PAYMENT_BEHAVIORS,
        'allow_incomplete',
        'payment_behavior',
      ),
      metadata: mergeMetadata({}, p.metadata),
      description: str(p.description, 'description'),
      at,
      created: 'settled',
    })
    const missing =
      isParams(p.trial_settings) && isParams(p.trial_settings.end_behavior)
        ? p.trial_settings.end_behavior.missing_payment_method
        : undefined
    if (missing !== undefined)
      sub.trial_settings.end_behavior.missing_payment_method = oneOf(
        missing,
        ['cancel', 'create_invoice', 'pause'],
        'create_invoice',
        'trial_settings',
      )
    applyCancel(sub, p, at)
    return sub
  }

  /** `trial_end` ('now' or a time) or `trial_period_days`, as a trial end time or null. */
  function trialEndParam(p, at) {
    if (p.trial_end === 'now') return null
    const end = int(p.trial_end, 'trial_end')
    if (end !== null) {
      if (end <= at)
        throw new StripeError(400, 'Invalid timestamp: must be in the future.', {
          param: 'trial_end',
        })
      return end
    }
    const days = int(p.trial_period_days, 'trial_period_days')
    return days === null || days === 0 ? null : at + days * 86_400
  }

  /** `cancel_at_period_end` and `cancel_at` ('' clears it). */
  function applyCancel(sub, p, at) {
    if (p.cancel_at_period_end !== undefined) {
      const on = bool(p.cancel_at_period_end, 'cancel_at_period_end')
      Object.assign(sub, {
        cancel_at_period_end: on,
        cancel_at: on ? periodEnd(sub) : null,
        canceled_at: on ? at : null,
      })
      sub.cancellation_details = {
        ...sub.cancellation_details,
        reason: on ? 'cancellation_requested' : null,
      }
    }
    if (p.cancel_at === undefined) return
    if (p.cancel_at === '') {
      Object.assign(sub, { cancel_at: null, cancel_at_period_end: false, canceled_at: null })
      sub.cancellation_details = { ...sub.cancellation_details, reason: null }
      return
    }
    const when =
      p.cancel_at === 'min_period_end' || p.cancel_at === 'max_period_end'
        ? periodEnd(sub)
        : int(p.cancel_at, 'cancel_at')
    if (when === null || when <= at)
      throw new StripeError(400, 'Invalid timestamp: must be in the future.', {
        param: 'cancel_at',
      })
    Object.assign(sub, { cancel_at: when, cancel_at_period_end: false, canceled_at: at })
    sub.cancellation_details = { ...sub.cancellation_details, reason: 'cancellation_requested' }
  }

  /** Apply `items` of an update: change, add or delete items. @param {EmulatePort} io */
  async function applyItems(io, sub, raw, at) {
    const items = [...sub.items.data]
    // A changed item may keep its price; a new one must name one.
    const prices = await inline.prices(io, raw, 'items', ITEM_RULES, true)
    for (const [i, entry] of raw.entries()) {
      const param = `items[${i}]`
      if (!isParams(entry)) throw new StripeError(400, `Invalid ${param}`, { param })
      const id = str(entry.id, `${param}[id]`)
      const price = prices[i]
      const quantity = int(entry.quantity, `${param}[quantity]`)
      if (id === null) {
        if (price === null)
          throw new StripeError(400, `Missing required param: ${param}[price].`, {
            param: `${param}[price]`,
          })
        items.push(
          subscriptionItem(
            sub.id,
            price,
            quantity ?? 1,
            mergeMetadata({}, entry.metadata),
            periodStart(sub),
            periodEnd(sub),
            at,
          ),
        )
        continue
      }
      const at_ = items.findIndex(item => item.id === id)
      if (at_ < 0) throw noSuch('subscription item', id, `${param}[id]`)
      if (bool(entry.deleted, `${param}[deleted]`) === true) {
        items.splice(at_, 1)
        continue
      }
      const item = { ...items[at_] }
      if (price !== null) {
        item.price = price
        item.plan = planOf(item.price)
      }
      if (quantity !== null) item.quantity = quantity
      item.metadata = mergeMetadata(item.metadata, entry.metadata)
      items[at_] = item
    }
    if (items.length === 0)
      throw new StripeError(400, 'A subscription must have at least one active plan.', {
        param: 'items',
      })
    const { currency } = sameBilling(items.map(i => i.price))
    if (currency !== sub.currency)
      throw new StripeError(400, 'A subscription cannot change its currency.', { param: 'items' })
    setItems(sub, items)
  }

  /** `POST /v1/subscriptions/:id`. @param {EmulatePort} io @param {string} id @param {Params} p */
  async function update(io, id, p) {
    const sub = byId(id)
    const at = ledger.timeOf(sub.customer)
    if (
      ENDED.has(sub.status) &&
      Object.keys(p).some(k => k !== 'metadata' && k !== 'cancellation_details')
    )
      throw new StripeError(
        400,
        'A canceled subscription can only update its cancellation_details and metadata.',
      )
    if (p.add_invoice_items !== undefined)
      throw new StripeError(
        400,
        "Kovo's Stripe stand-in takes add_invoice_items only when a subscription is created.",
        { param: 'add_invoice_items' },
      )
    const before = structuredClone(sub)
    const mark = ledger.mark()
    if (p.items !== undefined) await applyItems(io, sub, list(p.items, 'items'), at)
    oneOf(
      p.proration_behavior,
      ['always_invoice', 'create_prorations', 'none'],
      'create_prorations',
      'proration_behavior',
    )
    applyCancel(sub, p, at)
    if (p.pause_collection !== undefined) {
      const pc = p.pause_collection
      if (pc === '') sub.pause_collection = null
      else if (isParams(pc))
        sub.pause_collection = {
          behavior: oneOf(
            pc.behavior,
            ['keep_as_draft', 'mark_uncollectible', 'void'],
            'void',
            'pause_collection[behavior]',
          ),
          resumes_at: int(pc.resumes_at, 'pause_collection[resumes_at]'),
        }
      else throw new StripeError(400, 'Invalid pause_collection', { param: 'pause_collection' })
    }
    if (p.default_payment_method !== undefined) {
      const ref = str(p.default_payment_method, 'default_payment_method')
      sub.default_payment_method =
        ref === '' || ref === null
          ? null
          : methodParam(ref, sub.customer, at, 'default_payment_method').id
    }
    sub.metadata = mergeMetadata(sub.metadata, p.metadata)
    if (p.description !== undefined) sub.description = str(p.description, 'description') || null
    if (p.collection_method !== undefined)
      sub.collection_method = oneOf(
        p.collection_method,
        COLLECTION,
        sub.collection_method,
        'collection_method',
      )
    if (p.days_until_due !== undefined) sub.days_until_due = int(p.days_until_due, 'days_until_due')
    if (isParams(p.cancellation_details))
      for (const key of ['comment', 'feedback']) {
        const v = str(p.cancellation_details[key], `cancellation_details[${key}]`)
        if (v !== null)
          sub.cancellation_details = { ...sub.cancellation_details, [key]: v === '' ? null : v }
      }
    if (p.trial_end !== undefined) {
      if (p.trial_end === 'now') {
        if (sub.status === 'trialing') await endTrial(io, sub, at)
      } else {
        const end = trialEndParam({ trial_end: p.trial_end }, at)
        Object.assign(sub, {
          trial_end: end,
          status: 'trialing',
          trial_start: sub.trial_start ?? at,
        })
        setPeriod(sub, periodStart(sub), end)
        warned.delete(sub.id)
      }
    }
    const anchor = str(p.billing_cycle_anchor, 'billing_cycle_anchor')
    if (anchor === 'now') await resetCycle(io, sub, at, 'subscription_update')
    else if (anchor !== null && anchor !== 'unchanged')
      throw new StripeError(400, 'Invalid billing_cycle_anchor: must be one of now or unchanged', {
        param: 'billing_cycle_anchor',
      })
    const previous = changedFields(before, sub)
    if (Object.keys(previous).length > 0)
      ledger.emitAt(mark, 'customer.subscription.updated', sub, previous)
    return sub
  }

  /** Start a new period at `at` and invoice it (`billing_cycle_anchor: 'now'`, a trial's end, a resume). */
  async function resetCycle(io, sub, at, reason) {
    const end = addInterval(at, every(sub), at)
    setPeriod(sub, at, end)
    sub.billing_cycle_anchor = at
    if (sub.status === 'trialing')
      Object.assign(sub, { status: 'active', trial_end: Math.min(sub.trial_end ?? at, at) })
    if (sub.cancel_at_period_end) sub.cancel_at = end
    const inv = await ledger.draft(io, sub, reason, { start: at, end }, false, at)
    await settleCycleInvoice(io, sub, inv, at)
  }

  /** Finalize a renewal invoice and collect it, honouring `pause_collection`; a failed charge makes it `past_due`. */
  async function settleCycleInvoice(io, sub, inv, at) {
    const pause = sub.pause_collection
    if (pause?.behavior === 'keep_as_draft') {
      inv.auto_advance = false
      return
    }
    ledger.finalize(inv, at)
    if (pause?.behavior === 'void') ledger.voidInvoice(inv.id, at)
    else if (pause?.behavior === 'mark_uncollectible') ledger.markUncollectible(inv.id, at)
    else if (
      !(await ledger.collect(io, inv, ledger.chargeMethod(sub), at)) &&
      sub.collection_method === 'charge_automatically'
    )
      sub.status = 'past_due'
  }

  /** The trial ends at `at`: invoice the first paid period, or pause / cancel when no payment method is on file. */
  async function endTrial(io, sub, at) {
    warned.delete(sub.id)
    const missing = sub.trial_settings.end_behavior.missing_payment_method
    if (
      ledger.chargeMethod(sub) === null &&
      sub.collection_method === 'charge_automatically' &&
      missing !== 'create_invoice'
    ) {
      sub.trial_end = at
      if (missing === 'cancel') return end(sub, at, 'cancellation_requested')
      sub.status = 'paused'
      ledger.emit('customer.subscription.paused', sub)
      return
    }
    sub.status = 'active'
    await resetCycle(io, sub, at, 'subscription_cycle')
  }

  /** End a subscription at `at` (a cancel, `cancel_at`, a schedule ending with `cancel`). */
  function end(sub, at, reason) {
    Object.assign(sub, {
      status: 'canceled',
      ended_at: at,
      canceled_at: sub.canceled_at ?? at,
      cancel_at_period_end: false,
    })
    sub.cancellation_details = { ...sub.cancellation_details, reason }
    ledger.emit('customer.subscription.deleted', sub)
  }

  /** `DELETE /v1/subscriptions/:id`. @param {string} id @param {Params} p */
  function cancel(id, p) {
    const sub = byId(id)
    if (ENDED.has(sub.status))
      throw new StripeError(400, `This subscription is already ${sub.status}.`)
    const at = ledger.timeOf(sub.customer)
    if (isParams(p.cancellation_details))
      sub.cancellation_details = {
        comment: str(p.cancellation_details.comment, 'cancellation_details[comment]') || null,
        feedback: str(p.cancellation_details.feedback, 'cancellation_details[feedback]') || null,
        reason: null,
      }
    sub.canceled_at = at
    if (sub.schedule !== null) sch.subscriptionCanceled(sub.schedule, at)
    end(sub, at, 'cancellation_requested')
    return sub
  }

  /** `POST /v1/subscriptions/:id/resume` (a `paused` subscription). @param {EmulatePort} io @param {string} id */
  async function resume(io, id) {
    const sub = byId(id)
    if (sub.status !== 'paused')
      throw new StripeError(400, 'Only a paused subscription can be resumed.')
    const at = ledger.timeOf(sub.customer)
    const before = structuredClone(sub)
    const mark = ledger.mark()
    sub.status = 'active'
    await resetCycle(io, sub, at, 'subscription_update')
    ledger.emitAt(mark, 'customer.subscription.resumed', sub)
    ledger.emitAt(mark + 1, 'customer.subscription.updated', sub, changedFields(before, sub))
    return sub
  }

  /** After an invoice of `sub` was paid or voided: back to `active` once no charged invoice stays open. */
  function settleStatus(subscriptionId) {
    const sub = subs.get(subscriptionId)
    if (sub === undefined || !['past_due', 'unpaid', 'incomplete'].includes(sub.status)) return
    const open = [...ledger.invoices.values()].some(
      i =>
        i.parent?.subscription_details?.subscription === sub.id &&
        i.status === 'open' &&
        i.attempted,
    )
    if (open) return
    const before = structuredClone(sub)
    sub.status = 'active'
    ledger.emit('customer.subscription.updated', sub, changedFields(before, sub))
  }

  const sch = createSchedules(ledger, {
    byId,
    requireCustomer,
    recurringPrice,
    itemsFrom,
    sameBilling,
    periodStart,
    periodEnd,
    setItems,
    createFrom,
    end,
  })

  // Time.

  /** Every step due for objects on `clock` (null: the real clock), earliest first. @returns {Step | null} */
  function nextStep(clock) {
    /** @type {Step[]} */
    const steps = []
    for (const sched of sch.schedules.values()) {
      if (sched.test_clock !== clock) continue
      if (sched.status === 'not_started')
        steps.push({ at: sched.phases[0].start_date, kind: 'start', target: sched })
      if (sched.status === 'active' && sched.current_phase !== null)
        steps.push({ at: sched.current_phase.end_date, kind: 'phase', target: sched })
    }
    for (const sub of subs.values()) {
      if (sub.test_clock !== clock || ENDED.has(sub.status)) continue
      if (sub.cancel_at !== null) steps.push({ at: sub.cancel_at, kind: 'cancel', target: sub })
      if (sub.pause_collection?.resumes_at != null)
        steps.push({ at: sub.pause_collection.resumes_at, kind: 'resume_collection', target: sub })
      if (sub.status === 'incomplete')
        steps.push({ at: sub.created + INCOMPLETE_EXPIRES_S, kind: 'expire', target: sub })
      if (sub.status === 'trialing') {
        const warnAt = sub.trial_end - TRIAL_WILL_END_S
        if (!warned.has(sub.id) && warnAt > (sub.trial_start ?? sub.created))
          steps.push({ at: warnAt, kind: 'trial_will_end', target: sub })
        steps.push({ at: sub.trial_end, kind: 'trial_end', target: sub })
      }
      if (['active', 'past_due', 'unpaid'].includes(sub.status))
        steps.push({ at: periodEnd(sub), kind: 'renew', target: sub })
    }
    steps.sort((a, b) => a.at - b.at || STEP_ORDER.indexOf(a.kind) - STEP_ORDER.indexOf(b.kind))
    return steps[0] ?? null
  }

  /** @param {EmulatePort} io @param {Step} step */
  async function run(io, { at, kind, target }) {
    const before = structuredClone(target)
    switch (kind) {
      case 'start':
        return sch.start(io, target, at)
      case 'phase':
        return sch.phaseEnded(io, target, at)
      case 'cancel':
        return end(target, at, 'cancellation_requested')
      case 'resume_collection':
        target.pause_collection = null
        return ledger.emit('customer.subscription.updated', target, changedFields(before, target))
      case 'expire': {
        target.status = 'incomplete_expired'
        const inv = ledger.invoices.get(target.latest_invoice)
        if (inv?.status === 'open') ledger.voidInvoice(inv.id, at)
        return ledger.emit('customer.subscription.updated', target, changedFields(before, target))
      }
      case 'trial_will_end':
        warned.add(target.id)
        return ledger.emit('customer.subscription.trial_will_end', target)
      case 'trial_end':
        await endTrial(io, target, at)
        if (target.status !== 'canceled')
          ledger.emit('customer.subscription.updated', target, changedFields(before, target))
        return
      case 'renew': {
        const start = periodEnd(target)
        const to = addInterval(start, every(target), target.billing_cycle_anchor)
        setPeriod(target, start, to)
        const inv = await ledger.draft(
          io,
          target,
          'subscription_cycle',
          { start, end: to },
          false,
          at,
        )
        await settleCycleInvoice(io, target, inv, at)
        ledger.emit('customer.subscription.updated', target, changedFields(before, target))
        return
      }
      default:
        throw new Error(`unknown billing step ${JSON.stringify(kind)}`)
    }
  }

  /**
   * Let time pass to `to` for every object on `clock` (null: objects on no clock, at the real time).
   * @param {EmulatePort} io @param {string | null} clock @param {number} to
   */
  async function advance(io, clock, to) {
    for (let step = nextStep(clock); step !== null && step.at <= to; step = nextStep(clock))
      await run(io, step)
  }

  return {
    byId,
    create,
    createFrom,
    update,
    cancel,
    resume,
    settleStatus,
    schedules: sch.schedules,
    scheduleById: sch.scheduleById,
    createSchedule: sch.createSchedule,
    updateSchedule: sch.updateSchedule,
    release: sch.release,
    cancelSchedule: sch.cancelSchedule,
    advance,
    inline,
    save: () => ({ warned, schedules: sch.schedules }),
    /** @param {{ warned: Set<string>, schedules: Map<string, StripeObject> }} saved */
    load(saved) {
      warned.clear()
      for (const id of saved.warned) warned.add(id)
      replaceEntries(sch.schedules, saved.schedules)
    },
  }
}

/** @typedef {ReturnType<typeof createSubscriptions>} Subscriptions */
