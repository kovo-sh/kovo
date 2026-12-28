// Fake Stripe subscription schedules (`subscriptions.mjs` builds them and runs their steps in its time loop): create
// from a subscription or for a customer with phases (`end_date`, `iterations`, `trial_end`), update the phases,
// release, cancel, start a not-yet-started schedule, and move to the next phase when one ends (or, after the last,
// release the subscription or cancel it, by `end_behavior`).
import { StripeError, int, isParams, list, mergeMetadata, oneOf, str } from './params.mjs'
import { changedFields, noSuch } from './ledger.mjs'
import {
  ENDED,
  addInterval,
  schedule as scheduleShape,
  schedulePhase,
  subscriptionItem,
} from './shapes.mjs'

/**
 * @typedef {import('./ledger.mjs').StripeObject} StripeObject
 * @typedef {import('./ledger.mjs').EmulatePort} EmulatePort
 * @typedef {import('./params.mjs').Params} Params
 * @typedef {{
 *   byId: (id: string) => StripeObject,
 *   requireCustomer: (io: EmulatePort, id: string | null, param: string) => Promise<StripeObject>,
 *   recurringPrice: (io: EmulatePort, id: string, param: string) => Promise<StripeObject>,
 *   itemsFrom: (io: EmulatePort, raw: unknown[], param: string) => Promise<any[]>,
 *   sameBilling: (prices: StripeObject[]) => { currency: string, every: any },
 *   periodStart: (sub: StripeObject) => number,
 *   periodEnd: (sub: StripeObject) => number,
 *   setItems: (sub: StripeObject, items: StripeObject[]) => void,
 *   createFrom: (io: EmulatePort, p: any) => Promise<StripeObject>,
 *   end: (sub: StripeObject, at: number, reason: string | null) => void,
 * }} SubscriptionCore the subscription operations a schedule drives
 */

/** @param {import('./ledger.mjs').Ledger} ledger @param {SubscriptionCore} core */
export function createSchedules(ledger, core) {
  const {
    byId,
    requireCustomer,
    recurringPrice,
    itemsFrom,
    sameBilling,
    periodStart,
    periodEnd,
    setItems,
  } = core
  const { createFrom, end } = core
  const subs = ledger.subscriptions
  /** @type {Map<string, StripeObject>} */
  const schedules = new Map()

  /** @param {string} id */
  function scheduleById(id) {
    const sched = schedules.get(id)
    if (sched === undefined) throw noSuch('subscription_schedule', id)
    return sched
  }

  /** Phases from params, laid end to end from `start`. @param {EmulatePort} io */
  async function phasesFrom(io, raw, start) {
    const out = []
    let from = start
    for (const [i, entry] of raw.entries()) {
      const param = `phases[${i}]`
      if (!isParams(entry)) throw new StripeError(400, `Invalid ${param}`, { param })
      const items = await itemsFrom(io, list(entry.items, `${param}[items]`), `${param}[items]`)
      if (items.length === 0)
        throw new StripeError(400, `Missing required param: ${param}[items].`, {
          param: `${param}[items]`,
        })
      const { currency, every: interval } = sameBilling(items.map(it => it.price))
      const iterations = int(entry.iterations, `${param}[iterations]`)
      const to =
        int(entry.end_date, `${param}[end_date]`) ??
        addInterval(from, interval, from, iterations ?? 1)
      if (to <= from)
        throw new StripeError(400, `${param}[end_date] must be after its start_date.`, {
          param: `${param}[end_date]`,
        })
      const trial = entry.trial_end === 'now' ? null : int(entry.trial_end, `${param}[trial_end]`)
      out.push(
        schedulePhase({
          items: items.map(it => ({
            price: it.price.id,
            quantity: it.quantity,
            metadata: it.metadata,
          })),
          start: from,
          end: to,
          currency,
          trialEnd: trial,
          metadata: mergeMetadata({}, entry.metadata),
          proration: oneOf(
            entry.proration_behavior,
            ['always_invoice', 'create_prorations', 'none'],
            'create_prorations',
            `${param}[proration_behavior]`,
          ),
        }),
      )
      from = to
    }
    return out
  }

  const phaseAt = (sched, at) =>
    sched.phases.find(ph => ph.start_date <= at && at < ph.end_date) ?? null
  /** @param {StripeObject} sched @param {number} at */
  function setCurrentPhase(sched, at) {
    const ph = phaseAt(sched, at)
    sched.current_phase = ph === null ? null : { end_date: ph.end_date, start_date: ph.start_date }
  }

  /** Make `sub`'s items those of `phase` (same item kept per price). @param {EmulatePort} io */
  async function applyPhase(io, sub, phase, at) {
    const items = []
    for (const want of phase.items) {
      const kept = sub.items.data.find(item => item.price.id === want.price)
      if (kept !== undefined) items.push({ ...kept, quantity: want.quantity })
      else
        items.push(
          subscriptionItem(
            sub.id,
            await recurringPrice(io, want.price, 'phases'),
            want.quantity,
            want.metadata,
            periodStart(sub),
            periodEnd(sub),
            at,
          ),
        )
    }
    setItems(sub, items)
  }

  /** `POST /v1/subscription_schedules`: from a subscription, or for a customer with phases. @param {EmulatePort} io */
  async function createSchedule(io, p) {
    const from = str(p.from_subscription, 'from_subscription')
    if (from !== null) {
      const sub = byId(from)
      if (sub.schedule !== null)
        throw new StripeError(
          400,
          'You cannot migrate a subscription that is already attached to a schedule.',
          { param: 'from_subscription' },
        )
      const at = ledger.timeOf(sub.customer)
      const sched = scheduleShape(
        sub.customer,
        sub.test_clock,
        'release',
        mergeMetadata({}, p.metadata),
        at,
      )
      sched.phases = [
        schedulePhase({
          items: sub.items.data.map(i => ({
            price: i.price.id,
            quantity: i.quantity,
            metadata: i.metadata,
          })),
          start: periodStart(sub),
          end: periodEnd(sub),
          currency: sub.currency,
          trialEnd: sub.status === 'trialing' ? sub.trial_end : null,
          metadata: {},
          proration: 'create_prorations',
        }),
      ]
      Object.assign(sched, { status: 'active', subscription: sub.id })
      setCurrentPhase(sched, at)
      schedules.set(sched.id, sched)
      const before = structuredClone(sub)
      sub.schedule = sched.id
      ledger.emit('subscription_schedule.created', sched)
      ledger.emit('customer.subscription.updated', sub, changedFields(before, sub))
      return sched
    }
    const customer = await requireCustomer(io, str(p.customer, 'customer'), 'customer')
    const at = ledger.timeOf(customer.id)
    const startsAt =
      p.start_date === undefined || p.start_date === 'now' ? at : int(p.start_date, 'start_date')
    const sched = scheduleShape(
      customer.id,
      ledger.customers.extra(customer.id).test_clock,
      endBehavior(p, 'release'),
      mergeMetadata({}, p.metadata),
      at,
    )
    sched.phases = await phasesFrom(io, list(p.phases, 'phases'), startsAt)
    if (sched.phases.length === 0)
      throw new StripeError(400, 'Missing required param: phases.', { param: 'phases' })
    schedules.set(sched.id, sched)
    ledger.emit('subscription_schedule.created', sched)
    if (startsAt <= at) await start(io, sched, at)
    return sched
  }

  const endBehavior = (p, fallback) =>
    oneOf(p.end_behavior, ['cancel', 'none', 'release', 'renew'], fallback, 'end_behavior')

  /** A schedule's start: create its subscription from the first phase. @param {EmulatePort} io */
  async function start(io, sched, at) {
    const [first] = sched.phases
    const items = []
    for (const it of first.items)
      items.push({
        price: await recurringPrice(io, it.price, 'phases'),
        quantity: it.quantity,
        metadata: it.metadata,
      })
    const sub = await createFrom(io, {
      customer: sched.customer,
      items,
      once: [],
      trialEnd: first.trial_end !== null && first.trial_end > at ? first.trial_end : null,
      paymentMethod: null,
      collection: 'charge_automatically',
      daysUntilDue: null,
      behavior: 'allow_incomplete',
      metadata: first.metadata,
      description: null,
      at,
      created: 'settled',
    })
    sub.schedule = sched.id
    Object.assign(sched, { status: 'active', subscription: sub.id })
    setCurrentPhase(sched, at)
  }

  /** `POST /v1/subscription_schedules/:id`. @param {EmulatePort} io */
  async function updateSchedule(io, id, p) {
    const sched = scheduleById(id)
    if (sched.status !== 'active' && sched.status !== 'not_started')
      throw new StripeError(
        400,
        `You cannot update a subscription schedule that is ${sched.status}.`,
      )
    const at = ledger.timeOf(sched.customer)
    const before = structuredClone(sched)
    if (p.phases !== undefined) {
      const raw = list(p.phases, 'phases')
      const first = isParams(raw[0]) ? raw[0].start_date : undefined
      const start =
        first === undefined || first === 'now'
          ? (sched.phases[0]?.start_date ?? at)
          : int(first, 'phases[0][start_date]')
      sched.phases = await phasesFrom(io, raw, start)
      if (sched.phases.length === 0)
        throw new StripeError(400, 'Missing required param: phases.', { param: 'phases' })
      setCurrentPhase(sched, at)
      const current = phaseAt(sched, at)
      const sub = sched.subscription === null ? null : subs.get(sched.subscription)
      if (current !== null && sub !== undefined && sub !== null) {
        const subBefore = structuredClone(sub)
        await applyPhase(io, sub, current, at)
        const changed = changedFields(subBefore, sub)
        if (Object.keys(changed).length > 0)
          ledger.emit('customer.subscription.updated', sub, changed)
      }
    }
    sched.end_behavior = endBehavior(p, sched.end_behavior)
    sched.metadata = mergeMetadata(sched.metadata, p.metadata)
    ledger.emit('subscription_schedule.updated', sched, changedFields(before, sched))
    return sched
  }

  /** `POST /v1/subscription_schedules/:id/release`: the subscription stays, without the schedule. */
  function release(id) {
    const sched = scheduleById(id)
    if (sched.status !== 'active' && sched.status !== 'not_started')
      throw new StripeError(
        400,
        `You cannot release a subscription schedule that is ${sched.status}.`,
      )
    releaseAt(sched, ledger.timeOf(sched.customer))
    return sched
  }

  function releaseAt(sched, at) {
    const subId = sched.subscription
    Object.assign(sched, {
      status: 'released',
      released_at: at,
      released_subscription: subId,
      subscription: null,
      current_phase: null,
    })
    ledger.emit('subscription_schedule.released', sched)
    const sub = subId === null ? undefined : subs.get(subId)
    if (sub === undefined) return
    const before = structuredClone(sub)
    sub.schedule = null
    ledger.emit('customer.subscription.updated', sub, changedFields(before, sub))
  }

  /** `POST /v1/subscription_schedules/:id/cancel`: cancels the subscription too. */
  function cancelSchedule(id) {
    const sched = scheduleById(id)
    if (sched.status !== 'active' && sched.status !== 'not_started')
      throw new StripeError(
        400,
        `You cannot cancel a subscription schedule that is ${sched.status}.`,
      )
    const at = ledger.timeOf(sched.customer)
    Object.assign(sched, { status: 'canceled', canceled_at: at, current_phase: null })
    ledger.emit('subscription_schedule.canceled', sched)
    const sub = sched.subscription === null ? undefined : subs.get(sched.subscription)
    if (sub !== undefined && !ENDED.has(sub.status)) end(sub, at, 'cancellation_requested')
    return sched
  }

  /** The current phase of an active schedule ended at `at`: move to the next phase or end the schedule. */
  async function phaseEnded(io, sched, at) {
    const sub = subs.get(sched.subscription)
    const next = sched.phases.find(ph => ph.start_date === at)
    if (next !== undefined && sub !== undefined) {
      const before = structuredClone(sub)
      await applyPhase(io, sub, next, at)
      if (next.trial_end !== null && next.trial_end > at)
        Object.assign(sub, { status: 'trialing', trial_end: next.trial_end, trial_start: at })
      setCurrentPhase(sched, at)
      ledger.emit('customer.subscription.updated', sub, changedFields(before, sub))
      ledger.emit('subscription_schedule.updated', sched)
      return
    }
    switch (sched.end_behavior) {
      case 'cancel':
        Object.assign(sched, { status: 'completed', completed_at: at, current_phase: null })
        ledger.emit('subscription_schedule.completed', sched)
        if (sub !== undefined && !ENDED.has(sub.status)) end(sub, at, null)
        return
      default:
        releaseAt(sched, at)
    }
  }

  /** The schedule's subscription was canceled directly: the schedule is canceled with it. */
  function subscriptionCanceled(id, at) {
    const sched = scheduleById(id)
    Object.assign(sched, { status: 'canceled', canceled_at: at, current_phase: null })
    ledger.emit('subscription_schedule.canceled', sched)
  }

  return {
    schedules,
    scheduleById,
    createSchedule,
    updateSchedule,
    release,
    cancelSchedule,
    subscriptionCanceled,
    start,
    phaseEnded,
  }
}
