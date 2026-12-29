/**
 * c60-c2a9b0e7b3, c60-aa4059e055: everything an order read may show as paid. An order can be settled with several tenders
 * (a card, a gift card, store credit), and no list of English tender names is complete. So every positive amount counts
 * as paid, whatever its key, unless its key says that it is an id, a refund, or the total of the order itself. An
 * over-stated ceiling only ever refuses a claim, for both equations that read it.
 *
 * Each object folds to one amount, after its members:
 * - its own paid / charged keys are aliases or unit twins of one amount, so they count once (the largest);
 * - every other amount, own or nested, a list row included, is added;
 * - the total or subtotal of an object that holds a paid amount is what that object was worth. It is never added to the
 *   paid side: for `over_refund` it is a floor, for `underpaid_fulfillment` it is the other side of the comparison.
 *   A total without any paid amount at or below its object (`gift: { total: 80 }`) is an amount like every other;
 * - a refund member adds only what it shows under paid / charged keys, at any depth (kernel review 3b39c9d36047). A
 *   refund summary may show the full payment beside an order that shows its latest installment. It never sets `holdsPaid`;
 * - a record with an id inside a refund that has an id itself is another record, such as the payment that went back
 *   (`refund: { id: 're_1', payment: { id: 'pay_1', amount_cents } }`), so it adds all its amounts.
 *
 * Stated limit (recall): a fee, a line price, a quantity or a numeric timestamp raises the ceiling too, and so does an
 * identified line or order inside an identified refund.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { assertNever } from '../wire-body-dispatch.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'

/** Case-folded key lists. */
export interface SettledCeilingKeys {
  readonly paid: readonly string[]
  /** Bare status flags (`paid: 1`): `underpaid_fulfillment` reads no 0 or 1 under them as an amount. */
  readonly paidFlags: readonly string[]
  readonly orderTotals: readonly string[]
  /** Cumulative refund totals and refund records: money that went back, so only a paid key inside one counts. */
  readonly refunds: readonly string[]
}
export interface SettledCeilingOptions {
  /** `over_refund` reads every amount in cents; `underpaid_fulfillment` reads amounts as shown. */
  readonly equation: 'over_refund' | 'underpaid_fulfillment'
  readonly keys: SettledCeilingKeys
}
export interface SettledOrderCeiling {
  readonly amount: number
  /** Some paid or charged key holds an amount. */
  readonly holdsPaid: boolean
}
/** What one member adds, also where it is (part of) a refund, and where it is inside a refund that has an id. */
interface Fold extends SettledOrderCeiling {
  readonly asRefund: number
  readonly insideRefund: number
}
const NOTHING: Fold = { amount: 0, holdsPaid: false, asRefund: 0, insideRefund: 0 }

/** A key that names an id by its spelling: `id`, `*_id`, `*Id`, `*ID` (`paid` and `PAID` are none). */
export const isIdSpelling = (key: string): boolean =>
  key.toLowerCase() === 'id' ||
  key.toLowerCase().endsWith('_id') ||
  key.endsWith('Id') ||
  (key.endsWith('ID') && key !== key.toUpperCase())

const MONEY_TEXT =
  // @syntactic-regex: lexer a decimal, grouped or not (`1,400.00`, `1.400,00`), beside a currency sign or ISO 4217 code
  /^(?:[a-z]{0,3}\p{Sc}|[a-z]{3})?\s?(?:(\d+|\d{1,3}(?:,\d{3})+)(\.\d+)?|(\d+|\d{1,3}(?:\.\d{3})+),(\d{1,2}))\s?(?:\p{Sc}|[a-z]{3})?$/iu
// @syntactic-regex: lexer `[.,]` — the group separators of such a decimal
const GROUPING = /[.,]/g

/** The amount a scalar shows: a finite number, or a whole string that is one decimal amount. */
function amountOf(v: unknown): number | undefined {
  if (typeof v === 'number') return Number.isFinite(v) ? v : undefined
  const m = typeof v === 'string' ? MONEY_TEXT.exec(v.trim()) : null
  if (m === null) return undefined
  const [, whole, fraction = '', commaWhole, commaFraction = '0'] = m
  return whole === undefined
    ? Number(`${(commaWhole ?? '').replace(GROUPING, '')}.${commaFraction}`)
    : Number(`${whole.replace(GROUPING, '')}${fraction}`)
}

/** A key that labels its amount in cents: `cents`, `*_cents`, `*Cents`. */
export const isCents = (key: string): boolean => key.toLowerCase().endsWith('cents')
/** An amount without a cents label may be in major units, so its larger reading counts. */
const inCents = (key: string, n: number): number =>
  isCents(key) ? n : Math.max(n, Math.round(n * 100))

interface Amount {
  readonly key: string
  readonly n: number
}
/** The one amount an object's paid / charged aliases show; `0` without any. */
function paidOnce(own: readonly Amount[], equation: SettledCeilingOptions['equation']): number {
  const cents = own.filter(a => isCents(a.key)).map(a => a.n),
    plain = own.filter(a => !isCents(a.key))
  switch (equation) {
    case 'over_refund':
      // An unlabelled twin that repeats the cents amount is in cents already.
      return Math.max(
        0,
        ...cents,
        ...plain.map(a => (cents.includes(a.n) ? a.n : inCents(a.key, a.n))),
      )
    case 'underpaid_fulfillment':
      // A cents twin of an unlabelled amount is that same amount.
      return Math.max(
        0,
        ...plain.map(a => a.n),
        ...cents.filter(c => !plain.some(a => Math.round(a.n * 100) === c)),
      )
    default:
      return assertNever(equation)
  }
}

/** The settled ceiling of `root`; `undefined` (fail closed) on a partial walk or a negative paid amount. */
export function settledOrderCeiling(
  root: unknown,
  { equation, keys }: SettledCeilingOptions,
): SettledOrderCeiling | undefined {
  const folds = new Map<object, Fold>()
  let readable = true
  const isFlag = (key: string, n: number): boolean =>
    equation === 'underpaid_fulfillment' &&
    keys.paidFlags.includes(key.toLowerCase()) &&
    (n === 0 || n === 1)
  /** What `v`, shown under `key`, adds; the objects inside it were folded before. */
  const added = (key: string, v: unknown): Fold => {
    if (Array.isArray(v)) {
      const rows = v.map(x => added(key, x))
      return {
        amount: rows.reduce((sum, r) => sum + r.amount, 0),
        holdsPaid: rows.some(r => r.holdsPaid),
        asRefund: rows.reduce((sum, r) => sum + r.asRefund, 0),
        insideRefund: rows.reduce((sum, r) => sum + r.insideRefund, 0),
      }
    }
    if (v !== null && typeof v === 'object') return folds.get(v) ?? NOTHING
    const n = isIdSpelling(key) ? undefined : amountOf(v)
    if (n === undefined || n <= 0) return NOTHING
    return { ...NOTHING, amount: equation === 'over_refund' ? inCents(key, n) : n }
  }
  const onObjectEnd = (o: object): void => {
    const paid: Amount[] = [],
      totals: Fold[] = []
    let sum = 0,
      asRefund = 0,
      insideRefund = 0,
      named = false,
      holdsPaid = false
    for (const [key, v] of Object.entries(o)) {
      const low = key.toLowerCase(),
        n = amountOf(v)
      named ||= isIdSpelling(key) && (typeof v === 'string' || typeof v === 'number')
      if (n !== undefined && keys.paid.includes(low)) {
        if (n < 0) readable = false
        if (!isFlag(key, n)) paid.push({ key, n })
        continue
      }
      const member = added(key, v)
      const isPaid = keys.paid.includes(low),
        isRefund = keys.refunds.includes(low)
      asRefund += isPaid ? member.amount : member.asRefund
      insideRefund += isPaid ? member.amount : isRefund ? member.asRefund : member.insideRefund
      if (isRefund) {
        sum += member.asRefund
        continue
      }
      if (keys.orderTotals.includes(low)) {
        totals.push(member)
        continue
      }
      sum += member.amount
      holdsPaid ||= member.holdsPaid
    }
    holdsPaid ||= paid.length > 0
    const own = paidOnce(paid, equation),
      settled = sum + own,
      worth = totals.map(t => t.amount)
    const amount = !holdsPaid
      ? worth.reduce((a, b) => a + b, settled)
      : equation === 'over_refund'
        ? Math.max(settled, ...worth)
        : settled
    asRefund += own
    insideRefund += own
    folds.set(o, {
      amount,
      holdsPaid: holdsPaid || totals.some(t => t.holdsPaid),
      asRefund: named ? insideRefund : asRefund,
      insideRefund: named ? Math.max(amount, insideRefund) : insideRefund,
    })
  }
  const walk = walkJsonBounded(
    root,
    leafVisitor(() => undefined, { onObjectEnd }),
  )
  if (walk.kind !== 'complete' || !readable) return undefined
  const { amount, holdsPaid } = added('', root)
  return { amount, holdsPaid }
}

/** Decimal text every parser reads as the same number; `undefined` for any other text, or one a double cannot carry. */
export function parseStrictAmount(raw: string): number | undefined {
  // @syntactic-regex: wire-grammar RFC 8259 non-negative decimal numeral (no leading zero, sign, exponent or whitespace)
  if (!/^(?:0|[1-9]\d*)(?:\.\d+)?$/.test(raw)) return undefined
  const wj = parseWireJsonText(raw)
  return wj.kind === 'unique' && typeof wj.value === 'number' && wj.exactNumerals.size === 0
    ? wj.value
    : undefined
}

export type MoneyObjectReading =
  /** No number and no text besides ids, so it states no total. */
  | { readonly kind: 'none' }
  /** It states a total nobody can read. */
  | { readonly kind: 'unreadable' }
  | { readonly kind: 'shown'; readonly cents: readonly number[]; readonly plain: readonly number[] }

/**
 * c60-3b17094b16: a cumulative refund total may be a money object (`{ amount: 10000, currency: 'usd' }`,
 * `{ cents: 10000 }`, `{ shop_money: { amount: '100.00' } }`).
 * The amounts of the money object `money`, at any depth: those labelled in cents, and those under `amountKeys`. Where it
 * holds neither, every number it shows may be the amount, so all of them count as unlabelled.
 * Stated limit (fail closed): such an object may also hold a scale or an exponent, and that small number then caps the total.
 */
export function readMoneyObject(money: object, amountKeys: readonly string[]): MoneyObjectReading {
  const cents: number[] = [],
    named: number[] = [],
    others: number[] = []
  let unreadable = false,
    text = false
  const onLeaf = (v: string | number | boolean, key: string): void => {
    if (typeof v === 'boolean' || isIdSpelling(key)) return
    const labelled = isCents(key),
      isNamed = amountKeys.includes(key.toLowerCase()),
      n = typeof v === 'string' ? parseStrictAmount(v) : v
    if (n === undefined || !Number.isFinite(n)) {
      text = true
      if (labelled || isNamed) unreadable = true
    } else (labelled ? cents : isNamed ? named : others).push(n)
  }
  const walk = walkJsonBounded(money, leafVisitor(onLeaf))
  if (unreadable || walk.kind !== 'complete') return { kind: 'unreadable' }
  const plain = cents.length + named.length > 0 ? named : others
  if (cents.length + plain.length > 0) return { kind: 'shown', cents, plain }
  return text ? { kind: 'unreadable' } : { kind: 'none' }
}
