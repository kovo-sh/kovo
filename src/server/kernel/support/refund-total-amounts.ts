/**
 * c60-3b17094b16: the amounts a cumulative refund total shows when it is written as text or as a money object
 * (`{ amount: 10000, currency: 'usd' }`, `{ cents: 10000 }`, `{ shop_money: { amount: '100.00' } }`).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { isCents, isIdSpelling } from './settled-order-ceiling.ts'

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
