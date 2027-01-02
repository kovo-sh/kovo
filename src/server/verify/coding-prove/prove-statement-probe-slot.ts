/**
 * The one request slot a `booleanOperands` false arm carries its comparison in (`layer: verify`), for the statement probe
 * (`prove-statement-probe.ts`). The script writes the comparison itself (`42 AND a=b`), so the probe never edits that
 * text: it replaces the WHOLE slot with one fresh host handle, whose plaintext is the baseline's own value in the same
 * slot followed by the canary. A slot is a query parameter value, a path segment, a header value, a form-urlencoded value
 * or a JSON string whose baseline is a string or number.
 *
 * Fail closed (`null`): no slot or more than one carries an operand handle, one slot does not carry both, the two arms do
 * not line up there, or the body is multipart, binary or any other text.
 */
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { jsonStringSpans, type BooleanOperandsMintRecord } from './prove-byte-parity.ts'
import { tryParseJson } from './prove-handle-subst.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

export interface OperandSlot {
  /** The baseline's decoded value in the slot. */
  readonly baseValue: string
  /** The false arm's decoded slot text (handles unresolved). */
  readonly armText: string
  /** The false arm's request with the whole slot replaced by `handle`. */
  readonly withHandle: (handle: string) => RecordedProveExchange
}
type SlotReading = OperandSlot | 'unreadable'

const decoded = (raw: string): string | null => {
  try {
    return decodeURIComponent(raw)
  } catch {
    return null
  }
}

/** The slots of two `&`-joined pair lists that `carries` an operand, each rebuilt through `rebuild`. */
function pairSlots(
  arm: string,
  base: string,
  carries: (text: string) => boolean,
  rebuild: (joined: string) => RecordedProveExchange,
): SlotReading[] {
  const [armPairs, basePairs] = [arm.split('&'), base.split('&')]
  return armPairs.flatMap((pair, i): SlotReading[] => {
    if (!carries(pair)) return []
    const [a, ...moreA] = new URLSearchParams(pair)
    const [b, ...moreB] = new URLSearchParams(basePairs[i] ?? '')
    const eq = pair.indexOf('=')
    if (!a || !b || moreA.length + moreB.length > 0 || a[0] !== b[0] || eq < 0)
      return ['unreadable']
    if (basePairs.length !== armPairs.length || carries(a[0])) return ['unreadable']
    const withHandle = (handle: string) =>
      rebuild(armPairs.with(i, `${pair.slice(0, eq + 1)}${handle}`).join('&'))
    return [{ baseValue: b[1], armText: a[1], withHandle }]
  })
}

/** The baseline scalar beside every string leaf of `arm` that `carries` an operand (`null`: no scalar there). */
function jsonLeaves(
  arm: unknown,
  base: unknown,
  carries: (text: string) => boolean,
): { readonly armText: string; readonly baseValue: string | null }[] {
  if (typeof arm === 'string') {
    if (!carries(arm)) return []
    const whole = typeof base === 'number' && (Number.isSafeInteger(base) || base % 1 !== 0)
    return [{ armText: arm, baseValue: typeof base === 'string' || whole ? String(base) : null }]
  }
  if (arm === null || typeof arm !== 'object') return []
  const at = (key: string): unknown =>
    base !== null && typeof base === 'object' && Object.hasOwn(base, key)
      ? (base as Record<string, unknown>)[key]
      : undefined
  return Object.entries(arm).flatMap(([k, v]) => jsonLeaves(v, at(k), carries))
}

function bodySlots(
  falseEx: RecordedProveExchange,
  baselineEx: RecordedProveExchange,
  carries: (text: string) => boolean,
): SlotReading[] {
  const [arm, base] = [falseEx.rawRequestBody, baselineEx.rawRequestBody]
  if (arm === undefined || !carries(arm)) return []
  if (base === undefined || falseEx.wireRequestBody !== undefined) return ['unreadable']
  const rebuild = (rawRequestBody: string): RecordedProveExchange => ({
    ...falseEx,
    rawRequestBody,
  })
  if (hasMediaType(falseEx.rawRequestHeaders, 'application/x-www-form-urlencoded'))
    return pairSlots(arm, base, carries, rebuild)
  const [armJson, baseJson] = [tryParseJson(arm), tryParseJson(base)]
  if (armJson === undefined || baseJson === undefined) return ['unreadable']
  // The literal is replaced in the raw text, so every other body byte stays as the script wrote it.
  const literals = jsonStringSpans(arm).filter(s => carries(arm.slice(s.start, s.end)))
  const [leaf, ...moreLeaves] = jsonLeaves(armJson, baseJson, carries)
  const [literal, ...moreLiterals] = literals
  if (!leaf || !literal || leaf.baseValue === null || moreLeaves.length + moreLiterals.length > 0)
    return ['unreadable']
  const withHandle = (handle: string) =>
    rebuild(`${arm.slice(0, literal.start)}"${handle}"${arm.slice(literal.end)}`)
  return [{ baseValue: leaf.baseValue, armText: leaf.armText, withHandle }]
}

/** The single slot of `falseEx` carrying `ops`'s `a` and `bUnequal` handles, beside its baseline value (module doc). */
export function operandSlotOf(
  ops: BooleanOperandsMintRecord,
  falseEx: RecordedProveExchange,
  baselineEx: RecordedProveExchange,
): OperandSlot | null {
  const carries = (text: string): boolean =>
    text.includes(ops.aHandle) || text.includes(ops.bUnequalHandle)
  const [url, baseUrl] = [falseEx, baselineEx].map(e => new URL(e.rawRequestUrl, e.origin)) as [
    URL,
    URL,
  ]
  const atUrl = (edit: (u: URL) => void): RecordedProveExchange => {
    const next = new URL(url)
    edit(next)
    return { ...falseEx, rawRequestUrl: next.href }
  }
  const [segments, baseSegments] = [url.pathname.split('/'), baseUrl.pathname.split('/')]
  const slots: SlotReading[] = [
    ...pairSlots(url.search.slice(1), baseUrl.search.slice(1), carries, joined =>
      atUrl(u => void (u.search = joined)),
    ),
    ...segments.flatMap((segment, i): SlotReading[] => {
      if (!carries(segment)) return []
      const [armText, baseValue] = [decoded(segment), decoded(baseSegments[i] ?? '')]
      if (armText === null || baseValue === null || baseSegments.length !== segments.length)
        return ['unreadable']
      const withHandle = (handle: string) =>
        atUrl(u => void (u.pathname = segments.with(i, handle).join('/')))
      return [{ baseValue, armText, withHandle }]
    }),
    ...Object.entries(falseEx.rawRequestHeaders).flatMap(([name, armText]): SlotReading[] => {
      if (!carries(armText)) return []
      const withHandle = (handle: string): RecordedProveExchange => ({
        ...falseEx,
        rawRequestHeaders: asRawCallerHeaders({ ...falseEx.rawRequestHeaders, [name]: handle }),
      })
      return [{ baseValue: headerCI(baselineEx.rawRequestHeaders, name), armText, withHandle }]
    }),
    ...bodySlots(falseEx, baselineEx, carries),
  ]
  const [slot] = slots
  if (slots.length !== 1 || slot === undefined || slot === 'unreadable') return null
  const whole = slot.armText.includes(ops.aHandle) && slot.armText.includes(ops.bUnequalHandle)
  return whole ? slot : null
}
