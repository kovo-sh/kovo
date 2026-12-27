/**
 * The request plane of the `auth_bypass` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM): what one
 * recorded request sent, value by value, and in which slot. A value the probe adds is bound to its slot (plane, name and
 * value), so a short one (`x-admin: 1`) is never found again in the path or page number of an ordinary request.
 */
import { isNonTransportRequestHeader } from '../../../core/http/rfc-transport-headers.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../../core/json/wire-json.ts'
import {
  isUnauthenticatedPersonaId,
  type WireCredentialProvenance,
} from '../../../core/ports/kernel-host-ports.ts'
import { differentialCookiePairs } from '../../../proof-kernel/control-legitimacy.ts'
import type { ImpactStep } from '../../ir/oracle-invariants-types.ts'
import { walkJsonLeavesBounded } from '../../support/bounded-json-walk.ts'
import { decodeUrlencodedPlane } from '../../support/decoded-request-plane.ts'

/** One exchange of the run as the reject-only scans read it. */
export interface RunEntry {
  readonly exchangeId: string
  readonly origin?: string
  readonly step: ImpactStep
  /** The request body text (`''`: none; `null`: cut, or kept only as a pre-parsed record). */
  readonly sentText: string | null
  /** The request headers of an exchange outside the round, which its reject-only scans search as text. */
  readonly carrierText?: string
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance> | null
}

/** One filled slot of a request. A body slot is a JSON leaf path or a form field (`''`: the text as a whole). */
export type AddedCarrier =
  | { readonly plane: 'header'; readonly name: string; readonly value: string }
  | { readonly plane: 'cookie'; readonly name: string; readonly value: string }
  | { readonly plane: 'query'; readonly name: string; readonly value: string }
  | { readonly plane: 'body'; readonly name: string; readonly value: string }

interface SpelledValues {
  readonly values: ReadonlySet<string>
  /** `false`: a part has no whole, lossless reading, so `values` may miss one. */
  readonly whole: boolean
}

interface SpelledSlots {
  readonly slots: readonly AddedCarrier[]
  readonly whole: boolean
}

type JsonWire = Parameters<typeof spelledJsonReading>[0]

/** The scalar leaves of a JSON text as spelled; `whole` is `false` past a walk ceiling or at a leaf without a spelling. */
function leafSlots(wire: JsonWire): SpelledSlots {
  const slots: AddedCarrier[] = []
  let isSpelled = true
  const walk = walkJsonLeavesBounded(spelledJsonReading(wire), ({ path, value }) => {
    const spelled = typeof value === 'string' ? readSpelledLeaf(value)?.spelling : String(value)
    if (spelled === undefined) isSpelled = false
    else slots.push({ plane: 'body', name: path, value: spelled })
    return false
  })
  return { slots, whole: isSpelled && walk.kind === 'ok' }
}

const valuesOf = ({ slots, whole }: SpelledSlots): SpelledValues => ({
  values: new Set(slots.map(s => s.value)),
  whole,
})

export const spelledLeaves = (wire: JsonWire): SpelledValues => valuesOf(leafSlots(wire))

/** Every query and body slot of a request as spelled, each urlencoded plane under both `+` readings. */
function payloadSlots(e: RunEntry): SpelledSlots {
  const slots: AddedCarrier[] = []
  let whole = true
  const readPlane = (text: string, plane: 'query' | 'body'): void => {
    for (const plus of ['form', 'literal'] as const) {
      const read = decodeUrlencodedPlane(text, plus)
      if (read.kind === 'unreadable') whole = false
      const pairs = read.kind === 'pairs' ? read.pairs : read.segmentPairs
      for (const [name, value] of pairs) slots.push({ plane, name, value })
    }
  }
  const pathAndQuery = e.step.pathAndQuery ?? ''
  const at = pathAndQuery.indexOf('?')
  if (at >= 0) readPlane(pathAndQuery.slice(at + 1), 'query')
  if (e.sentText === null) return { slots, whole: false }
  const text = e.sentText.trim()
  if (text === '') return { slots, whole }
  const wire = parseWireJsonText(text)
  if (wire.kind === 'unique') {
    const leaves = leafSlots(wire)
    return { slots: [...slots, ...leaves.slots], whole: whole && leaves.whole }
  }
  slots.push({ plane: 'body', name: '', value: text })
  if (wire.kind !== 'invalid_or_truncated' || wire.reason !== 'malformed') whole = false
  else if (text.includes('=')) readPlane(text, 'body')
  return { slots, whole }
}

/** Every query and body value of a request as spelled. */
export const requestValues = (e: RunEntry): SpelledValues => valuesOf(payloadSlots(e))

/** Every non-transport header of a request, its cookies pair by pair. */
const headerSlots = ({ step }: RunEntry): readonly AddedCarrier[] =>
  Object.entries(step.requestHeaders ?? {}).flatMap(([raw, text]): AddedCarrier[] => {
    const name = raw.trim().toLowerCase()
    if (!isNonTransportRequestHeader(name)) return []
    if (name !== 'cookie') return [{ plane: 'header', name, value: text.trim() }]
    return differentialCookiePairs(undefined, text).map(([k, value]) => ({
      ...{ plane: 'cookie', name: k, value },
    }))
  })

const isSameSlot = (a: AddedCarrier, b: AddedCarrier): boolean =>
  a.plane === b.plane && a.name === b.name
const isSameCarrier = (a: AddedCarrier, b: AddedCarrier): boolean =>
  isSameSlot(a, b) && a.value === b.value
const isIn = (of: readonly AddedCarrier[], c: AddedCarrier): boolean =>
  of.some(o => isSameCarrier(o, c))

/** Every slot of `crossed` that `denied` lacks or fills with another value. */
export function addedCarriers(denied: RunEntry, crossed: RunEntry): readonly AddedCarrier[] {
  const base = [...headerSlots(denied), ...payloadSlots(denied).slots]
  return [...headerSlots(crossed), ...payloadSlots(crossed).slots].filter(c => !isIn(base, c))
}

/** Each non-transport header value, or cookie pair value, the probe sends and the control does not. */
export const addedHeaderValues = (control: RunEntry, probe: RunEntry): readonly string[] =>
  addedCarriers(control, probe).flatMap(({ plane, value }) =>
    plane === 'cookie' || (plane === 'header' && value !== '') ? [value] : [],
  )

export const isSameAddition = (a: readonly AddedCarrier[], b: readonly AddedCarrier[]): boolean =>
  a.every(c => isIn(b, c)) && b.every(c => isIn(a, c))

/** The request fills each added slot with the added value and no other (`false` when it has no whole reading). */
export function carriesExactAdded(e: RunEntry, added: readonly AddedCarrier[]): boolean {
  const { slots, whole } = payloadSlots(e)
  const sent = [...headerSlots(e), ...slots]
  return (
    whole &&
    added.every(c => isIn(sent, c)) &&
    sent.every(s => isIn(added, s) || !added.some(c => isSameSlot(c, s)))
  )
}

export const isAnonymousHop = ({ step }: RunEntry): boolean =>
  step.actor.handle === null || isUnauthenticatedPersonaId(step.actor.handle)

/** An anonymous request with no header or cookie that may carry a credential or a bypass. */
export const isBareAnonymous = (e: RunEntry): boolean =>
  isAnonymousHop(e) && headerSlots(e).length === 0
