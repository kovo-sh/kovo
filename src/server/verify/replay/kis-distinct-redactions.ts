/**
 * Redaction a kernel can still compare (`layer: verify`). A scrub writes one placeholder over every secret, so two
 * different secrets read as equal and a secret reads as a value the target masked itself. A family whose kernel compares
 * whole response texts first has each such text carry its own fingerprint instead: equal texts stay equal, different ones
 * different, and no scrubbed value reads as masked. Pure, idempotent, zero I/O.
 */
import type { RawFactExchangeInput } from '../../kernel/index.ts'
import { REDACTED } from '../../../secret-redaction.ts'
import { fingerprintOf } from './kis-fingerprint.ts'
import type { KisTextWork } from './kis-text-work.ts'
import { redactKeepingCanaries, sealJsonTextFields } from './kis-wire-fidelity.ts'

/** `v` with every string leaf mapped; an unchanged subtree is the recorded object itself. */
function mapLeaves(v: unknown, leaf: (text: string) => string): unknown {
  if (typeof v === 'string') return leaf(v)
  if (v === null || typeof v !== 'object') return v
  if (Array.isArray(v)) {
    const out = v.map(x => mapLeaves(x, leaf))
    return out.some((x, i) => x !== v[i]) ? out : v
  }
  const entries = Object.entries(v).map(([k, x]) => [k, x, mapLeaves(x, leaf)] as const)
  return entries.some(([, x, mapped]) => x !== mapped)
    ? Object.fromEntries(entries.map(([k, , mapped]) => [k, mapped]))
    : v
}

/** The rewrite of one text, and of every body of a round's exchanges. */
export interface DistinctRedactions {
  readonly leaf: (text: string) => string
  readonly exchangesOf: (
    exchanges: readonly RawFactExchangeInput[],
  ) => readonly RawFactExchangeInput[]
}

/** `shields`: host values kept as they are, and blanked before hashing so arms that differ only by one still agree. */
export function distinctRedactionsUnder(
  shields: readonly string[],
  texts: KisTextWork,
): DistinctRedactions {
  const leaf = (text: string): string => {
    const scrubbed = redactKeepingCanaries(text, shields, [], texts)
    if (scrubbed === text || text.includes(REDACTED) || !scrubbed.includes(REDACTED)) return text
    const blanked = shields.reduce((t, value) => t.replaceAll(value, REDACTED), text)
    return scrubbed.replaceAll(REDACTED, fingerprintOf(blanked))
  }
  const json = (text: string): string => sealJsonTextFields(text, { field: () => null, leaf })
  const exchangesOf: DistinctRedactions['exchangesOf'] = exchanges =>
    exchanges.map((e): RawFactExchangeInput => {
      const { requestBody, requestJson, responseBody, responseJson } = e
      return {
        ...e,
        // A form or multipart request keeps its own per-field seal.
        ...(typeof requestBody === 'string' && texts.isJson(requestBody)
          ? { requestBody: json(requestBody) }
          : {}),
        ...(requestJson === undefined ? {} : { requestJson: mapLeaves(requestJson, leaf) }),
        ...(typeof responseBody === 'string'
          ? { responseBody: texts.isJson(responseBody) ? json(responseBody) : leaf(responseBody) }
          : {}),
        ...(responseJson === undefined ? {} : { responseJson: mapLeaves(responseJson, leaf) }),
      }
    })
  return { leaf, exchangesOf }
}
