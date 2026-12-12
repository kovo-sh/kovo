/**
 * Host dose-carrier decoding for the `timing_dose` kernel (`carrierArgs` wire provenance). The host sends every
 * timing trial itself, changing nothing but the dose; the dose carrier of a trial is therefore the decoded request
 * arg (shared protocol decoder + bounded fail-closed leaf walk) whose value varies across the trial requests.
 *
 * Fail closed: unless the raw wire bytes (method, path + query, sorted headers, raw body) of every trial differ in
 * exactly ONE contiguous dose-numeral span (kernel `doseVaryingSpans`), every trial gets no carrier, so a dose also
 * sent where the decoder does not look (headers, duplicate keys, inline / envelope fields, dropped params) can never
 * be attributed to a decoy arg. A missing host record or a leaf-walk overflow also yields no carrier.
 *
 * Baseline carrier (`baselineCarrier`): the decoded value, in a host-recorded benign request without the dose handle,
 * of the one arg whose value carries the handle in the script's dose request, bound to the benign value that the
 * dose extends; the kernel requires every dose carrier to extend it as a data literal.
 */
import {
  doseVaryingSpans,
  isDoseNumeral,
  type TimingDoseTrial,
} from '../../kernel/oracles/timing-dose.ts'
import { walkJsonLeaves } from '../../kernel/wire-leaves.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'

/** Host request bytes a dose carrier is decoded from. */
export interface DoseCarrierRequest {
  readonly method: string
  readonly pathAndQuery: string
  readonly requestHeaders: Readonly<Record<string, string>> | null
  readonly requestBody?: string | null | undefined
}
/** One host-timed trial plus its host request (`null`: the host recorded none). */
export type TimedDoseTrial = Omit<TimingDoseTrial, 'carrierArgs'> & {
  readonly req: DoseCarrierRequest | null
}

interface DecodedTrial {
  readonly leaves: ReadonlyMap<string, string>
  /** Every raw request byte the host sent: method, path + query, sorted headers, raw body. */
  readonly wire: string
}

function decodeTrial(r: DoseCarrierRequest | null): DecodedTrial | null {
  if (!r) return null
  const headers = r.requestHeaders ?? {}
  const body = r.requestBody ?? undefined
  const decoded = decodeProtocolRequest({ method: r.method, path: r.pathAndQuery, headers, body })
  const walk = walkJsonLeaves(decoded.args, { onOverflow: 'fail' })
  if (!walk.ok) return null
  const headerPairs = Object.entries(headers)
    .map(([k, v]) => [k.toLowerCase(), v] as const)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return {
    leaves: new Map(walk.leaves.map(l => [l.path, l.value])),
    wire: JSON.stringify([r.method, r.pathAndQuery, headerPairs, body ?? null]),
  }
}

/** Host-timed trials -> kernel trials in host seq order, each with its dose carriers (`carrierArgs`). */
export function timingDoseTrials(timed: readonly TimedDoseTrial[]): TimingDoseTrial[] {
  const decoded = timed.map(t => decodeTrial(t.req))
  const wires = decoded.map(d => d?.wire)
  const oneSpan =
    wires.every((w): w is string => w !== undefined) &&
    doseVaryingSpans(wires).spans.every(isDoseNumeral)
  const keys = [...new Set(decoded.flatMap(d => (d ? [...d.leaves.keys()] : [])))]
  const varying = keys.filter(k => new Set(decoded.map(d => d?.leaves.get(k))).size > 1)
  const carriersOf = (d: DecodedTrial | null) =>
    d && oneSpan ? varying.flatMap(k => d.leaves.get(k) ?? []) : []
  return timed
    .map(({ seq, doseSeconds, latencyMs }, i) => ({
      seq,
      doseSeconds,
      latencyMs,
      carrierArgs: carriersOf(decoded[i]!),
    }))
    .sort((a, b) => a.seq - b.seq)
}

/**
 * The host-recorded benign value of the dose-carrying arg: the one decoded leaf of `doseRequest` whose value holds
 * `handle`, read from `baselines` (host-recorded requests without the handle) and bound to the value the dose
 * extends: the longest non-empty benign value of that leaf that is a strict prefix of the dose leaf's text before
 * the handle. Selection order is irrelevant (a later benign re-read with another value never displaces it), and an
 * unrelated or empty benign value is missing evidence, never a baseline the kernel would refute as a code slot.
 * `null` (fail closed: missing baseline) when no single leaf holds the handle or no benign value is so extended.
 */
export function timingDoseBaselineCarrier(
  doseRequest: DoseCarrierRequest,
  handle: string,
  baselines: readonly DoseCarrierRequest[],
): string | null {
  const dose = decodeTrial(doseRequest)
  const held = dose ? [...dose.leaves].filter(([, v]) => v.includes(handle)) : []
  if (held.length !== 1) return null
  const [key, doseValue] = held[0]!
  const beforeHandle = doseValue.slice(0, doseValue.indexOf(handle))
  const extended = baselines
    .flatMap(b => decodeTrial(b)?.leaves.get(key) ?? [])
    .filter(v => v !== '' && v.length < beforeHandle.length && beforeHandle.startsWith(v))
  return extended.reduce<string | null>(
    (best, v) => (best === null || v.length > best.length ? v : best),
    null,
  )
}
