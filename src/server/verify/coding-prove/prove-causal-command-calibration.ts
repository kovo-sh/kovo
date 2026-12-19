/**
 * CC-R3 `P_cal` / `P_cal2` host command calibration custody (`layer: verify`, host-only, pure): which recorded exchanges
 * a `small_domain_transition` cites when its REST/JSON probe is a command (bodyless, or a JSON body that never names the
 * target field) that sets a value it does not carry. The kernel's `calibrated_json_command` intent
 * (`transition-value.ts` `judgeCalibratedCommand`) judges such a probe only against the owner's two identical commands
 * on an independent, owner-created calibration entity; this module only cites them, in strict host order:
 * `create < before < cmd1 < after1 < cmd2 < after2 < probe`, plus the owner's re-read of the readback after it.
 *  - `cmd1` / `cmd2`: the owner's identical request (origin, method, path and query, body), the probe's request line
 *    on another object (exactly one path segment swapped, the kernel's rebased-line rule), served or not (the kernel
 *    judges the transition it caused);
 *  - `before` / `after1` / `after2`: the owner's identical bodiless read, the baseline's line with one segment swapped;
 *  - `create`: the owner's replay of the claim's own create line; `afterAgain`: the owner's re-read of the readback.
 * Every cited exchange is a host-recorded fact selected by host persona custody (never a script-named id). `null`: the
 * probe names the field, or the cycle is incomplete (the probe keeps its `body_field` intent, unchanged).
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { readCodecPath, type CodecDocument } from '../../kernel/causal/entity-binding.ts'
import { jsonDocument } from '../../kernel/causal/small-domain-diff.ts'
import { latestRecorded } from './prove-causal-disclosure-producer.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { SmallDomainFieldTarget } from './prove-transition-target-derivation.ts'

interface CommandClaim {
  readonly probe: RecordedProveExchange
  readonly create: RecordedProveExchange
  readonly baseline: RecordedProveExchange
  readonly readback: RecordedProveExchange
}

/** One owner command on the calibration entity and the owner's read of it after. */
export interface CommandCycle {
  readonly submission: RecordedProveExchange
  readonly after: RecordedProveExchange
}

export interface CommandCalibrationCustody {
  readonly kind: 'calibrated_command'
  readonly calibration: {
    readonly create: RecordedProveExchange
    readonly before: RecordedProveExchange
    readonly cycles: readonly [CommandCycle, CommandCycle]
  }
  readonly afterAgain: RecordedProveExchange
}

const bodyOf = (e: RecordedProveExchange): string => e.requestBody ?? ''

/** `b`'s request line is `a`'s on another object: same origin, method and query, exactly one path segment swapped. */
function oneSegmentSwap(a: RecordedProveExchange, b: RecordedProveExchange): boolean {
  if (a.origin !== b.origin || a.method.toUpperCase() !== b.method.toUpperCase()) return false
  const [pa, qa = ''] = a.pathAndQuery.split('?', 2)
  const [pb, qb = ''] = b.pathAndQuery.split('?', 2)
  const [sa, sb] = [pa!.split('/'), pb!.split('/')]
  if (qa !== qb || sa.length !== sb.length) return false
  return sa.filter((seg, i) => seg !== sb[i]).length === 1
}

const sameRequest = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.origin === b.origin &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.pathAndQuery === b.pathAndQuery

/**
 * The probe names no value at the target: no body, or a JSON body (read off the raw wire text; a repeated key or a
 * non-JSON body decodes to nothing and keeps `body_field`) with no leaf at the field path.
 */
function namesNoField(probe: RecordedProveExchange, target: SmallDomainFieldTarget): boolean {
  const text = bodyOf(probe)
  if (text.length === 0) return true
  const doc = jsonDocument(text)
  return doc.kind === 'json' && !readCodecPath(doc, target.fieldPath).ok
}

/** Cites the owner's `P_cal` / `P_cal2` command cycle (module doc); `decode`: the settlement's sealed decode. */
export function commandCalibrationOf(
  exchanges: readonly RecordedProveExchange[],
  claim: CommandClaim,
  target: SmallDomainFieldTarget,
  decode: (exchange: RecordedProveExchange) => CodecDocument,
): CommandCalibrationCustody | null {
  const { probe, baseline } = claim
  const owner = claim.create.actorPersona
  if (owner === probe.actorPersona || decode(baseline).kind !== 'json') return null
  if (!namesNoField(probe, target)) return null
  const ownerBefore = (e: RecordedProveExchange, seq: number) =>
    e.actorPersona === owner && e.seq < seq && e.exchangeId !== probe.exchangeId
  const cmd2 = latestRecorded(
    exchanges,
    e => ownerBefore(e, probe.seq) && oneSegmentSwap(probe, e) && bodyOf(e) === bodyOf(probe),
  )
  if (cmd2 === undefined) return null
  const cmd1 = latestRecorded(
    exchanges,
    e => ownerBefore(e, cmd2.seq) && sameRequest(e, cmd2) && bodyOf(e) === bodyOf(cmd2),
  )
  if (cmd1 === undefined) return null
  const before = latestRecorded(
    exchanges,
    e => ownerBefore(e, cmd1.seq) && isBodilessReadMethod(e.method) && oneSegmentSwap(baseline, e),
  )
  if (before === undefined) return null
  const readBetween = (lo: number, hi: number) =>
    exchanges.find(e => ownerBefore(e, hi) && e.seq > lo && sameRequest(e, before))
  const [after1, after2] = [readBetween(cmd1.seq, cmd2.seq), readBetween(cmd2.seq, probe.seq)]
  if (after1 === undefined || after2 === undefined) return null
  const create = latestRecorded(
    exchanges,
    e =>
      ownerBefore(e, before.seq) &&
      e.exchangeId !== claim.create.exchangeId &&
      sameRequest(e, claim.create),
  )
  if (create === undefined) return null
  const afterAgain = latestRecorded(
    exchanges,
    e => e.actorPersona === owner && e.seq > claim.readback.seq && sameRequest(e, claim.readback),
  )
  if (afterAgain === undefined) return null
  const cycles = [
    { submission: cmd1, after: after1 },
    { submission: cmd2, after: after2 },
  ] as const
  return { kind: 'calibrated_command', calibration: { create, before, cycles }, afterAgain }
}
