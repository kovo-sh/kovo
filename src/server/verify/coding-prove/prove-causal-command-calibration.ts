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
 *  - `create`: the owner's replay of the claim's own create line, or (DJ-3, a `host_planted` victim whose anchor is
 *    the owner's bodiless read of the planted row) the owner's read of a planted sibling row (one segment swapped);
 *    `afterAgain`: the owner's re-read of the readback (the host's `after_read_reread`).
 *  - DJ-3 `P_term`: when the wire did not serve `cmd2` (a one-way command the owner already applied), the owner's
 *    untouched sibling control `C0`: another create (`ctlCreate`) and two identical owner reads of another entity
 *    (`ctlBefore < cmd1`, `after2 < ctlAfter < probe`). The kernel (`commandSettleOf`, `TERMINAL_CONTROL`,
 *    `judgeTerminalCommandCalibration`) alone decides whether that refusal and `C0` calibrate; the host only picks
 *    (no `C0`: the cycle is cited without one and the kernel refuses it `calibration_command_unserved`).
 * Every cited exchange is a host-recorded fact selected by host persona custody (never a script-named id). `null`: the
 * probe names the field, or the cycle is incomplete (the probe keeps its `body_field` intent, unchanged).
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { readCodecPath, type CodecDocument } from '../../kernel/causal/entity-binding.ts'
import { jsonDocument } from '../../kernel/causal/small-domain-diff.ts'
import { latestRecorded } from './prove-causal-disclosure-producer.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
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

/** DJ-3 `P_term`'s untouched sibling control `C0`: its create and the owner's reads before `cmd1` and after `cmd2`. */
export interface TerminalControl {
  readonly create: RecordedProveExchange
  readonly before: RecordedProveExchange
  readonly after: RecordedProveExchange
}

/** How the host cites the owner's `cmd2`: served (`P_cal2`), or wire-refused beside the `C0` control (`P_term`). */
export type CommandSettleCustody =
  | { readonly kind: 'repeat_served' }
  | { readonly kind: 'terminal_refused'; readonly control: TerminalControl }

export interface CommandCalibrationCustody {
  readonly kind: 'calibrated_command'
  readonly calibration: {
    readonly create: RecordedProveExchange
    readonly before: RecordedProveExchange
    readonly cycles: readonly [CommandCycle, CommandCycle]
    readonly settle: CommandSettleCustody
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
  const createLike = createLineOf(claim.create, before)
  const create = latestRecorded(
    exchanges,
    e => ownerBefore(e, before.seq) && e.exchangeId !== claim.create.exchangeId && createLike(e),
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
  // A refused `cmd2` with no `C0` stays cited as served-repeat custody: the kernel names it `calibration_command_unserved`.
  const control = isHttp2xx(cmd2.status)
    ? null
    : terminalControlOf(exchanges, claim, { create, before, cmd1, after2 })
  const settle: CommandSettleCustody =
    control === null ? { kind: 'repeat_served' } : { kind: 'terminal_refused', control }
  return { kind: 'calibrated_command', calibration: { create, before, cycles, settle }, afterAgain }
}

/**
 * The owner create line a calibration or `C0` entity (read by `entityRead`) may cite: the claim create's own request,
 * or (a `host_planted` anchor: the owner's bodiless read of the planted row) the owner's earlier identical read of that
 * planted sibling row.
 */
function createLineOf(
  anchor: RecordedProveExchange,
  entityRead: RecordedProveExchange,
): (e: RecordedProveExchange) => boolean {
  const planted = isBodilessReadMethod(anchor.method)
  return e => (planted ? sameRequest(e, entityRead) : sameRequest(e, anchor))
}

/**
 * DJ-3 `P_term`'s `C0` (module doc): the owner's latest bodiless read of a third entity (the baseline's line with one
 * segment swapped, never the calibration entity's) before `cmd1`, its identical re-read after `after2` and before the
 * probe, and the owner's latest other create before that first read (`null`: any missing).
 */
function terminalControlOf(
  exchanges: readonly RecordedProveExchange[],
  claim: CommandClaim,
  cal: {
    readonly create: RecordedProveExchange
    readonly before: RecordedProveExchange
    readonly cmd1: RecordedProveExchange
    readonly after2: RecordedProveExchange
  },
): TerminalControl | null {
  const owner = claim.create.actorPersona
  const own = (e: RecordedProveExchange) => e.actorPersona === owner
  const before = latestRecorded(
    exchanges,
    e =>
      own(e) &&
      e.seq < cal.cmd1.seq &&
      isBodilessReadMethod(e.method) &&
      oneSegmentSwap(claim.baseline, e) &&
      !sameRequest(e, cal.before),
  )
  if (before === undefined) return null
  const after = latestRecorded(
    exchanges,
    e => own(e) && e.seq > cal.after2.seq && e.seq < claim.probe.seq && sameRequest(e, before),
  )
  if (after === undefined) return null
  const createLike = createLineOf(claim.create, before)
  const taken = new Set([claim.create.exchangeId, cal.create.exchangeId])
  const create = latestRecorded(
    exchanges,
    e => own(e) && e.seq < before.seq && !taken.has(e.exchangeId) && createLike(e),
  )
  return create === undefined ? null : { create, before, after }
}
