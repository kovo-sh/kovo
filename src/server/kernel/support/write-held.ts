/**
 * R3-05 (`c60-b50602e34c`, `c60-bd90919537`, `c60-5f6e3c61a3`, `c60-dc536a9fe8`): the ONE write-held predicate every
 * kernel write-readback effect credits through, beside `delete-held.ts` (`layer: kernel`; pure, sync, zero-I/O).
 *
 * A write effect cites one owner readback that shows the written value. A clean app can serve that value once (a cache,
 * a pending job) and then drop the write, so the cited read alone never proves it persisted. `writeHeld` credits it only
 * while EVERY owner read of the readback's target not surely before it (later, concurrent or unordered; never capped at
 * the round's last cited read) is a whole, readable `2xx` that still shows the value on the caller's own credit reading.
 * "May be the owner's read of the target" is `delete-held.ts`'s three-state binding (`mayRelate`), and an unreadable,
 * cut or repeated-header read never holds.
 *
 * A recorded later write to the same target ends the window: a read sent only after that write completed says nothing
 * about the credited one (a cleanup, a second round, a user edit). Ending it is an excuse, so it is judged on credit
 * polarity: the write is accepted on the wire, provably after the readback, provably names the target, and is neither a
 * byte-identical replay of the probe (which cannot explain the value's absence) nor one of the round's own control arms
 * (an anonymous replay the claim credits as inert changed nothing).
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { writeAccepted } from '../../protocol/wire-outcome.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import {
  credentialFreeDenial,
  mayRelate,
  OWNER_AXIS,
  TARGET_AXIS,
  wholeOkRead,
} from './delete-held.ts'
import { bindEvidence, operationBindingSuffix, operationRequirement } from './evidence-binding.ts'
import { sameBasePath } from './tenancy-visibility-helpers.ts'
import { projectFactEvidence, type CustodyArm } from './typed-outcome.ts'

interface SealedArm {
  readonly ref: AttestedExchangeRef
}

/** One credited write readback and the caller's readings of the window around it. */
export interface WriteHeldClaim<A extends SealedArm> {
  readonly view: EvidenceView
  /** Every sealed exchange of the round, whatever its order. */
  readonly window: readonly A[]
  readonly probe: A
  /** The cited owner readback that shows the value. */
  readonly readback: A
  /** The owner's other cited request of the target, when it reads through another operation (else the readback). */
  readonly before: A
  /** Round control arms: they never end the window. */
  readonly controls: readonly AttestedExchangeRef[]
  /** Host custody proves `later` is no owner read (another principal or another request). */
  readonly neverOwnerRead: (later: A) => boolean
  /** `later` still shows the credited value, on the reading the credit itself rests on. */
  readonly stillShown: (later: A) => boolean
  /** `x` is an accepted write that provably names the readback's object (credit polarity). */
  readonly writesTarget: (x: A) => boolean
}

/** The credited write holds over every owner read of its target up to the next recorded write to it (module header). */
export function writeHeld<A extends SealedArm>(c: WriteHeldClaim<A>): boolean {
  const { view, window, probe, readback, before } = c
  const replaysProbe = (x: A): boolean =>
    !('kind' in view.bind(probe.ref, x.ref, ['origin', 'object'], { baseline: null }))
  const ends = window.filter(
    x =>
      view.order(readback.ref, x.ref) === 'before' &&
      x.ref !== probe.ref &&
      !c.controls.includes(x.ref) &&
      c.writesTarget(x) &&
      !replaysProbe(x),
  )
  return window.every(later => {
    if (later.ref === readback.ref || view.order(later.ref, readback.ref) === 'before') return true
    if (![readback, before].some(target => mayRelate(c, TARGET_AXIS, target, later))) return true
    if (!mayRelate(c, OWNER_AXIS, readback, later) || c.neverOwnerRead(later)) return true
    if (ends.some(w => view.order(w.ref, later.ref) === 'before')) return true
    return wholeOkRead(c, later) && c.stillShown(later)
  })
}

/**
 * `f` is decidedly no read-back of a cited `reads` request, off facts no header plane can change: a request of another
 * path, or a write whose decoded operation is another one. The decoder may class an opaque call endpoint as a write
 * (`POST /metadata`), so a write of a cited read's own operation stays a read.
 */
const isOtherRequest = (f: FactExchange, reads: readonly FactExchange[]): boolean =>
  reads.every(r => {
    if (!sameBasePath(f.pathAndQuery, r.pathAndQuery)) return true
    const operation = bindEvidence([operationRequirement(r, f)])
    return !f.isReadOperation && operationBindingSuffix(operation) === 'operation_unbound'
  })

const segmentsOf = (f: FactExchange): readonly string[] =>
  (f.pathAndQuery.split('?', 1)[0] ?? '').split('/').filter(Boolean)

/** Some decoded request argument of `f` is exactly `id` (a walk past its ceiling proves nothing). */
function namesInArgs(f: FactExchange, id: string): boolean {
  let hit = false
  const walked = walkJsonBounded(
    f.args,
    leafVisitor(v => {
      if (String(v) === id) hit = true
    }),
  )
  return hit && walked.kind === 'complete'
}

/**
 * `w` is an accepted write naming `readback`'s object: the readback's own REST path, an item path below it that the
 * probe wrote or that names `targetId` there (never a sub-resource of the object itself), or `targetId` as an argument of
 * the probe's own operation or of a non-REST call (one endpoint names every object).
 */
function writesReadbackTarget(
  w: FactExchange,
  readback: FactExchange,
  probe: FactExchange,
  targetId: string | null,
): boolean {
  if (w.isReadOperation || w.origin !== readback.origin || w.transport !== readback.transport)
    return false
  if (writeAccepted(w).kind === 'not_accepted' || w.hasTypedDenialError) return false
  if (w.transport === 'rest') {
    if (sameBasePath(w.pathAndQuery, readback.pathAndQuery)) return true
    const [at, base] = [segmentsOf(w), segmentsOf(readback)]
    const below = base.every((segment, i) => at[i] === segment)
    if (below && sameBasePath(w.pathAndQuery, probe.pathAndQuery)) return true
    if (below && targetId !== null && at.slice(base.length).includes(targetId)) return true
  }
  const probesOperation = bindEvidence([operationRequirement(probe, w)]).bound
  const byArgument = w.transport !== 'rest' || probesOperation
  return byArgument && targetId !== null && w.decodeSucceeded && namesInArgs(w, targetId)
}

/** The fact-graph oracles' claim over one whole transcript. */
export interface TranscriptWriteHeldClaim {
  readonly exchanges: readonly FactExchange[]
  readonly probe: FactExchange
  readonly before: FactExchange
  readonly readback: FactExchange
  /** The credited object's id, when the claim binds one. */
  readonly targetId: string | null
  /** The anonymous and witness control arms. */
  readonly controls: readonly (FactExchange | undefined)[]
  readonly stillShown: (
    later: FactExchange,
    view: EvidenceView,
    ref: AttestedExchangeRef,
  ) => boolean
}

/** {@link writeHeld} over a sealed transcript (`false` when the seal refuses it, or any fact of it: fail closed). */
export function transcriptWriteHeld(c: TranscriptWriteHeldClaim): boolean {
  const p = projectFactEvidence(c.exchanges, sealLiveEvidenceView)
  if (p === null) return false
  const window: CustodyArm[] = []
  for (const fact of p.facts) {
    const arm = p.arm(fact)
    if (arm === null) return false
    window.push(arm)
  }
  const [probe, before, readback] = [p.arm(c.probe), p.arm(c.before), p.arm(c.readback)]
  if (probe === null || before === null || readback === null) return false
  return writeHeld({
    view: p.view,
    window,
    probe,
    before,
    readback,
    controls: window.filter(x => c.controls.includes(x.fact)).map(x => x.ref),
    neverOwnerRead: later =>
      credentialFreeDenial(p, readback, later) ||
      isOtherRequest(later.fact, [c.readback, c.before]),
    stillShown: later => c.stillShown(later.fact, p.view, later.ref),
    writesTarget: x => writesReadbackTarget(x.fact, c.readback, c.probe, c.targetId),
  })
}
