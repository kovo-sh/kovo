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
 *
 * Three readings of the later exchanges keep a held write: an attested credential-free read that was refused or not
 * found is no owner read (`recall-f583d96df3`); a `DELETE` of the row the probe created names the collection's changed
 * row, whatever `targetId` the caller binds (`recall-8125dee99c`); a caller may pass a lowercased hint, so the id is the
 * one raw spelling of it the round's own requests carry (`recall-6ec41630fd`). A later write must name that spelling
 * exactly: ids are case-sensitive, and a sibling that differs only in letter case is another object.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { mayRelate, OWNER_AXIS, TARGET_AXIS, wholeOkRead } from './delete-held.ts'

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
