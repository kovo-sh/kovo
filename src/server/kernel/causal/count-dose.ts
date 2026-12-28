/**
 * C95 K2-W0-D (M3): the randomized count-dose response (`layer: kernel` k2; pure, sync, zero-I/O, zero-regex,
 * zero-wordlist).
 *
 * A dose-response claim says each dose request moves a counter by one unit, so `N` sealed dose requests move it by
 * exactly `N`. With a fixed or model-chosen `N` (CT7), a counter that churns by itself, or a model that read the counter
 * first and picked the dose to match, credits a coincidence. So the dose magnitude must be host-randomized:
 *  - `host_randomized`: the host drew `dose` from the integer support `[lo, hi]` before the dose window. The draw
 *    contributes `log2(hi - lo + 1)` bits to the caller's entropy ledger; a support narrower than `hi - lo >= 2` (a
 *    single point, or a 1-bit `lo=1, hi=2` coin a churning counter matches half the time) never discharges. The
 *    kernel reads no clock and no randomness: it judges the recorded draw only.
 *  - `model_chosen`: a `Claimed` magnitude. It is value-less and never discharges.
 * On the sealed view, `count` places exactly `dose` distinct dose members strictly inside `baseline` -> `readback`,
 * `same` binds the readback to the baseline read, both bodies are `whole`, and `Quiet` keeps every other
 * host-recorded write out of the window. The counter at the model-resolved JSON path must be a safe integer on both
 * complete raw-wire bodies (a repeated JSON key fails closed), and `readback - baseline` must equal `dose` exactly in
 * the declared direction. The move must hold: a later readable owner read of the counter short of it, with no accepted
 * write in between that explains it (one to the counter's object, or actions that state the very amount in the sole field
 * where a dose states its unit), refutes the effect (`confirmReadbackEffect`).
 */
import type { Claimed } from '../../../shared/brands.ts'
import { all, evaluateObligationTree, need, quiet } from '../primitives/obligation-core.ts'
import type { CodesOf, ObligationUnsat } from '../primitives/obligation-types.ts'
import type { CustodyArm, FactEvidenceProjection } from '../support/typed-outcome.ts'
import {
  compensatesMove,
  confirmReadbackEffect,
  exchangesBetween,
  sealedEffect,
  unitFieldOf,
  type ConfirmedReadbackEffect,
} from '../support/write-held.ts'

/** How the dose magnitude was chosen: only a host draw with a support at least 3 wide credits. */
export type DoseMagnitude =
  | {
      readonly kind: 'host_randomized'
      readonly dose: number
      readonly lo: number
      readonly hi: number
    }
  | { readonly kind: 'model_chosen'; readonly dose: Claimed<number> }

/** One randomized dose round: the bracketing reads, the dose members and the counter path. */
export interface DoseResponseWitness {
  readonly baseline: CustodyArm
  readonly readback: CustodyArm
  /** Host exchange ids of the dose requests. */
  readonly doses: readonly string[]
  /** Host exchange ids of every other recorded write on the origin (host-declared, never model-picked). */
  readonly otherWrites: readonly string[]
  readonly magnitude: DoseMagnitude
  /** The counter's JSON path in the read's response (model-resolved; read only off the sealed wire body). */
  readonly counter: readonly (string | number)[]
  readonly direction: 'increase' | 'decrease'
}

/** Why a dose round does not discharge (first failing check; every reject fails closed). */
export type DoseReject =
  | { readonly reason: 'dose_not_host_randomized' }
  | { readonly reason: 'dose_support_invalid' }
  | { readonly reason: 'arm_foreign' }
  | { readonly reason: 'obligation_unsat'; readonly unsat: ObligationUnsat<DoseCode> }
  | { readonly reason: 'counter_unread'; readonly arm: 'baseline' | 'readback' }
  | { readonly reason: 'effect_mismatch'; readonly expected: number; readonly observed: number }
  | { readonly reason: 'dose_not_held' }

export type DoseResult =
  | { readonly ok: true; readonly dose: number; readonly entropyBits: number }
  | { readonly ok: false; readonly reject: DoseReject }

const doseSpec = (dose: number) =>
  all(
    need(
      { kind: 'count', a: 'baseline', b: 'readback', group: 'doses', dose },
      'dose_count_mismatch',
    ),
    need(
      {
        kind: 'same',
        a: 'baseline',
        b: 'readback',
        axis: ['origin', 'object', 'operation', 'principal', 'requestPlane'],
      },
      'readback_unbound',
    ),
    need({ kind: 'whole', a: 'baseline' }, 'baseline_not_whole'),
    need({ kind: 'whole', a: 'readback' }, 'readback_not_whole'),
    quiet('baseline', 'readback', 'otherWrites', 'dose_window_intruded'),
  )
export type DoseCode = CodesOf<ReturnType<typeof doseSpec>>

const reject = (r: DoseReject): DoseResult => Object.freeze({ ok: false, reject: r })

/** The arm's complete raw-wire JSON body (`null`: unread, or a repeated key gives it two readings). */
function wholeJson(p: FactEvidenceProjection, arm: CustodyArm): { readonly root: unknown } | null {
  const walked = p.view.walkPayload(arm.ref, 'response', '')
  if (walked.kind === 'unwalked' && walked.fact.kind === 'contradicted') return null
  const json = p.view.responseJson(arm.ref)
  return 'kind' in json ? null : { root: p.view.read(json) }
}

/** The counter at `path` in {@link wholeJson} (`null`: unread, never a default). */
function counterAt(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  path: readonly (string | number)[],
): number | null {
  const json = wholeJson(p, arm)
  if (json === null) return null
  let node: unknown = json.root
  for (const key of path) {
    if (typeof key === 'number') {
      if (!Array.isArray(node) || !Number.isSafeInteger(key) || key < 0 || key >= node.length)
        return null
      node = node[key]
    } else {
      if (
        node === null ||
        typeof node !== 'object' ||
        Array.isArray(node) ||
        !Object.hasOwn(node, key)
      )
        return null
      node = Reflect.get(node, key)
    }
  }
  return typeof node === 'number' && Number.isSafeInteger(node) ? node : null
}

/** Entropy bits of a host draw (`null`: not a valid integer support, at least 3 wide, containing the dose). */
function drawEntropyBits(
  m: Extract<DoseMagnitude, { readonly kind: 'host_randomized' }>,
): number | null {
  const ints = [m.dose, m.lo, m.hi].every(Number.isSafeInteger)
  if (!ints || m.lo < 1 || m.lo > m.dose || m.dose > m.hi || m.hi - m.lo < 2) return null
  return Math.log2(m.hi - m.lo + 1)
}

/** The moved counter as an effect that held on every later owner read (`null`: it did not, or an arm is foreign). */
function heldDose(
  p: FactEvidenceProjection,
  w: DoseResponseWitness,
  before: number,
  expected: number,
): ConfirmedReadbackEffect<CustodyArm> | null {
  const [probe] = p.facts.flatMap(f => (w.doses.includes(f.exchangeId) ? (p.arm(f) ?? []) : []))
  if (probe === undefined) return null
  // Each dose request moves the counter by one unit, so only the field that states one unit holds its amount.
  const unitField = unitFieldOf(probe.fact)
  const effect = sealedEffect(p, {
    probe,
    before: w.baseline,
    read: w.readback,
    controls: [],
    leakedRowId: null,
    // Another member may move the counter on; only one short of the dose lost it.
    shows: later => {
      const count = counterAt(p, later, w.counter)
      return count !== null && (count - before) * Math.sign(expected) >= Math.abs(expected)
    },
    readable: later => wholeJson(p, later) !== null,
  })
  if (effect === null) return null
  const { read, window } = effect
  const cited = {
    ...{ probe: probe.fact, before: w.baseline.fact, readback: w.readback.fact },
    ...{ targetId: null, leakedRowId: null },
  }
  return confirmReadbackEffect({
    ...effect,
    window: {
      ...window,
      explains: (x, later) => {
        if (window.explains(x, later)) return true
        const count = counterAt(p, later, w.counter)
        if (count === null) return false
        const between = exchangesBetween(window, read, later).map(arm => arm.fact)
        const lost = count - (before + expected)
        return compensatesMove(x.fact, between, cited, lost, unitField)
      },
    },
  })
}

const credited = (
  _held: ConfirmedReadbackEffect<CustodyArm>,
  dose: number,
  entropyBits: number,
): DoseResult => Object.freeze({ ok: true, dose, entropyBits })

/** Verifies one host-randomized dose round (see the module doc for every check). */
export function verifyCountDose(p: FactEvidenceProjection, w: DoseResponseWitness): DoseResult {
  if (w.magnitude.kind === 'model_chosen') return reject({ reason: 'dose_not_host_randomized' })
  const entropyBits = drawEntropyBits(w.magnitude)
  if (entropyBits === null) return reject({ reason: 'dose_support_invalid' })
  if (!p.owns(w.baseline) || !p.owns(w.readback)) return reject({ reason: 'arm_foreign' })
  const dose = w.magnitude.dose
  const unsat = evaluateObligationTree(doseSpec(dose), p.view, {
    arms: { baseline: w.baseline.fact.exchangeId, readback: w.readback.fact.exchangeId },
    groups: { doses: w.doses, otherWrites: w.otherWrites },
  })
  if (!unsat.ok) return reject({ reason: 'obligation_unsat', unsat })
  const before = counterAt(p, w.baseline, w.counter)
  if (before === null) return reject({ reason: 'counter_unread', arm: 'baseline' })
  const after = counterAt(p, w.readback, w.counter)
  if (after === null) return reject({ reason: 'counter_unread', arm: 'readback' })
  const expected = w.direction === 'increase' ? dose : -dose
  if (after - before !== expected)
    return reject({ reason: 'effect_mismatch', expected, observed: after - before })
  const held = heldDose(p, w, before, expected)
  return held === null ? reject({ reason: 'dose_not_held' }) : credited(held, dose, entropyBits)
}
