/**
 * R3-05 (`c60-6dbc86ae99`, `c60-457e81e305`, `c60-df78002554`): the ONE delete-held predicate every kernel delete
 * effect credits through (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist).
 *
 * A delete effect cites one owner readback that is gone. A clean app can still serve that one gone read (a flaky cache
 * path, a replica lag, a soft-delete race) and then serve the object again, so the cited read alone never proves the
 * delete. `deleteHeld` credits it only while the deletion HOLDS across the sealed window: every exchange not surely
 * before the readback (later, concurrent or unordered) that may be the owner's read of the readback's target is a
 * whole wire `404` / `410` by HTTP status (never a body code, an envelope guess or a served answer).
 *
 * "May be": the target (origin, object, operation) and owner (principal) relations are three-state
 * (`sealedRelation`), so only a wire contradiction rules an exchange out; an undecidable binding must hold too. A
 * window fact the seal refused, a truncated or lossy body, or an unobserved / repeated response header fails closed.
 * The cited readback's own gone reading stays the caller's (each path credits it on its own polarity).
 */
import { evaluateObligationTree, need } from '../primitives/obligation-core.ts'
import type { SameAxis } from '../primitives/obligation-types.ts'
import { mayRelate, sealedRelation } from '../causal/rehome-collection-value.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from './typed-outcome.ts'

/** The readback's object: the same concrete object read by the same operation on its origin. */
const TARGET_AXIS: readonly SameAxis[] = ['origin', 'object', 'operation']
/** The owner: the same principal as the owner's arm. */
const OWNER_AXIS: readonly SameAxis[] = ['principal']
const TARGET = need({ kind: 'same', a: 'anchor', b: 'later', axis: TARGET_AXIS }, 'unbound')
const OWNER = need({ kind: 'same', a: 'anchor', b: 'later', axis: OWNER_AXIS }, 'unbound')
/** RFC 9110 `404 Not Found` / `410 Gone`: the only statuses that keep a deletion holding. */
const GONE_STATUSES: ReadonlySet<number> = new Set([404, 410])
/** Response headers whose unobserved or repeated reading leaves the read unreadable. */
const READ_HEADERS = ['content-type', 'location'] as const

/** Whether `later` may relate to `anchor` over `spec` (veto polarity: only a wire contradiction rules it out). */
function mayBe(
  p: FactEvidenceProjection,
  spec: typeof TARGET,
  axis: readonly SameAxis[],
  anchor: CustodyArm,
  later: CustodyArm,
): boolean {
  const arms = { anchor: anchor.fact.exchangeId, later: later.fact.exchangeId }
  const r = evaluateObligationTree(spec, p.view, { arms, groups: {} })
  return mayRelate(sealedRelation(p, r, { a: anchor, b: later, axis }))
}

/** A whole, readable wire `404` / `410` (a truncated / lossy body or an unread header plane never holds). */
function goneOnWire(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  if (!GONE_STATUSES.has(p.view.read(p.view.status(arm.ref)))) return false
  const envelope = p.view.envelope(arm.ref).kind
  if (envelope !== 'complete' && envelope !== 'absent') return false
  return READ_HEADERS.every(name => {
    const values = p.view.wireHeaders(arm.ref, 'response', name)
    return !('kind' in values) && values.length <= 1
  })
}

/**
 * The deletion `target` (the cited owner readback) witnessed holds across `window` (every sealed fact of the round):
 * each window exchange not surely before `target` that may read `target`'s object as `owner`'s principal is a whole
 * wire `404` / `410`. `false` on any later served, denied, redirected, unreadable or truncated such read, and on any
 * window fact the seal refused (it may be that read).
 */
export function deleteHeld(
  window: FactEvidenceProjection,
  target: CustodyArm,
  owner: CustodyArm,
): boolean {
  if (!window.owns(target) || !window.owns(owner)) return false
  return window.facts.every(fact => {
    const arm = window.arm(fact)
    if (arm === null) return false
    if (arm.fact.exchangeId === target.fact.exchangeId) return true
    if (window.view.order(arm.ref, target.ref) === 'before') return true
    if (!mayBe(window, TARGET, TARGET_AXIS, target, arm)) return true
    if (!mayBe(window, OWNER, OWNER_AXIS, owner, arm)) return true
    return goneOnWire(window, arm)
  })
}

/**
 * The fact-graph oracles' window: the whole sealed transcript `exchanges` (one live projection) and its cited owner
 * `readback` (its owner too). `false` when the seal refuses the transcript or the readback (fail closed).
 */
export function transcriptDeleteHeld(
  exchanges: readonly FactExchange[],
  readback: FactExchange,
): boolean {
  const p = projectFactEvidence(exchanges, sealLiveEvidenceView)
  const arm = p?.arm(readback) ?? null
  return p !== null && arm !== null && deleteHeld(p, arm, arm)
}
