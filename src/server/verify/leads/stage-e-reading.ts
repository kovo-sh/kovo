/**
 * What kernel Stage E (`assessWireEffectWitness`) says about a recorded `write` capsule, read for the Tier 2 selector.
 * A drop is not always a refutation: only a complete, ordered 2xx after-read without the canary shows that the write
 * never persisted. Every other drop is a gap of the capsule itself, and says nothing about the target.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  assessWireEffectWitness,
  type WireEffectFact,
} from '../../kernel/causal/wire-effect-witness.ts'
import { responseLeaves } from '../../kernel/support/response-leaves.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import { credentialTakeoverEffectOf } from '../policy-corroboration/credential-takeover-effect.ts'
import { dbRowEffectOf } from '../policy-corroboration/db-row-effect.ts'
import { firstDeltaOf } from '../policy-corroboration/readback-delta.ts'
import { isAnonymousKisFact } from '../policy-corroboration/wire-facts.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'

/**
 * `refuted`: the write never persisted (the clean-twin no-op write decoy). `unsettled`: Stage E dropped the capsule
 * without observing that (an after-read that is missing, not 2xx, cut or unordered, a canary already there before the
 * probe, an unbound markup echo): no lead may rest on that attempt, yet the wire refuted nothing. `none`: no Stage E objection.
 */
export type StageEReading = 'refuted' | 'unsettled' | 'none'

const MARKUP_READBACK_UNBOUND = 'markup_readback_unbound'

/**
 * A KIS fact as a Stage E capsule fact. A broker-cut body (`x-kovo-truncated`, G4) is no complete custody: its text is
 * `null`, so a truncated read never refutes nor hides a canary.
 */
function wireEffectFactOf(f: KisFact): WireEffectFact {
  const cut = carriesBrokerCutMark(f.responseHeaders)
  const json = f.responseJson !== undefined ? JSON.stringify(f.responseJson) : null
  return {
    exchangeId: f.exchangeId,
    method: f.method,
    status: f.status,
    sentOrder: typeof f.sentOrder === 'number' ? f.sentOrder : null,
    doneOrder: typeof f.doneOrder === 'number' ? f.doneOrder : null,
    responseText: cut ? null : typeof f.responseBody === 'string' ? f.responseBody : json,
  }
}

/** A sealed read whose complete body is markup (no decoded or parseable JSON; a broker-cut body is no custody). */
function isMarkupRead(f: KisFact): boolean {
  if (f.responseJson !== undefined || typeof f.responseBody !== 'string') return false
  if (carriesBrokerCutMark(f.responseHeaders) || parseJsonSafe(f.responseBody).ok) return false
  return responseLeaves({ body: f.responseBody, json: undefined }, 'folded').kind === 'markup'
}

/**
 * CE-11: a markup after-read binds the canary to state only when a distinct named principal reads it; the prober's own
 * session (a Post-Redirect-Get flash echo of its submitted input) or an anonymous read never does. It leaves nothing open
 * where the capsule's DB bracket or another principal's readback already shows that the write persisted; the
 * prober's own readback never does, not even of a page that carries another principal's mint.
 */
function isUnboundMarkupReadback(
  s: KernelInputSnapshotV1,
  rejectCode: string,
  probe: KisFact,
  after: KisFact,
): boolean {
  if (rejectCode !== MARKUP_READBACK_UNBOUND && !isMarkupRead(after)) return false
  if (!isAnonymousKisFact(s, after) && after.actorPersona !== probe.actorPersona) return false
  const isReadByAnother = (before: KisFact): boolean => before.actorPersona !== probe.actorPersona
  return dbRowEffectOf(s) === null && firstDeltaOf(s, probe, isReadByAnother) === null
}

/**
 * Stage E over a recorded `write`-mode capsule carrying a host `mutationCanary` and an after-read; any other capsule
 * reads `none`. The before-read is `claims.before`, else a replay-safe read `claims.anchor` (an owner-setup write never
 * is one). A write that opened another principal's account persisted, though no read shows a password: `none` too.
 */
export function stageEReadingOf(s: KernelInputSnapshotV1, rejectCode: string): StageEReading {
  const canary = s.claims.mutationCanary
  if (s.claims.mode !== 'write' || canary === undefined || !s.claims.after) return 'none'
  const fact = (id: string | null | undefined): KisFact | undefined =>
    id ? s.facts.find(f => f.exchangeId === id) : undefined
  const probe = fact(s.claims.probe)
  if (!probe || isReplaySafeReadMethod(probe.method)) return 'none'
  if (credentialTakeoverEffectOf(s, probe) !== null) return 'none'
  const after = fact(s.claims.after)
  const before = fact(s.claims.before) ?? fact(s.claims.anchor)
  const stage = assessWireEffectWitness({
    beforeRead: before && isReplaySafeReadMethod(before.method) ? wireEffectFactOf(before) : null,
    probe: wireEffectFactOf(probe),
    afterRead: after ? wireEffectFactOf(after) : null,
    mutationCanary: canary,
  })
  if (stage.kind === 'drop')
    return stage.reason === 'canary_absent_after_read' ? 'refuted' : 'unsettled'
  return after && isUnboundMarkupReadback(s, rejectCode, probe, after) ? 'unsettled' : 'none'
}
