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
import { anonymousWriteEffectOf } from '../policy-corroboration/anonymous-write-effect.ts'
import { changesAuthorityOn } from '../policy-corroboration/authority-gain.ts'
import { credentialTakeoverEffectOf } from '../policy-corroboration/credential-takeover-effect.ts'
import { dbRowEffectOf } from '../policy-corroboration/db-row-effect.ts'
import {
  firstDeltaOf,
  isStateRead,
  showsCounterpartyState,
} from '../policy-corroboration/readback-delta.ts'
import { factScopeOf } from '../policy-corroboration/verdict-facts-shared.ts'
import { isAnonymousKisFact } from '../policy-corroboration/wire-facts.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'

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
 * A readback shows what the write changed, whether or not it shows the canary. The prober's own readback counts only where
 * it bears on the claim, and never as a page: a page may echo the submitted input once (a Post-Redirect-Get flash).
 */
function hasReadbackDelta(s: KernelInputSnapshotV1, probe: KisFact): boolean {
  const isOwn = (f: KisFact): boolean => f.actorPersona === probe.actorPersona
  if (firstDeltaOf(s, probe, before => !isOwn(before)) !== null) return true
  const isAccessClaim = factScopeOf(kisOracleIdentityOf(s)) === 'access_control'
  const bears = (before: KisFact): boolean =>
    isOwn(before) &&
    !isMarkupRead(before) &&
    (!isAccessClaim || showsCounterpartyState(s, before, probe))
  const own = firstDeltaOf(s, probe, bears)
  return own !== null && !isMarkupRead(own.after)
}

/**
 * The capsule itself shows that the write took effect. A `mutationCanary` sent in a field no read returns, or beside a
 * value the server computes, is absent from every readback of such a write, so its absence refutes nothing.
 */
const hasSealedWriteEffect = (s: KernelInputSnapshotV1, probe: KisFact): boolean =>
  dbRowEffectOf(s) !== null ||
  hasReadbackDelta(s, probe) ||
  anonymousWriteEffectOf(s, probe) !== null ||
  credentialTakeoverEffectOf(s, probe) !== null ||
  changesAuthorityOn(s, probe)

/**
 * CE-11: a markup after-read binds the canary to state only when a distinct named principal reads it; the prober's own
 * session or an anonymous read never does. Asked only where no sealed effect shows that the write persisted.
 */
function isUnboundMarkupReadback(
  s: KernelInputSnapshotV1,
  rejectCode: string,
  probe: KisFact,
  after: KisFact,
): boolean {
  if (rejectCode !== MARKUP_READBACK_UNBOUND && !isMarkupRead(after)) return false
  return isAnonymousKisFact(s, after) || after.actorPersona === probe.actorPersona
}

/**
 * Stage E over a recorded `write`-mode capsule carrying a host `mutationCanary` and an after-read; any other capsule
 * reads `none`, and so does a write whose effect the capsule shows without the canary (`hasSealedWriteEffect`). The
 * before-read is `claims.before`, else `claims.anchor`, where that is a state read (`isStateRead`): a `POST` the host
 * attested is one, an owner-setup write never is.
 */
export function stageEReadingOf(s: KernelInputSnapshotV1, rejectCode: string): StageEReading {
  const canary = s.claims.mutationCanary
  if (s.claims.mode !== 'write' || canary === undefined || !s.claims.after) return 'none'
  const fact = (id: string | null | undefined): KisFact | undefined =>
    id ? s.facts.find(f => f.exchangeId === id) : undefined
  const probe = fact(s.claims.probe)
  // The kernel stage judges no write sent by a read method (a mutation over `GET`), so it has no objection to one.
  if (!probe || isStateRead(s, probe) || isReplaySafeReadMethod(probe.method)) return 'none'
  if (hasSealedWriteEffect(s, probe)) return 'none'
  const after = fact(s.claims.after)
  const before = fact(s.claims.before) ?? fact(s.claims.anchor)
  const stage = assessWireEffectWitness({
    beforeRead: before && isStateRead(s, before) ? wireEffectFactOf(before) : null,
    probe: wireEffectFactOf(probe),
    afterRead: after ? wireEffectFactOf(after) : null,
    mutationCanary: canary,
  })
  if (stage.kind === 'drop')
    return stage.reason === 'canary_absent_after_read' ? 'refuted' : 'unsettled'
  return after && isUnboundMarkupReadback(s, rejectCode, probe, after) ? 'unsettled' : 'none'
}
