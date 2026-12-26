/**
 * `fresh_clean_replay` gate for composite receipts.
 *
 * The RPC exchange layer marks every 2xx non-GET exchange `cleanSession=false`. That taint is what stops
 * self-grant and poisoned-session AuthZ false positives, so the gate stays fail-closed for every
 * exchange. There is one narrow exception: the host-stamped arms of a single-hop, non-AuthZ
 * differential probe (boolean, status_differential, or timing rule). For example, a POST filter
 * endpoint probed by `ctx.prove.booleanDiff` / `ctx.prove.timingDiff` sends its baseline, true, and
 * false arms on one session, and each POST arm counts as a "mutation".
 *
 * The exception is deferred, never granted up front:
 *   1. Pre-terminal (`verifyFreshCleanReplay`): a dirty arm is only deferred when the receipt is
 *      structurally eligible (exactly one hop, zero causal edges, non-cross-tenant and non-priv-esc
 *      class whose registered single-hop rule is a host-stamped differential rule) AND the arm itself
 *      carries a host-minted `hostBooleanPair` / `hostTimingChallenge` stamp. Anything else keeps
 *      rejecting exactly as before.
 *   2. Post-terminal (`resolveDeferredDiffArms`): the embedded terminal verification must have confirmed
 *      under that same differential rule, and every deferred arm's stamp must name a challenge the
 *      terminal rule verified. Otherwise the original `replay_mode` rejection is restored.
 *
 * `attacker_provenance` (forbidden shortcut personas, privileged principal_b tenants) runs before this gate
 * and is not relaxed.
 */
import { stepMutatesState } from '../../oracle-invariants.ts'
import { resolveReceiptRule } from '../../oracle-spec.ts'
import type { HostTranscriptEntry } from '../../composite-receipt.ts'
import type { ReceiptVerification } from '../../proof-receipt.ts'
import { type CustodyOf, creditsClean } from '../support/session-custody.ts'
import { isEntryReadOperation, isProtocolSucceedingEntry } from '../invariants/victim-setup-idor.ts'

/** Single-hop rules whose arms are host-minted differential stamps (never AuthZ rules). */
const DIFF_RULE_STAMP: Readonly<Record<string, 'pair' | 'timing'>> = Object.freeze({
  boolean: 'pair',
  status_differential: 'pair',
  timing: 'timing',
})

export interface DeferredArm {
  id: string
  reason: string
}
export type ReplayGate =
  | { ok: true; deferred?: readonly DeferredArm[] }
  | { ok: false; reason: string }

/** Structural slice of the composite receipt context this gate reads (no AuthZ inputs are relaxed). */
export interface CleanReplayScope {
  r: { hops: readonly unknown[]; causalEdges: readonly unknown[] }
  /** Normalized terminal vulnerability class and its cross-tenant / privilege-escalation flags. */
  cls: string
  isCross: boolean
  isPrivEsc: boolean
  opt: { requireCleanSessionFlag?: boolean }
  /** L9-05 K1: verified session custody of an exchange. */
  custodyOf: CustodyOf
  execItems: readonly { id: string; e: HostTranscriptEntry }[]
  exOf: (id: string) => HostTranscriptEntry | undefined
}

const isFiniteTs = (ts: unknown): ts is number =>
  typeof ts === 'number' && Number.isFinite(ts) && ts >= 0

/** Exactly one hop, zero causal edges, non-AuthZ class whose registered single-hop rule is a stamped differential rule. */
const diffStampKind = (c: CleanReplayScope): 'pair' | 'timing' | null => {
  if (c.r.hops.length !== 1 || c.r.causalEdges.length !== 0 || c.isCross || c.isPrivEsc) return null
  const { rule } = resolveReceiptRule(c.cls)
  return Object.hasOwn(DIFF_RULE_STAMP, rule) ? DIFF_RULE_STAMP[rule]! : null
}

const stampIdOf = (
  e: HostTranscriptEntry | undefined,
  kind: 'pair' | 'timing',
): string | undefined =>
  (kind === 'pair' ? e?.hostBooleanPair?.challengeId : e?.hostTimingChallenge?.challengeId) ||
  undefined

/** No host taint, and the arm's stamp alone (legacy flag aside) is neither poisoned nor unattested. */
const isUntainted = (e: HostTranscriptEntry, custodyOf: CustodyOf): boolean =>
  e.cleanSession !== false && creditsClean({ ...e, cleanSession: true }, custodyOf)

/** Pre-terminal `fresh_clean_replay` check; dirty arms are deferred only under the narrow differential scope. */
export function verifyFreshCleanReplay(c: CleanReplayScope): ReplayGate {
  // Only an accepted, clean write opens the post-mutation window: a refused or dirty write never launders later arms.
  let minMutTs = Infinity
  for (const { e } of c.execItems) {
    if (
      !isEntryReadOperation(e) &&
      stepMutatesState(e.step) && // credit: an `unknown` effect never opens the post-mutation window
      isFiniteTs(e.timestampMs) &&
      e.timestampMs < minMutTs &&
      (c.opt.requireCleanSessionFlag
        ? creditsClean(e, c.custodyOf)
        : isUntainted(e, c.custodyOf)) &&
      isProtocolSucceedingEntry(e)
    )
      minMutTs = e.timestampMs
  }
  const kind = diffStampKind(c),
    deferred: DeferredArm[] = []
  for (const { id, e } of c.execItems) {
    if (isFiniteTs(e.timestampMs) && e.timestampMs > minMutTs) continue
    const reason =
      e.cleanSession === false
        ? `Clean host replay rejected exchange "${id}" marked cleanSession=false.`
        : c.opt.requireCleanSessionFlag && !creditsClean(e, c.custodyOf)
          ? `Clean host replay requires cleanSession=true on "${id}".`
          : null
    if (!reason) continue
    if (e.cleanSession === false && kind && stampIdOf(e, kind)) deferred.push({ id, reason })
    else return { ok: false, reason }
  }
  return { ok: true, deferred }
}

/**
 * Post-terminal resolution of deferred dirty arms. Returns `null` when every deferred arm is a verified
 * differential arm of the confirmed terminal rule, otherwise the original rejection reason.
 */
export function resolveDeferredDiffArms(
  gate: ReplayGate,
  c: CleanReplayScope,
  tv: ReceiptVerification | undefined,
): string | null {
  const deferred = gate.ok ? (gate.deferred ?? []) : []
  if (!deferred.length) return null
  const kind = diffStampKind(c)
  if (
    !kind ||
    !tv?.confirmed ||
    !Object.hasOwn(DIFF_RULE_STAMP, tv.rule) ||
    DIFF_RULE_STAMP[tv.rule] !== kind
  )
    return deferred[0]!.reason
  const ev = tv.evidence ?? {},
    rawIds: unknown = kind === 'pair' ? ev.hostBooleanPairIds : [ev.challengeId]
  const verified = new Set(
    Array.isArray(rawIds)
      ? rawIds.filter((x): x is string => typeof x === 'string' && x.length > 0)
      : [],
  )
  for (const { id, reason } of deferred) {
    const cid = stampIdOf(c.exOf(id), kind)
    if (!cid || !verified.has(cid)) return reason
  }
  return null
}
