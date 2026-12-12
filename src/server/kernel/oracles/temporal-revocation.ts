/**
 * Pure R3-05 universal impact oracle: temporal credential revocation (`same_surface_reuse`, Council 23 Move 3).
 *
 * Synchronous, deterministic, zero-I/O, fail-closed. Proves a revoked credential still reads victim-private data on the
 * SAME surface, over Plane-1 host-witnessed exchanges with leaves read through `extractWireLeaves`:
 *   - monotonic host order `seq(baselineAuthRead) < seq(revocationEvent) < seq(postRevokeReplay)`;
 *   - `baselineAuthRead` (2xx) carries victim-private leaves that the anonymous control on that surface lacks;
 *   - `revocationEvent` is a host-witnessed, state-changing (non-read) 2xx/3xx action on another surface that targets
 *     exactly the credential binding later replayed (self-service `logout` / `token_revoke` must come from that binding);
 *   - `postRevokeReplay` re-sends the exact pre-revocation credential binding (fingerprint + credential headers) on the
 *     same surface and STILL returns at least one identical (path, value) victim-private leaf absent from the control;
 *   - the anonymous control is decisive (2xx / 401 / 403 / same-site 3xx), never a null / 404 / 429 / 5xx;
 *   - BH6-C23: a `password_reset` event is issued by `base.principal`; every caller-labelled `logout` / `token_revoke` /
 *     `password_reset` also needs a host-witnessed revocation EFFECT: the same binding read 2xx on another surface before the
 *     event and is refused 401 there after it (403 = resource authz). An unrelated 2xx POST can never pose as the revocation.
 *   - BH52: that 401 is observed before the replay, so a later real revocation never stands in for the labelled event.
 *   - BH94: every "before" is host event order (`precedes`): `seq` is completion-ordered, so a replay sent while the
 *     revocation was still in flight lands last yet proves nothing about post-revocation enforcement.
 */
import { hostOrderOf, precedes } from '../support/host-window.ts'
import type { UniversalImpactVerdict } from './universal-impact.ts'
import {
  anonControlInconclusive,
  exchangeSurface,
  isAnonymousExchange,
  exchangeSucceeded,
  isReadMethod,
  normalizeWireOrigin,
  privateWireLeaves,
  requestHeaderValues,
  wireOriginsRelated,
  witnessedExchangesError,
  type WireLeaf,
  type WitnessedWireExchange,
} from '../wire-leaves.ts'

export type RevocationKind = 'logout' | 'password_reset' | 'token_revoke'
export interface TemporalRevocationInput {
  readonly mode: 'same_surface_reuse'
  readonly revocationKind: RevocationKind
  /** Host-recorded fingerprint of the credential binding the revocation targets. */
  readonly revokedCredentialFingerprint: string
  readonly baselineAuthRead: WitnessedWireExchange
  readonly revocationEvent: WitnessedWireExchange
  readonly postRevokeReplay: WitnessedWireExchange
  readonly anonControl: WitnessedWireExchange
  /** Host-witnessed revocation effect on another authenticated surface (`logout` / `token_revoke` / `password_reset`). */
  readonly revocationEffect?: RevocationEffectControl | null
}
export interface RevocationEffectControl {
  /** Same credential binding, 2xx on an authenticated surface other than the replayed one, before the revocation. */
  readonly before: WitnessedWireExchange
  /** Same binding on that surface after the revocation, refused 401. */
  readonly after: WitnessedWireExchange
}
export type TemporalRevocationVerdict = UniversalImpactVerdict & {
  readonly oracleId: 'temporal_revocation'
}

const KINDS: ReadonlySet<string> = new Set(['logout', 'password_reset', 'token_revoke'])
const SELF_REVOCATION_KINDS: ReadonlySet<string> = new Set(['logout', 'token_revoke'])

const verdict = (
  confirmed: boolean,
  rejectedBy: string | null,
  reason: string,
  evidence: Record<string, unknown> = {},
): TemporalRevocationVerdict =>
  Object.freeze({
    confirmed,
    oracleId: 'temporal_revocation' as const,
    subRule: 'same_surface_reuse',
    rejectedBy,
    reason,
    evidence: Object.freeze(evidence),
  })
const reject = (rejectedBy: string, reason: string): TemporalRevocationVerdict =>
  verdict(false, rejectedBy, `Revocation reuse not proven: ${reason}`)

const fp = (ex: WitnessedWireExchange): string =>
  typeof ex.credentialFingerprint === 'string' ? ex.credentialFingerprint.trim() : ''
const credentialHeaders = (ex: WitnessedWireExchange): string =>
  JSON.stringify([
    requestHeaderValues(ex, 'authorization').sort(),
    requestHeaderValues(ex, 'cookie').sort(),
  ])
const leafKey = (l: WireLeaf): string => `${l.path}\u0000${l.value.trim()}`
const acknowledgedStatus = (ex: WitnessedWireExchange): boolean =>
  ex.status !== null && ex.status >= 200 && ex.status <= 399
/** `b` was sent after `a` completed (host event order; wholly unstamped pairs stay seq-ordered). */
const sentAfter = (a: WitnessedWireExchange, b: WitnessedWireExchange): boolean =>
  precedes(
    { seq: a.seq, hostOrder: hostOrderOf(a.sentOrder, a.doneOrder) },
    { seq: b.seq, hostOrder: hostOrderOf(b.sentOrder, b.doneOrder) },
  )

/** Same binding read 2xx on another related-origin surface before `rev`, refused 401 (never a resource-authz 403) after
 * it and before the replay. */
function revocationEffectWitnessed(
  e: RevocationEffectControl,
  base: WitnessedWireExchange,
  rev: WitnessedWireExchange,
  replay: WitnessedWireExchange,
  revoked: string,
): boolean {
  const bound = (x: WitnessedWireExchange): boolean =>
    x.principal === base.principal &&
    fp(x) === revoked &&
    credentialHeaders(x) === credentialHeaders(base) &&
    isReadMethod(x.method)
  return (
    sentAfter(e.before, rev) &&
    sentAfter(rev, e.after) &&
    sentAfter(e.after, replay) &&
    bound(e.before) &&
    bound(e.after) &&
    exchangeSurface(e.before) === exchangeSurface(e.after) &&
    exchangeSurface(e.before) !== exchangeSurface(base) &&
    wireOriginsRelated(normalizeWireOrigin(e.before.origin)!, normalizeWireOrigin(base.origin)!) &&
    exchangeSucceeded(e.before) &&
    e.after.status === 401
  )
}

/** `same_surface_reuse` verdict for a revoked credential replayed on its original surface. */
export function evaluateTemporalRevocation(
  input: TemporalRevocationInput,
): TemporalRevocationVerdict {
  if (input === null || typeof input !== 'object') return reject('missing_input', 'no input')
  if (input.mode !== 'same_surface_reuse')
    return reject('unknown_temporal_revocation_mode', 'unknown mode')
  if (!KINDS.has(input.revocationKind))
    return reject('unknown_revocation_kind', 'unsupported revocation kind')
  const effectRaw = input.revocationEffect
  const effect =
    effectRaw && typeof effectRaw === 'object'
      ? { before: effectRaw.before, after: effectRaw.after }
      : null
  const exErr = witnessedExchangesError([
    [input.baselineAuthRead, 'baseline_auth_read'],
    [input.revocationEvent, 'revocation_event'],
    [input.postRevokeReplay, 'post_revoke_replay'],
    [input.anonControl, 'anon_control'],
    ...(effect
      ? [
          [effect.before, 'revocation_effect_before'] as const,
          [effect.after, 'revocation_effect_after'] as const,
        ]
      : []),
  ])
  if (exErr) return reject(exErr, 'every role needs its own host-witnessed exchange')
  const base = input.baselineAuthRead,
    rev = input.revocationEvent,
    replay = input.postRevokeReplay,
    anon = input.anonControl
  if (!(sentAfter(base, rev) && sentAfter(rev, replay)))
    return reject(
      'non_monotonic_revocation_sequence',
      'host order must be baseline < revocation < replay',
    )
  const revoked =
    typeof input.revokedCredentialFingerprint === 'string'
      ? input.revokedCredentialFingerprint.trim()
      : ''
  if (!revoked || fp(base) !== revoked || isAnonymousExchange(base)) {
    return reject(
      'baseline_not_bound_to_revoked_credential',
      'the baseline read must use the revoked credential binding',
    )
  }
  if (!exchangeSucceeded(base))
    return reject('baseline_auth_read_not_2xx', 'the pre-revocation read did not succeed')
  if (!isAnonymousExchange(anon) || exchangeSurface(anon) !== exchangeSurface(base)) {
    return reject(
      'anon_control_invalid',
      'the control must be an anonymous read of the same surface',
    )
  }
  if (anonControlInconclusive(anon))
    return reject(
      'anon_control_inconclusive',
      'a null / 404 / 429 / 5xx anonymous control proves nothing',
    )
  if (!acknowledgedStatus(rev))
    return reject(
      'revocation_event_not_confirmed',
      'the revocation action was not acknowledged with 2xx/3xx',
    )
  if (isReadMethod(rev.method))
    return reject('revocation_event_not_mutating', 'a read-only request cannot revoke a credential')
  if (exchangeSurface(rev) === exchangeSurface(base))
    return reject('revocation_event_is_read_surface', 'the revocation hit the read surface itself')
  if (!wireOriginsRelated(normalizeWireOrigin(rev.origin)!, normalizeWireOrigin(base.origin)!)) {
    return reject(
      'revocation_event_unrelated_origin',
      'the revocation targeted an origin unrelated to the replayed surface',
    )
  }
  if (SELF_REVOCATION_KINDS.has(input.revocationKind) && fp(rev) !== revoked) {
    return reject(
      'revocation_event_not_bound_to_credential',
      'self-service revocation must be issued with the revoked credential',
    )
  }
  if (
    exchangeSurface(replay) !== exchangeSurface(base) ||
    replay.principal !== base.principal ||
    fp(replay) !== revoked ||
    credentialHeaders(replay) !== credentialHeaders(base)
  ) {
    return reject(
      'replay_credential_binding_mismatch',
      'the replay must re-send the exact pre-revocation credential on the same surface',
    )
  }
  if (!exchangeSucceeded(replay))
    return reject(
      'replay_denied_revocation_enforced',
      'the replayed credential was refused (revocation enforced)',
    )
  const before = privateWireLeaves(base, anon)
  if (before.reason)
    return reject(
      `baseline_${before.reason}`,
      'the baseline read has no victim-private leaf beyond the anonymous control',
    )
  const after = privateWireLeaves(replay, anon)
  if (after.reason)
    return reject(
      `replay_${after.reason}`,
      'the replay returned no victim-private leaf beyond the anonymous control',
    )
  const baselineKeys = new Set(before.leaves.map(leafKey))
  const retained = after.leaves.filter(l => baselineKeys.has(leafKey(l)))
  if (retained.length === 0)
    return reject(
      'replay_lacks_baseline_private_leaf',
      'no baseline victim-private leaf survived revocation',
    )
  if (
    !SELF_REVOCATION_KINDS.has(input.revocationKind) &&
    rev.principal.trim() !== base.principal.trim()
  ) {
    return reject(
      'revocation_event_not_bound_to_principal',
      'the revocation must be issued by the replayed principal',
    )
  }
  if (!(effect && revocationEffectWitnessed(effect, base, rev, replay, revoked))) {
    return reject(
      'revocation_effect_unwitnessed',
      'a caller-labelled logout / token revoke / password reset needs a witnessed effect',
    )
  }
  return verdict(
    true,
    null,
    'Revoked credential still returned victim-private data on the same surface after a host-witnessed revocation.',
    {
      revocationKind: input.revocationKind,
      retainedLeafPaths: retained.map(l => l.path),
      baselineId: base.hostWitness.signedExchangeId,
      revocationId: rev.hostWitness.signedExchangeId,
      replayId: replay.hostWitness.signedExchangeId,
      anonControlId: anon.hostWitness.signedExchangeId,
      seq: [base.seq, rev.seq, replay.seq],
    },
  )
}
